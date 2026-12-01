"""Authentication data protection, operational reliability, evidence collection, and audit trail (Part B Sections 12-13 & Part C #109-#111, #118).

Implements capabilities #91-#111 and #118:
- Credential encryption in memory/temp storage (PBKDF2-HMAC-SHA256 + CTR-HMAC authenticated encryption) (#91)
- Secret-safe logging (#92) and comprehensive report redaction (#93)
- Session isolation (#94), secure 0o700/0o600 temporary storage (#95), and credential cleanup (#96)
- Access-controlled report permissions (#97)
- Cryptographically hash-chained audit trail (#98) and audit-log integrity verification (#107)
- Crash recovery (#99), partial report recovery (#100), and process cleanup (#101)
- Resource monitoring (CPU, memory, temp storage) (#102) and disk-space protection (#103)
- Dependency security checks against minimum safe versions and advisories (#105)
- Recovery checkpoint verification (#108)
- False-positive reduction (#109), finding verification tiers (#110), structured evidence collection (#111), and risk prioritization (#118)
"""

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import importlib.metadata
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from findings import Confidence, Finding, Severity, ValidationStatus, classify_verification_tier

MAX_EVIDENCE_TEXT_CHARS = 4096
MAX_TOTAL_ARTIFACT_BYTES = 32 * 1024 * 1024  # 32 MiB cap for evidence/screenshots (#103)
MIN_REQUIRED_FREE_DISK_BYTES = 16 * 1024 * 1024  # 16 MiB minimum free space floor (#103)

_STD_REDACT_PATTERNS: Tuple[Tuple[re.Pattern, str], ...] = (
    (re.compile(r"(?P<scheme>https?://)(?!<redacted>@)[^\s/\"'<>]+@", re.I), r"\g<scheme><redacted>@"),
    (re.compile(r"""(?P<base>(?:https?://|/)[^\s?#"'<>]*)\?(?!<redacted>)[^\s#"'<>)]+""", re.I), r"\g<base>?<redacted>"),
    (re.compile(r"""(?P<base>https?://[^\s"'<>#]+(?:\?<redacted>)?)#(?!<redacted>)[^\s"'<>)]+""", re.I), r"\g<base>#<redacted>"),
    (re.compile(r"\b(Bearer\s+)(?!<redacted>)[A-Za-z0-9._~+/=-]{6,}", re.I), r"\1<redacted>"),
    (re.compile(r"\b(Basic\s+)(?!<redacted>)[A-Za-z0-9+/=]{6,}", re.I), r"\1<redacted>"),
    (re.compile(r"\b((?:Set-)?Cookie\s*:\s*)(?!<redacted>)[^\r\n]+", re.I), r"\1<redacted>"),
    (
        re.compile(
            r"\b((?:X-Api-Key|Api-Key|X-Auth-Token|X-CSRF-Token|X-XSRF-Token)\s*:\s*)(?!<redacted>)[^\s\r\n,;]+",
            re.I,
        ),
        r"\1<redacted>",
    ),
    (
        re.compile(
            r"""(?P<key>"?(?:password|passwd|pwd|secret|client_secret|access_token|refresh_token|id_token|otp|totp|mfa_code)"?\s*[:=]\s*)(?:"[^"\r\n]+"|'[^'\r\n]+')""",
            re.I,
        ),
        r'\g<key>"<redacted>"',
    ),
)

# Minimum safe package floors and known CVE advisory notes (#105)
_DEPENDENCY_SECURITY_BASELINES: Dict[str, Tuple[Tuple[int, ...], str]] = {
    "requests": ((2, 32, 2), "CVE-2024-35195 (verify=False session reuse across requests < 2.32.0)"),
    "beautifulsoup4": ((4, 12, 0), "HTML parser stability and entity handling baseline"),
    "urllib3": ((2, 2, 2), "CVE-2024-37891 (Proxy-Authorization stripping on redirect)"),
}


def _derive_keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    blocks: List[bytes] = []
    counter = 0
    produced = 0
    while produced < length:
        counter_bytes = counter.to_bytes(8, "big")
        digest = hmac.new(enc_key, nonce + counter_bytes, hashlib.sha256).digest()
        blocks.append(digest)
        produced += len(digest)
        counter += 1
    return b"".join(blocks)[:length]


class CredentialVault:
    """
    Encrypts stored authentication credentials, tokens, and TOTP seeds using
    authenticated encryption (#91, #92, #96).
    Prefers maintained `cryptography` AES-256-GCM (NIST SP 800-38D AEAD) when installed,
    and falls back to PBKDF2-HMAC-SHA256 + CTR-HMAC-SHA256 Encrypt-then-MAC only on
    minimal environments without compiled C cryptography packages.
    Also tracks sensitive values so they are automatically redacted from logs and reports.
    """

    def __init__(self, master_key: Optional[bytes] = None, *, force_stdlib_fallback: bool = False) -> None:
        self._master_key = bytearray(master_key or os.urandom(32))
        self._salt = os.urandom(16)
        kdf_out = hashlib.pbkdf2_hmac("sha256", bytes(self._master_key), self._salt, 50_000, dklen=64)
        self._enc_key = bytearray(kdf_out[:32])
        self._mac_key = bytearray(kdf_out[32:])
        self._aesgcm: Any = None
        self.crypto_backend: str = "stdlib-pbkdf2-ctr-hmac-sha256"
        if not force_stdlib_fallback:
            try:
                from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore

                self._aesgcm = AESGCM(bytes(self._enc_key))
                self.crypto_backend = "cryptography-aes-256-gcm"
            except Exception:
                self._aesgcm = None
        self._entries: Dict[str, str] = {}
        self._redaction_fingerprints: Set[str] = set()
        self._closed = False

    def store_secret(self, secret_id: str, plaintext: str) -> str:
        """Encrypt a secret with authenticated encryption (AES-256-GCM preferred) and return its opaque token."""
        if self._closed:
            raise RuntimeError("CredentialVault has been closed and wiped.")
        if not isinstance(secret_id, str) or not secret_id.strip():
            raise ValueError("secret_id must be a non-empty string.")
        if not isinstance(plaintext, str) or not plaintext:
            raise ValueError("plaintext secret must be a non-empty string.")

        if len(plaintext) >= 4:
            self._redaction_fingerprints.add(plaintext)

        raw_bytes = plaintext.encode("utf-8")
        if self._aesgcm is not None:
            nonce = os.urandom(12)
            aad = b"scancrawl:credential_vault:v2"
            ct_and_tag = self._aesgcm.encrypt(nonce, raw_bytes, aad)
            blob = "gcm$" + base64.urlsafe_b64encode(nonce + ct_and_tag).decode("ascii")
        else:
            nonce = os.urandom(16)
            stream = _derive_keystream(bytes(self._enc_key), nonce, len(raw_bytes))
            ciphertext = bytes(a ^ b for a, b in zip(raw_bytes, stream))
            tag = hmac.new(bytes(self._mac_key), nonce + ciphertext, hashlib.sha256).digest()
            blob = base64.urlsafe_b64encode(nonce + tag + ciphertext).decode("ascii")
        self._entries[secret_id] = blob
        return blob

    def retrieve_secret(self, secret_id: str) -> str:
        """Decrypt and return a stored secret after verifying its AEAD / HMAC authentication tag."""
        if self._closed:
            raise RuntimeError("CredentialVault has been closed and wiped.")
        blob = self._entries.get(secret_id)
        if blob is None:
            raise KeyError(f"Unknown secret_id: {secret_id!r}")
        return self.decrypt_blob(blob)

    def decrypt_blob(self, blob: str) -> str:
        if self._closed:
            raise RuntimeError("CredentialVault has been closed and wiped.")
        if not isinstance(blob, str) or not blob:
            raise ValueError("Encrypted credential blob must be a non-empty string.")
        if blob.startswith("gcm$"):
            if self._aesgcm is None:
                raise ValueError("AES-GCM credential blob requires cryptography package.")
            try:
                raw = base64.urlsafe_b64decode(blob[4:].encode("ascii"))
            except Exception as err:
                raise ValueError("Malformed base64 in AES-GCM credential blob.") from err
            if len(raw) < 28:
                raise ValueError("Encrypted AES-GCM credential blob is truncated or malformed.")
            nonce = raw[:12]
            ct_and_tag = raw[12:]
            aad = b"scancrawl:credential_vault:v2"
            try:
                plaintext_bytes = self._aesgcm.decrypt(nonce, ct_and_tag, aad)
            except Exception as err:
                raise ValueError("Credential AES-GCM authentication tag verification failed (tampered ciphertext).") from err
            return plaintext_bytes.decode("utf-8")

        raw = base64.urlsafe_b64decode(blob.encode("ascii"))
        if len(raw) < 48:
            raise ValueError("Encrypted credential blob is truncated or malformed.")
        nonce = raw[:16]
        tag = raw[16:48]
        ciphertext = raw[48:]
        expected_tag = hmac.new(bytes(self._mac_key), nonce + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected_tag):
            raise ValueError("Credential authentication tag verification failed (tampered ciphertext).")
        stream = _derive_keystream(bytes(self._enc_key), nonce, len(ciphertext))
        plaintext_bytes = bytes(a ^ b for a, b in zip(ciphertext, stream))
        return plaintext_bytes.decode("utf-8")

    def register_sensitive_value(self, secret_value: str) -> None:
        if isinstance(secret_value, str) and len(secret_value) >= 4:
            self._redaction_fingerprints.add(secret_value)

    def redact_text(self, text: Any) -> str:
        """Redact any registered secret values plus standard credential patterns (#92, #93)."""
        out = str(text or "")
        for secret in sorted(self._redaction_fingerprints, key=len, reverse=True):
            if secret and secret in out:
                out = out.replace(secret, "<redacted>")
        for pattern, replacement in _STD_REDACT_PATTERNS:
            out = pattern.sub(replacement, out)
        return out

    def cleanup(self) -> None:
        """Zero key material and wipe stored secrets (#96)."""
        self._entries.clear()
        self._redaction_fingerprints.clear()
        self._aesgcm = None
        for buf in (self._master_key, self._enc_key, self._mac_key):
            for i in range(len(buf)):
                buf[i] = 0
        self._closed = True

    @property
    def is_closed(self) -> bool:
        return self._closed


class SecureTempWorkspace:
    """
    Manages a mode-0700 isolated temporary directory for cookies, session tokens,
    screenshots, and partial recovery checkpoints, with guaranteed wipe on cleanup (#95, #96).
    """

    def __init__(self, prefix: str = "scancrawl-secure-", max_bytes: int = MAX_TOTAL_ARTIFACT_BYTES) -> None:
        self.path = tempfile.mkdtemp(prefix=prefix)
        self.max_bytes = int(max_bytes)
        self._restrict_permissions(self.path, is_dir=True)
        self.files_created: List[str] = []
        self.cleaned_up = False

    @staticmethod
    def _restrict_permissions(target_path: str, *, is_dir: bool = False) -> None:
        try:
            mode = 0o700 if is_dir else 0o600
            os.chmod(target_path, mode)
        except OSError:
            pass

    def current_usage_bytes(self) -> int:
        if not os.path.isdir(self.path):
            return 0
        total = 0
        for root, _dirs, files in os.walk(self.path):
            for fname in files:
                fpath = os.path.join(root, fname)
                try:
                    total += os.path.getsize(fpath)
                except OSError:
                    pass
        return total

    def write_secure_file(self, relative_name: str, content: bytes) -> str:
        if self.cleaned_up:
            raise RuntimeError("SecureTempWorkspace has already been cleaned up.")
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(relative_name)) or "artifact.bin"
        if self.current_usage_bytes() + len(content) > self.max_bytes:
            raise OSError(f"Temporary workspace storage limit ({self.max_bytes} bytes) exceeded.")
        full_path = os.path.join(self.path, safe_name)
        with open(full_path, "wb") as handle:
            handle.write(content)
        self._restrict_permissions(full_path, is_dir=False)
        self.files_created.append(full_path)
        return full_path

    def cleanup(self) -> None:
        """Overwrite and remove all temporary files in the workspace (#96, #101)."""
        if os.path.isdir(self.path):
            for root, _dirs, files in os.walk(self.path):
                for fname in files:
                    fpath = os.path.join(root, fname)
                    try:
                        size = os.path.getsize(fpath)
                        with open(fpath, "wb") as handle:
                            handle.write(b"\x00" * min(size, 65536))
                    except OSError:
                        pass
            shutil.rmtree(self.path, ignore_errors=True)
        self.cleaned_up = True

    def __enter__(self) -> "SecureTempWorkspace":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.cleanup()


def apply_report_access_controls(path: str, *, restrictive: bool = True) -> bool:
    """Apply restrictive owner-only file permissions (0o600) to reports containing findings (#97)."""
    if not path or not os.path.exists(path):
        return False
    if not restrictive:
        return True
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        return True
    except OSError:
        return False


def check_disk_space_budget(
    directory: str,
    *,
    required_free_bytes: int = MIN_REQUIRED_FREE_DISK_BYTES,
) -> Dict[str, Any]:
    """Verify sufficient free disk space before writing reports or screenshots (#103)."""
    target_dir = os.path.abspath(directory or ".")
    if not os.path.isdir(target_dir):
        target_dir = os.path.dirname(target_dir) or "."
    usage = shutil.disk_usage(target_dir)
    if usage.free < required_free_bytes:
        raise OSError(
            f"Insufficient free disk space in {target_dir}: {usage.free} bytes available, "
            f"{required_free_bytes} bytes required."
        )
    return {
        "directory": target_dir,
        "total_bytes": usage.total,
        "used_bytes": usage.used,
        "free_bytes": usage.free,
        "sufficient": True,
    }


class ResourceMonitor:
    """Monitors CPU time, memory footprint, and artifact disk consumption during a scan (#102)."""

    def __init__(self, *, max_artifact_bytes: int = MAX_TOTAL_ARTIFACT_BYTES) -> None:
        self.started_wall = time.monotonic()
        self.started_cpu = time.process_time()
        self.max_artifact_bytes = max_artifact_bytes
        self.artifact_bytes_written = 0

    def record_artifact_bytes(self, byte_count: int) -> None:
        if self.artifact_bytes_written + byte_count > self.max_artifact_bytes:
            raise OSError(
                f"Artifact storage limit ({self.max_artifact_bytes} bytes) exceeded."
            )
        self.artifact_bytes_written += max(0, int(byte_count))

    def snapshot(self) -> Dict[str, Any]:
        wall_elapsed = round(max(0.0, time.monotonic() - self.started_wall), 3)
        cpu_elapsed = round(max(0.0, time.process_time() - self.started_cpu), 3)
        rss_kb: Optional[int] = None
        try:
            import resource  # type: ignore

            usage = resource.getrusage(resource.RUSAGE_SELF)
            rss_kb = int(usage.ru_maxrss)
        except Exception:
            rss_kb = None
        return {
            "wall_seconds": wall_elapsed,
            "cpu_seconds": cpu_elapsed,
            "max_rss_kb": rss_kb,
            "artifact_bytes_written": self.artifact_bytes_written,
            "max_artifact_bytes": self.max_artifact_bytes,
        }


class AuditTrailLedger:
    """
    Tamper-evident, hash-chained audit trail recording operator identity, target,
    authorization reference, enabled modules, and assessment events (#98, #107).
    """

    def __init__(
        self,
        *,
        target: str = "unspecified",
        operator: Optional[str] = None,
        authorization_ref: Optional[str] = None,
        enabled_modules: Sequence[str] = (),
        integrity_key: Optional[bytes] = None,
        vault: Optional[CredentialVault] = None,
    ) -> None:
        self.target = target
        self.operator = operator or "unspecified"
        self.authorization_ref = authorization_ref or "unspecified"
        self.enabled_modules = tuple(sorted(set(enabled_modules)))
        self._hmac_key = integrity_key or os.urandom(32)
        self.vault = vault
        self.entries: List[Dict[str, Any]] = []
        self.record_event(
            "assessment_initialized",
            {
                "target": self.target,
                "operator": self.operator,
                "authorization_ref": self.authorization_ref,
                "enabled_modules": list(self.enabled_modules),
            },
        )

    def _compute_entry_hash(self, payload: Mapping[str, Any]) -> Tuple[str, str]:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        entry_hash = hashlib.sha256(canonical).hexdigest()
        sig = hmac.new(self._hmac_key, canonical, hashlib.sha256).hexdigest()
        return entry_hash, sig

    def record_event(self, event_type: str, details: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
        prev_hash = self.entries[-1]["entry_hash"] if self.entries else "0" * 64
        body = {
            "seq": len(self.entries) + 1,
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "event_type": str(event_type)[:80],
            "target": self.target,
            "operator": self.operator,
            "authorization_ref": self.authorization_ref,
            "details": dict(details or {}),
            "prev_hash": prev_hash,
        }
        entry_hash, sig = self._compute_entry_hash(body)
        record = {
            **body,
            "entry_hash": entry_hash,
            "hmac_signature": sig,
        }
        self.entries.append(record)
        return record

    def record(
        self,
        event_type: str,
        *,
        target: Optional[str] = None,
        details: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        if target and self.target == "unspecified":
            self.target = target
        return self.record_event(event_type, details)

    def verify_integrity(self) -> bool:
        """Verify the cryptographic hash chain and HMAC signatures across all audit entries (#107)."""
        expected_prev = "0" * 64
        for idx, entry in enumerate(self.entries, start=1):
            if entry.get("seq") != idx:
                return False
            if entry.get("prev_hash") != expected_prev:
                return False
            body = {
                k: v
                for k, v in entry.items()
                if k not in ("entry_hash", "hmac_signature")
            }
            computed_hash, computed_sig = self._compute_entry_hash(body)
            if not hmac.compare_digest(str(entry.get("entry_hash", "")), computed_hash):
                return False
            if not hmac.compare_digest(str(entry.get("hmac_signature", "")), computed_sig):
                return False
            expected_prev = computed_hash
        return True

    def save(self, path: str) -> str:
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        payload = {
            "target": self.target,
            "operator": self.operator,
            "authorization_ref": self.authorization_ref,
            "enabled_modules": list(self.enabled_modules),
            "integrity_verified": self.verify_integrity(),
            "entry_count": len(self.entries),
            "head_hash": self.entries[-1]["entry_hash"] if self.entries else "0" * 64,
            "entries": self.entries,
        }
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2)
        apply_report_access_controls(path, restrictive=True)
        return path

    def to_summary_dict(self) -> Dict[str, Any]:
        return {
            "operator": self.operator,
            "authorization_ref": self.authorization_ref,
            "enabled_modules": list(self.enabled_modules),
            "entry_count": len(self.entries),
            "integrity_verified": self.verify_integrity(),
            "head_hash": self.entries[-1]["entry_hash"] if self.entries else "0" * 64,
        }

    def to_dict(self) -> Dict[str, Any]:
        return self.to_summary_dict()


def _parse_version_tuple(raw_ver: str) -> Tuple[int, ...]:
    nums = [int(part) for part in re.findall(r"\d+", str(raw_ver or ""))[:4]]
    return tuple(nums) if nums else (0,)


def audit_dependencies(
    installed_overrides: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """
    Inspect installed Python dependencies against minimum safe versions and
    known security advisories (#105).
    """
    packages_checked: List[Dict[str, Any]] = []
    vulnerable_packages: List[Dict[str, Any]] = []

    for pkg_name, (min_ver, advisory_note) in sorted(_DEPENDENCY_SECURITY_BASELINES.items()):
        installed_str: Optional[str] = None
        if installed_overrides is not None and pkg_name in installed_overrides:
            installed_str = installed_overrides[pkg_name]
        else:
            try:
                installed_str = importlib.metadata.version(pkg_name)
            except importlib.metadata.PackageNotFoundError:
                installed_str = None

        if installed_str is None:
            packages_checked.append(
                {
                    "package": pkg_name,
                    "installed_version": None,
                    "minimum_safe_version": ".".join(map(str, min_ver)),
                    "status": "not_installed",
                }
            )
            continue

        ver_tuple = _parse_version_tuple(installed_str)
        is_safe = ver_tuple >= min_ver
        entry = {
            "package": pkg_name,
            "installed_version": installed_str,
            "minimum_safe_version": ".".join(map(str, min_ver)),
            "status": "safe" if is_safe else "vulnerable",
            "advisory": None if is_safe else advisory_note,
        }
        packages_checked.append(entry)
        if not is_safe:
            vulnerable_packages.append(entry)

    return {
        "all_safe": len(vulnerable_packages) == 0,
        "packages_checked": packages_checked,
        "vulnerable_packages": vulnerable_packages,
    }


@dataclass(frozen=True)
class CollectedEvidence:
    """Redacted request, response, DOM, and screenshot evidence bundle (#111)."""

    request_method: str
    request_url: str
    status_code: Optional[int] = None
    request_headers: Mapping[str, str] = field(default_factory=dict)
    response_headers: Mapping[str, str] = field(default_factory=dict)
    response_excerpt: str = ""
    dom_selector: Optional[str] = None
    screenshot_path: Optional[str] = None
    notes: str = ""

    def to_evidence_map(self, vault: Optional[CredentialVault] = None) -> Dict[str, str]:
        redact = vault.redact_text if vault is not None else _default_redact
        out: Dict[str, str] = {
            "request": f"{self.request_method.upper()} {redact(self.request_url)}"[:512],
        }
        if self.status_code is not None:
            out["status_code"] = str(self.status_code)
        if self.request_headers:
            req_hdrs = ", ".join(
                f"{k}: {redact(v)}" for k, v in list(self.request_headers.items())[:10]
            )
            if req_hdrs:
                out["request_headers"] = req_hdrs[:1024]
        if self.response_headers:
            resp_hdrs = ", ".join(
                f"{k}: {redact(v)}" for k, v in list(self.response_headers.items())[:10]
            )
            if resp_hdrs:
                out["response_headers"] = resp_hdrs[:1024]
        if self.response_excerpt:
            out["response_excerpt"] = redact(self.response_excerpt)[:1024]
        if self.dom_selector:
            out["dom_selector"] = redact(self.dom_selector)[:256]
        if self.screenshot_path:
            out["screenshot_artifact"] = os.path.basename(self.screenshot_path)[:256]
        if self.notes:
            out["notes"] = redact(self.notes)[:1024]
        return out


def _default_redact(text: Any) -> str:
    out = str(text or "")
    for pattern, replacement in _STD_REDACT_PATTERNS:
        out = pattern.sub(replacement, out)
    return out


class EvidenceCollector:
    """Builds redacted, reproducible evidence dictionaries for findings (#109, #110, #111)."""

    def __init__(
        self,
        *,
        vault: Optional[CredentialVault] = None,
        workspace: Optional[SecureTempWorkspace] = None,
        resource_monitor: Optional[ResourceMonitor] = None,
    ) -> None:
        self.vault = vault or CredentialVault()
        self.workspace = workspace
        self.resource_monitor = resource_monitor or ResourceMonitor()
        self.records: List[CollectedEvidence] = []

    def capture_http_exchange(
        self,
        *,
        method: str,
        url: str,
        response: Any = None,
        request_headers: Optional[Mapping[str, str]] = None,
        notes: str = "",
        dom_selector: Optional[str] = None,
        screenshot_bytes: Optional[bytes] = None,
        screenshot_name: Optional[str] = None,
    ) -> Dict[str, str]:
        status_code = getattr(response, "status_code", None) if response is not None else None
        resp_headers: Dict[str, str] = {}
        excerpt = ""
        if response is not None:
            raw_hdrs = getattr(response, "headers", None) or {}
            for k, v in list(raw_hdrs.items())[:12]:
                resp_headers[str(k)] = self.vault.redact_text(str(v))[:256]
            raw_text = getattr(response, "text", "") or ""
            excerpt = self.vault.redact_text(raw_text.strip()[:512])

        saved_screenshot: Optional[str] = None
        if screenshot_bytes and self.workspace is not None:
            self.resource_monitor.record_artifact_bytes(len(screenshot_bytes))
            fname = screenshot_name or f"evidence_{len(self.records) + 1}.png"
            saved_screenshot = self.workspace.write_secure_file(fname, screenshot_bytes)

        item = CollectedEvidence(
            request_method=method,
            request_url=self.vault.redact_text(url),
            status_code=status_code,
            request_headers={
                str(k): self.vault.redact_text(str(v))
                for k, v in (request_headers or {}).items()
            },
            response_headers=resp_headers,
            response_excerpt=excerpt,
            dom_selector=dom_selector,
            screenshot_path=saved_screenshot,
            notes=self.vault.redact_text(notes),
        )
        if len(self.records) < 200:
            self.records.append(item)
        return item.to_evidence_map(self.vault)


def compute_risk_priority(finding: Finding) -> Dict[str, Any]:
    """
    Calculate a practical risk-prioritization score (0-100) and remediation band
    using severity, confidence, verification tier, and category impact (#118).
    """
    sev_base = {
        Severity.CRITICAL: 70,
        Severity.HIGH: 55,
        Severity.MEDIUM: 35,
        Severity.LOW: 15,
        Severity.INFORMATIONAL: 5,
    }[finding.severity]

    conf_bonus = {
        Confidence.HIGH: 15,
        Confidence.MEDIUM: 8,
        Confidence.LOW: 2,
    }[finding.confidence]

    tier = classify_verification_tier(finding)
    tier_bonus = {
        "confirmed": 15,
        "strongly_suspected": 10,
        "potential": 4,
        "requires_manual_validation": 2,
        "informational": 0,
    }.get(tier, 0)

    score = min(100, sev_base + conf_bonus + tier_bonus)
    if finding.severity == Severity.INFORMATIONAL:
        score = min(score, 15)

    if score >= 80:
        band = "P1-Immediate"
    elif score >= 60:
        band = "P2-High"
    elif score >= 38:
        band = "P3-Medium"
    elif score >= 16:
        band = "P4-Low"
    else:
        band = "P5-Informational"

    return {
        "finding_id": finding.finding_id,
        "title": finding.title,
        "severity": finding.severity.value,
        "confidence": finding.confidence.value,
        "verification_tier": tier,
        "score": score,
        "risk_score": score,
        "priority_band": band,
    }


def save_recovery_checkpoint(
    workspace: SecureTempWorkspace,
    *,
    target: str,
    structured_findings: Sequence[Finding],
    completed_stages: Sequence[str],
    aborted_reason: Optional[str] = None,
) -> str:
    """
    Persist a sanitized partial-scan recovery checkpoint so findings survive
    unexpected crashes or interruptions (#99, #100, #108).
    """
    payload = {
        "target": target,
        "saved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "completed_stages": list(completed_stages),
        "aborted_reason": aborted_reason,
        "findings_count": len(structured_findings),
        "findings": [f.to_dict() for f in structured_findings],
    }
    raw_bytes = json.dumps(payload, indent=2).encode("utf-8")
    return workspace.write_secure_file("partial_recovery_checkpoint.json", raw_bytes)


def load_recovery_checkpoint(path: str) -> Dict[str, Any]:
    """Load and validate a partial recovery checkpoint file (#99, #100, #108)."""
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ValueError("Invalid recovery checkpoint payload.")
    return data
