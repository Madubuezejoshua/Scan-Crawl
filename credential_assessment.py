"""Credential classification, false-positive reduction, and authorized credential verification (Part A Section 8).

Implements capabilities #52-#55:
- Credential classification (#52)
- Entropy and context-aware false-positive reduction (#53)
- Authorized credential verification against explicitly approved in-scope mechanisms (#54)
- Redacted credential exposure reporting (#55)

SAFETY INVARIANT:
Never attempts discovered credentials against arbitrary accounts or external/unrelated services.
"""

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import math
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from findings import Confidence, Finding, FindingCategory, Severity, ValidationStatus, create_finding
from scope import ScopePolicy, ScopeViolation

_CREDENTIAL_FAMILY_RULES: Tuple[Tuple[str, str, str, re.Pattern], ...] = (
    ("aws_access_key_id", "AWS IAM Access Key ID", "high_signal", re.compile(r"^(?:AKIA|ASIA)[0-9A-Z]{16}$")),
    ("github_pat", "GitHub Personal Access Token", "high_signal", re.compile(r"^(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|^github_pat_[A-Za-z0-9_]{20,}$")),
    ("slack_token", "Slack API Token", "high_signal", re.compile(r"^xox[baprs]-[0-9A-Za-z-]{10,}$")),
    ("stripe_live_secret", "Stripe Live Secret Key", "high_signal", re.compile(r"^(?:sk|rk)_live_[0-9A-Za-z]{16,}$")),
    ("stripe_test_secret", "Stripe Test Secret Key", "test_key", re.compile(r"^(?:sk|rk)_test_[0-9A-Za-z]{16,}$")),
    ("google_api_key", "Google Cloud / Maps API Key", "high_signal", re.compile(r"^AIza[0-9A-Za-z_-]{35}$")),
    ("jwt_bearer_token", "JSON Web Token (JWT)", "high_signal", re.compile(r"^eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,}$")),
    ("private_key_pem", "PEM Private Key Block", "high_signal", re.compile(r"^-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY")),
    ("db_connection_uri", "Database Connection URI with Credentials", "high_signal", re.compile(r"^(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?)://[^\s/'\":@]{1,64}:[^\s/'\"@]{4,128}@", re.I)),
)

_KNOWN_PLACEHOLDER_MARKERS = (
    "example",
    "placeholder",
    "your_api_key",
    "your-api-key",
    "changeme",
    "replace_me",
    "insert_key_here",
    "dummy",
    "sample",
    "test_key",
    "testkey",
    "xxxx",
    "00000000",
    "12345678",
    "abcdefgh",
    "akiaiosfodnn7example",
    "wjalrxutnfemi/k7mdeng/bpxrficyexamplekey",
    "todo",
    "redacted",
    "null",
    "undefined",
)

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)


def calculate_shannon_entropy(value: str) -> float:
    """Compute Shannon entropy in bits per character (#53)."""
    if not value:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    length = float(len(value))
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return round(entropy, 3)


def redact_credential_preview(raw_value: str) -> str:
    """Return a zero-knowledge redacted fingerprint string (#55)."""
    cleaned = str(raw_value or "")
    digest = hashlib.sha256(cleaned.encode("utf-8", errors="ignore")).hexdigest()[:8]
    return f"<redacted:len={len(cleaned)},sha256_prefix={digest}>"


@dataclass(frozen=True)
class CredentialClassification:
    """Structured classification of a potential credential (#52, #53, #55)."""

    credential_type: str
    display_family: str
    signal_tier: str  # "high_signal" | "heuristic" | "test_key" | "placeholder_filtered"
    is_likely_placeholder: bool
    shannon_entropy: float
    value_length: int
    redacted_fingerprint: str
    source_location: str
    structural_notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "credential_type": self.credential_type,
            "display_family": self.display_family,
            "signal_tier": self.signal_tier,
            "is_likely_placeholder": self.is_likely_placeholder,
            "shannon_entropy": self.shannon_entropy,
            "value_length": self.value_length,
            "redacted_fingerprint": self.redacted_fingerprint,
            "source_location": self.source_location,
            "structural_notes": self.structural_notes,
        }


def is_likely_false_positive_credential(candidate: str, label: str = "") -> Tuple[bool, str]:
    """
    Distinguish likely placeholders, examples, UUIDs, and low-entropy constants
    from possible genuine secrets (#53, #109).
    """
    cleaned = (candidate or "").strip()
    if len(cleaned) < 6:
        return True, "value shorter than minimum secret threshold"
    lowered = cleaned.lower()
    if _UUID_RE.fullmatch(cleaned):
        return True, "standard RFC 4122 UUID identifier"
    for marker in _KNOWN_PLACEHOLDER_MARKERS:
        if marker in lowered:
            return True, f"contains placeholder marker '{marker}'"
    if len(set(lowered)) <= 3:
        return True, "repetitive character sequence"
    if lowered.startswith(("http://", "https://", "/", "./", "../")) and "@" not in lowered:
        return True, "URL or file path rather than secret"

    entropy = calculate_shannon_entropy(cleaned)
    # High-signal prefix formats (e.g. AKIA..., ghp_..., -----BEGIN...) have structural validity
    for _ctype, _family, tier, regex in _CREDENTIAL_FAMILY_RULES:
        if regex.search(cleaned):
            if tier == "test_key":
                return True, "explicitly designated sandbox/test key prefix"
            return False, "matches high-signal provider format"

    # Generic heuristic assignments require adequate entropy
    if entropy < 2.8 and len(cleaned) < 24:
        return True, f"low Shannon entropy ({entropy:.2f} bits/char)"
    return False, ""


def _inspect_jwt_structure(token: str) -> str:
    parts = token.split(".")
    if len(parts) != 3:
        return ""
    notes: List[str] = []
    try:
        hdr_pad = parts[0] + "=" * (-len(parts[0]) % 4)
        hdr = json.loads(base64.urlsafe_b64decode(hdr_pad.encode("ascii")).decode("utf-8"))
        if isinstance(hdr, dict) and hdr.get("alg"):
            notes.append(f"alg={hdr.get('alg')}")
    except Exception:
        pass
    try:
        pay_pad = parts[1] + "=" * (-len(parts[1]) % 4)
        payload = json.loads(base64.urlsafe_b64decode(pay_pad.encode("ascii")).decode("utf-8"))
        if isinstance(payload, dict):
            if "exp" in payload:
                notes.append("has_exp=true")
            else:
                notes.append("has_exp=false")
    except Exception:
        pass
    return ", ".join(notes)


def classify_credential_candidate(
    raw_value: str,
    *,
    pattern_hint: str = "generic_secret",
    source_location: str = "",
) -> CredentialClassification:
    """Classify a candidate credential and evaluate false-positive likelihood (#52, #53)."""
    cleaned = (raw_value or "").strip()
    entropy = calculate_shannon_entropy(cleaned)
    fp, fp_reason = is_likely_false_positive_credential(cleaned, label=pattern_hint)

    matched_type = pattern_hint or "generic_secret"
    display_family = "Generic Secret / Token"
    signal_tier = "heuristic"
    structural_notes = fp_reason

    for ctype, family, tier, regex in _CREDENTIAL_FAMILY_RULES:
        if regex.search(cleaned):
            matched_type = ctype
            display_family = family
            signal_tier = tier
            if ctype == "jwt_bearer_token":
                structural_notes = _inspect_jwt_structure(cleaned)
            break

    if fp:
        signal_tier = "placeholder_filtered" if signal_tier != "test_key" else "test_key"

    return CredentialClassification(
        credential_type=matched_type,
        display_family=display_family,
        signal_tier=signal_tier,
        is_likely_placeholder=fp,
        shannon_entropy=entropy,
        value_length=len(cleaned),
        redacted_fingerprint=redact_credential_preview(cleaned),
        source_location=source_location,
        structural_notes=structural_notes,
    )


@dataclass(frozen=True)
class SuppliedCredentialSpec:
    """
    Explicitly supplied company credential authorized for verification against
    an approved in-scope verification endpoint (#54).
    """

    credential_label: str
    credential_type: str  # "bearer" | "api_key" | "basic" | "header"
    secret_value: str
    verification_path: str = "/api/auth/verify"
    header_name: str = "Authorization"
    expected_valid_statuses: Tuple[int, ...] = (200, 204)
    is_discovered_from_response: bool = False


def verify_authorized_supplied_credential(
    spec: SuppliedCredentialSpec,
    *,
    scope_policy: ScopePolicy,
    base_url: str,
    request_fn: Callable[..., Any],
) -> Dict[str, Any]:
    """
    Verify an explicitly supplied company credential against an approved in-scope
    endpoint (#54).

    STRICT SAFETY POLICY:
    - Refuses any credential where `is_discovered_from_response=True`.
    - Enforces `scope_policy.validate_api_endpoint` so verification never contacts
      unrelated or third-party hosts.
    """
    if spec.is_discovered_from_response:
        raise ScopeViolation(
            "Discovered credentials from target responses must never be automatically tested against accounts or services."
        )
    if not spec.secret_value or not spec.secret_value.strip():
        raise ValueError("Supplied credential secret_value must be non-empty.")

    target_url = scope_policy.validate_api_endpoint(spec.verification_path, base_url=base_url)

    ctype = spec.credential_type.strip().lower()
    headers: Dict[str, str] = {}
    if ctype == "bearer":
        headers["Authorization"] = f"Bearer {spec.secret_value}"
    elif ctype == "api_key":
        hdr = spec.header_name if spec.header_name and spec.header_name.lower() != "authorization" else "X-Api-Key"
        headers[hdr] = spec.secret_value
    elif ctype == "basic":
        encoded = base64.b64encode(spec.secret_value.encode("utf-8")).decode("ascii")
        headers["Authorization"] = f"Basic {encoded}"
    else:
        headers[spec.header_name or "X-Auth-Token"] = spec.secret_value

    response = request_fn("GET", target_url, headers=headers)
    status_code = int(getattr(response, "status_code", 0))
    is_active = status_code in spec.expected_valid_statuses

    return {
        "credential_label": spec.credential_label,
        "credential_type": ctype,
        "verification_url": target_url,
        "status_code": status_code,
        "is_valid_and_active": is_active,
        "redacted_fingerprint": redact_credential_preview(spec.secret_value),
    }


def build_credential_exposure_finding(
    classification: CredentialClassification,
    *,
    affected_url: str,
) -> Optional[Finding]:
    """
    Build a redacted credential exposure finding (#55), or return None if the
    candidate was filtered out as a placeholder/false positive (#53).
    """
    if classification.is_likely_placeholder:
        return None

    is_high = classification.signal_tier == "high_signal"
    severity = Severity.MEDIUM if is_high else Severity.LOW
    confidence = Confidence.MEDIUM if is_high else Confidence.LOW

    return create_finding(
        title=f"Potential exposed credential: {classification.display_family}",
        description=(
            f"Static inspection identified a {classification.display_family} pattern "
            f"({classification.credential_type}) at {classification.source_location}. "
            "The raw value was redacted and was not tested against any service."
        ),
        category=FindingCategory.SECRET,
        severity=severity,
        confidence=confidence,
        cwe="CWE-798",
        affected_url=affected_url,
        http_method="GET",
        evidence={
            "credential_type": classification.credential_type,
            "display_family": classification.display_family,
            "signal_tier": classification.signal_tier,
            "shannon_entropy": str(classification.shannon_entropy),
            "value_length": str(classification.value_length),
            "redacted_value": classification.redacted_fingerprint,
            "source_location": classification.source_location,
            "tested_against_services": "false",
        },
        expected_behavior="Credentials, API keys, and private keys are never embedded in client-facing responses.",
        observed_behavior=(
            f"Matched {classification.display_family} pattern ({classification.redacted_fingerprint}) "
            f"with entropy {classification.shannon_entropy} bits/char."
        ),
        potential_impact=(
            "If genuine and active, exposed credentials could allow unauthorized API or infrastructure access."
        ),
        remediation="Verify whether the credential is genuine, revoke/rotate it immediately if active, and move secrets to server-side secret storage.",
        validation_status=ValidationStatus.REQUIRES_MANUAL_VALIDATION,
        deduplication_key=f"cred:{classification.credential_type}:{classification.source_location}",
    )
