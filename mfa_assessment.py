"""Multi-Factor Authentication (MFA) configuration and security assessment module (Part A Section 2).

Implements capabilities #9-#12:
9. Standard RFC 6238 TOTP authentication code generation for authorized test accounts
10. Manual OTP input support via operator callback/prompt
11. Configurable multi-step MFA workflows
12. Controlled MFA failure detection:
    - Step-skip / missing MFA enforcement on protected post-MFA routes
    - Expired TOTP window acceptance verification
    - Single-code OTP replay protection check
    - Post-MFA session rotation and recovery route hygiene

SAFETY INVARIANT:
Performs strictly controlled verification using a single approved test identity and
never executes brute-force OTP guessing or unauthorized account intrusion.
"""

import base64
from dataclasses import dataclass, field
import hashlib
import hmac
import struct
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from evidence import CredentialVault, EvidenceCollector
from findings import Confidence, Finding, FindingCategory, Severity, ValidationStatus, create_finding
from network_containment import ActiveSafetyController
from scope import ScopePolicy


def generate_totp(
    secret_base32: str,
    *,
    timestamp: Optional[float] = None,
    period: int = 30,
    digits: int = 6,
    algorithm: str = "sha1",
) -> str:
    """
    Generate an RFC 6238 TOTP code using standard library HMAC (#9).
    Supports Base32 secrets with or without padding/spaces.
    """
    if period <= 0:
        raise ValueError("TOTP period must be positive.")
    if not (6 <= digits <= 10):
        raise ValueError("TOTP digits must be between 6 and 10.")

    cleaned = "".join(ch for ch in (secret_base32 or "").strip().upper() if not ch.isspace() and ch != "-")
    if not cleaned:
        raise ValueError("TOTP secret must be a non-empty Base32 string.")
    pad_len = (-len(cleaned)) % 8
    padded = cleaned + ("=" * pad_len)
    try:
        key = base64.b32decode(padded, casefold=True)
    except Exception as err:
        raise ValueError("Invalid Base32 TOTP secret.") from err

    now = time.time() if timestamp is None else float(timestamp)
    counter = int(now // period)
    counter_bytes = struct.pack(">Q", counter)

    digest_mod = {
        "sha1": hashlib.sha1,
        "sha256": hashlib.sha256,
        "sha512": hashlib.sha512,
    }.get(algorithm.lower())
    if digest_mod is None:
        raise ValueError(f"Unsupported TOTP HMAC algorithm: {algorithm!r}")

    mac = hmac.new(key, counter_bytes, digest_mod).digest()
    offset = mac[-1] & 0x0F
    binary = struct.unpack(">I", mac[offset : offset + 4])[0] & 0x7FFFFFFF
    code_int = binary % (10 ** digits)
    return str(code_int).zfill(digits)


@dataclass
class MFAWorkflowConfig:
    """Configuration for an authorized MFA workflow assessment (#11)."""

    account_label: str
    primary_login_path: str = "/login"
    mfa_verify_path: str = "/mfa/verify"
    protected_post_mfa_path: str = "/account/dashboard"
    recovery_path: Optional[str] = "/mfa/recovery"
    otp_field_name: str = "otp_code"
    delivery_mode: str = "totp"  # "totp" | "manual"
    totp_secret: Optional[str] = None
    totp_period: int = 30
    totp_digits: int = 6
    pre_mfa_cookies: Dict[str, str] = field(default_factory=dict)
    pre_mfa_headers: Dict[str, str] = field(default_factory=dict)
    expected_protected_marker: Optional[str] = None
    check_step_skip: bool = True
    check_expired_otp: bool = True
    check_otp_replay: bool = True


def resolve_otp_code(
    config: MFAWorkflowConfig,
    *,
    vault: Optional[CredentialVault] = None,
    manual_prompt_fn: Optional[Callable[[str], str]] = None,
    timestamp: Optional[float] = None,
) -> str:
    """Resolve an OTP code via TOTP generation (#9) or operator manual input (#10)."""
    mode = (config.delivery_mode or "totp").strip().lower()
    if mode == "totp":
        if not config.totp_secret:
            raise ValueError("MFAWorkflowConfig with delivery_mode='totp' requires a totp_secret.")
        code = generate_totp(
            config.totp_secret,
            timestamp=timestamp,
            period=config.totp_period,
            digits=config.totp_digits,
        )
        if vault is not None:
            vault.register_sensitive_value(config.totp_secret)
            vault.register_sensitive_value(code)
        return code

    if mode == "manual":
        if manual_prompt_fn is None:
            raise ValueError("Manual OTP mode requires a manual_prompt_fn callback.")
        raw_code = manual_prompt_fn(f"Enter manual OTP code for authorized account '{config.account_label}': ")
        code = (raw_code or "").strip()
        if not code:
            raise ValueError("No manual OTP code was supplied.")
        if vault is not None:
            vault.register_sensitive_value(code)
        return code

    raise ValueError(f"Unsupported MFA delivery_mode: {config.delivery_mode!r}")


class MFAAssessmentEngine:
    """
    Executes controlled, non-destructive MFA enforcement, session handling,
    OTP expiration, replay protection, and recovery mechanism checks (#9-#12).
    """

    def __init__(
        self,
        *,
        scope_policy: ScopePolicy,
        base_url: str,
        request_fn: Callable[..., Any],
        safety_controller: Optional[ActiveSafetyController] = None,
        vault: Optional[CredentialVault] = None,
        evidence_collector: Optional[EvidenceCollector] = None,
    ) -> None:
        self.scope_policy = scope_policy
        self.base_url = base_url
        self.request_fn = request_fn
        self.safety = safety_controller
        self.vault = vault or CredentialVault()
        self.evidence = evidence_collector or EvidenceCollector(vault=self.vault)
        self.findings: List[Finding] = []

    def _build_pre_mfa_headers(self, config: MFAWorkflowConfig) -> Dict[str, str]:
        headers = {
            str(k): str(v)
            for k, v in (config.pre_mfa_headers or {}).items()
            if str(k).strip().lower() != "host"
        }
        if config.pre_mfa_cookies:
            for cval in config.pre_mfa_cookies.values():
                self.vault.register_sensitive_value(cval)
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in config.pre_mfa_cookies.items())
        return headers

    def assess_mfa_workflow(
        self,
        config: MFAWorkflowConfig,
        *,
        manual_prompt_fn: Optional[Callable[[str], str]] = None,
        reference_timestamp: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Run controlled MFA enforcement and token hygiene checks (#11, #12)."""
        if self.safety is not None:
            self.safety.require_module_permission("mfa_testing")

        mfa_verify_url = self.scope_policy.validate_form_action(config.mfa_verify_path, self.base_url)
        protected_url = self.scope_policy.validate_api_endpoint(config.protected_post_mfa_path, base_url=self.base_url)
        pre_headers = self._build_pre_mfa_headers(config)
        now = time.time() if reference_timestamp is None else float(reference_timestamp)

        step_skip_blocked = True
        expired_otp_rejected = True
        replay_otp_rejected = True
        mfa_completed = False

        # 1. MFA Step-Skip Check: Try accessing post-MFA protected route with pre-MFA session only
        if config.check_step_skip:
            skip_resp = self.request_fn("GET", protected_url, headers=pre_headers)
            skip_status = int(getattr(skip_resp, "status_code", 0))
            skip_body = (getattr(skip_resp, "text", "") or "").strip()
            marker_ok = (
                config.expected_protected_marker in skip_body
                if config.expected_protected_marker
                else (skip_status == 200)
            )
            if skip_status == 200 and marker_ok:
                step_skip_blocked = False
                ev = self.evidence.capture_http_exchange(
                    method="GET",
                    url=protected_url,
                    response=skip_resp,
                    notes="Protected post-MFA resource was accessible using pre-MFA session before OTP verification",
                )
                ev["mfa_check"] = "step_skip_enforcement"
                self.findings.append(
                    create_finding(
                        title=f"MFA enforcement bypass via direct access to {config.protected_post_mfa_path}",
                        description=(
                            f"Using only a pre-MFA session for account '{config.account_label}', "
                            f"a direct request to {config.protected_post_mfa_path} succeeded with HTTP 200 "
                            "without completing the MFA verification step."
                        ),
                        category=FindingCategory.MFA,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        cwe="CWE-287",
                        affected_url=protected_url,
                        http_method="GET",
                        evidence=ev,
                        expected_behavior="Protected routes require a fully MFA-verified session and reject pre-MFA partial sessions.",
                        observed_behavior=f"GET {config.protected_post_mfa_path} returned HTTP 200 prior to MFA verification.",
                        potential_impact="An attacker with only primary credentials can bypass second-factor authentication altogether.",
                        remediation="Track MFA completion state server-side and deny access to protected routes until MFA is verified.",
                        validation_status=ValidationStatus.CONFIRMED,
                        deduplication_key=f"mfa_step_skip:{config.protected_post_mfa_path}",
                    )
                )

        # 2. Expired OTP Window Check (TOTP mode only, single deterministic probe at t - 180s)
        if config.check_expired_otp and config.delivery_mode.lower() == "totp" and config.totp_secret:
            expired_code = generate_totp(
                config.totp_secret,
                timestamp=now - 180.0,
                period=config.totp_period,
                digits=config.totp_digits,
            )
            self.vault.register_sensitive_value(expired_code)
            exp_resp = self.request_fn(
                "POST",
                mfa_verify_url,
                data={config.otp_field_name: expired_code},
                headers=pre_headers,
            )
            exp_status = int(getattr(exp_resp, "status_code", 0))
            if exp_status == 200:
                expired_otp_rejected = False
                ev = self.evidence.capture_http_exchange(
                    method="POST",
                    url=mfa_verify_url,
                    response=exp_resp,
                    notes="Expired TOTP code (t - 180s) was accepted with HTTP 200",
                )
                ev["mfa_check"] = "expired_totp_window"
                self.findings.append(
                    create_finding(
                        title=f"MFA endpoint accepts expired TOTP code ({config.mfa_verify_path})",
                        description=(
                            f"The MFA verification endpoint {config.mfa_verify_path} accepted a TOTP code "
                            "generated 180 seconds in the past with HTTP 200."
                        ),
                        category=FindingCategory.MFA,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        cwe="CWE-613",
                        affected_url=mfa_verify_url,
                        http_method="POST",
                        evidence=ev,
                        expected_behavior="TOTP verification restricts clock-drift tolerance to at most +/- 1 time step (30s).",
                        observed_behavior="TOTP code from 6 time steps in the past (t - 180s) returned HTTP 200.",
                        potential_impact="Excessive OTP validity windows increase the window for shoulder-surfing or token interception.",
                        remediation="Restrict TOTP time-step window validation to at most 1 adjacent 30-second window.",
                        validation_status=ValidationStatus.CONFIRMED,
                        deduplication_key=f"mfa_expired_totp:{config.mfa_verify_path}",
                    )
                )

        # 3. Valid OTP Submission & Replay Protection Check (single replay of the used code)
        valid_code = resolve_otp_code(
            config,
            vault=self.vault,
            manual_prompt_fn=manual_prompt_fn,
            timestamp=now,
        )
        first_resp = self.request_fn(
            "POST",
            mfa_verify_url,
            data={config.otp_field_name: valid_code},
            headers=pre_headers,
        )
        first_status = int(getattr(first_resp, "status_code", 0))
        if 200 <= first_status < 400:
            mfa_completed = True
            # Check whether session identifier was rotated on MFA elevation
            set_cookie_hdr = (getattr(first_resp, "headers", {}) or {}).get("Set-Cookie", "")
            if config.pre_mfa_cookies and not set_cookie_hdr:
                ev = self.evidence.capture_http_exchange(
                    method="POST",
                    url=mfa_verify_url,
                    response=first_resp,
                    notes="MFA verification succeeded without issuing a rotated session cookie",
                )
                self.findings.append(
                    create_finding(
                        title=f"Session identifier not rotated upon MFA verification ({config.mfa_verify_path})",
                        description=(
                            f"Completing MFA verification at {config.mfa_verify_path} succeeded without issuing "
                            "a new rotated session cookie via Set-Cookie."
                        ),
                        category=FindingCategory.MFA,
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        cwe="CWE-384",
                        affected_url=mfa_verify_url,
                        http_method="POST",
                        evidence=ev,
                        expected_behavior="Session identifiers rotate whenever privilege or authentication assurance elevates (login/MFA).",
                        observed_behavior="No Set-Cookie session rotation header was observed on successful MFA response.",
                        potential_impact="Reusing the pre-MFA session token after MFA completion can increase session fixation exposure.",
                        remediation="Regenerate the session identifier upon successful MFA verification.",
                        validation_status=ValidationStatus.STRONGLY_SUSPECTED,
                        deduplication_key=f"mfa_session_rotation:{config.mfa_verify_path}",
                    )
                )

            if config.check_otp_replay:
                replay_resp = self.request_fn(
                    "POST",
                    mfa_verify_url,
                    data={config.otp_field_name: valid_code},
                    headers=pre_headers,
                )
                replay_status = int(getattr(replay_resp, "status_code", 0))
                if replay_status == 200:
                    replay_otp_rejected = False
                    ev = self.evidence.capture_http_exchange(
                        method="POST",
                        url=mfa_verify_url,
                        response=replay_resp,
                        notes="Previously consumed OTP code was accepted a second time",
                    )
                    ev["mfa_check"] = "otp_replay_protection"
                    self.findings.append(
                        create_finding(
                            title=f"MFA endpoint permits OTP code replay ({config.mfa_verify_path})",
                            description=(
                                f"After a one-time password was consumed at {config.mfa_verify_path}, "
                                "re-submitting the identical OTP code a second time within the same time window "
                                "was accepted with HTTP 200."
                            ),
                            category=FindingCategory.MFA,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            cwe="CWE-294",
                            affected_url=mfa_verify_url,
                            http_method="POST",
                            evidence=ev,
                            expected_behavior="Each TOTP/OTP code can be used at most once per user per time step.",
                            observed_behavior=f"Second submission of consumed OTP code at {config.mfa_verify_path} returned HTTP 200.",
                            potential_impact="An intercepted OTP code can be replayed by an attacker within its validity window.",
                            remediation="Record the last accepted OTP time-step counter per account and reject any reuse of that counter or code.",
                            validation_status=ValidationStatus.CONFIRMED,
                            deduplication_key=f"mfa_otp_replay:{config.mfa_verify_path}",
                        )
                    )

        # 4. Passive Recovery Mechanism Hygiene Check (GET only, never brute-forcing recovery codes)
        if config.recovery_path:
            rec_url = self.scope_policy.validate_api_endpoint(config.recovery_path, base_url=self.base_url)
            rec_resp = self.request_fn("GET", rec_url, headers=pre_headers)
            rec_status = int(getattr(rec_resp, "status_code", 0))
            rec_hdrs = {str(k).lower(): str(v) for k, v in (getattr(rec_resp, "headers", {}) or {}).items()}
            if rec_status == 200 and not any("ratelimit" in k or k == "retry-after" for k in rec_hdrs):
                ev = self.evidence.capture_http_exchange(
                    method="GET",
                    url=rec_url,
                    response=rec_resp,
                    notes="MFA recovery endpoint did not advertise rate-limit headers",
                )
                self.findings.append(
                    create_finding(
                        title=f"MFA recovery endpoint lacks visible rate-limit headers ({config.recovery_path})",
                        description=(
                            f"The MFA recovery endpoint {config.recovery_path} responded with HTTP 200 "
                            "without advertising RateLimit or Retry-After headers."
                        ),
                        category=FindingCategory.MFA,
                        severity=Severity.INFORMATIONAL,
                        confidence=Confidence.LOW,
                        cwe="CWE-307",
                        affected_url=rec_url,
                        http_method="GET",
                        evidence=ev,
                        expected_behavior="MFA recovery endpoints enforce strict lockout and rate-limiting controls.",
                        observed_behavior="No RateLimit-* or X-RateLimit-* headers were observed on the recovery endpoint.",
                        potential_impact="Weakly throttled MFA recovery flows can become the weakest link in multi-factor authentication.",
                        remediation="Verify strict rate limiting, high-entropy recovery codes, and user notifications on MFA recovery.",
                        validation_status=ValidationStatus.REQUIRES_MANUAL_VALIDATION,
                        deduplication_key=f"mfa_recovery_hygiene:{config.recovery_path}",
                    )
                )

        return {
            "account_label": config.account_label,
            "mfa_completed": mfa_completed,
            "step_skip_blocked": step_skip_blocked,
            "expired_otp_rejected": expired_otp_rejected,
            "replay_otp_rejected": replay_otp_rejected,
            "findings_recorded": len(self.findings),
        }
