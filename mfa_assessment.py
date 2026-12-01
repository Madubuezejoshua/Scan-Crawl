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

    def assess_mfa_enforcement_across_routes(
        self,
        config: MFAWorkflowConfig,
        protected_routes: Sequence[str],
    ) -> Dict[str, Any]:
        """
        Verify MFA enforcement across multiple protected routes using a pre-MFA session
        (after password authentication, before MFA verification) (Section 4 #1, #2, #3).
        """
        if self.safety is not None:
            self.safety.require_module_permission("mfa_testing")

        pre_headers = self._build_pre_mfa_headers(config)
        route_results: List[Dict[str, Any]] = []
        control_records: List[Dict[str, Any]] = []
        bypasses_found = 0

        if not config.pre_mfa_cookies and not config.pre_mfa_headers:
            prereq_msg = (
                f"MFA route enforcement test for '{config.account_label}' requires a pre-MFA authenticated "
                "session (cookies or token after primary password login)."
            )
            for route_path in protected_routes:
                control_records.append(
                    {
                        "security_control_tested": "mfa_enforcement_across_protected_routes",
                        "expected_behavior": "Protected routes reject pre-MFA sessions with HTTP 401/403 or redirect to MFA prompt.",
                        "observed_behavior": "Not tested: pre-MFA session fixture was not supplied.",
                        "control_status": "prerequisite_missing",
                        "affected_endpoint": route_path,
                        "impact": "Cannot verify post-password MFA gate without an approved test account pre-MFA session.",
                        "reproduction_steps": [
                            "1. Authenticate with primary username/password for an approved test account.",
                            f"2. Capture pre-MFA session cookies/headers and request {route_path} before submitting OTP.",
                        ],
                        "remediation": "Supply an approved pre-MFA test session or test account fixture.",
                        "required_prerequisite": prereq_msg,
                    }
                )
            return {
                "tested": False,
                "status": "prerequisite_missing",
                "required_prerequisite": prereq_msg,
                "routes_checked": 0,
                "bypasses_found": 0,
                "control_records": control_records,
            }

        for route_path in protected_routes:
            target_url = self.scope_policy.validate_api_endpoint(route_path, base_url=self.base_url)
            resp = self.request_fn("GET", target_url, headers=pre_headers)
            status = int(getattr(resp, "status_code", 0))
            body = (getattr(resp, "text", "") or "").strip()
            marker_ok = (
                config.expected_protected_marker in body
                if config.expected_protected_marker
                else (status == 200)
            )
            bypassed = status == 200 and marker_ok
            route_results.append({"route": target_url, "status_code": status, "mfa_bypassed": bypassed})

            if bypassed:
                bypasses_found += 1
                ev = self.evidence.capture_http_exchange(
                    method="GET",
                    url=target_url,
                    response=resp,
                    notes=f"Protected route {route_path} allowed access after password auth without MFA completion",
                )
                ev["mfa_check"] = "multi_route_mfa_enforcement"
                ev["security_control_tested"] = "mfa_enforcement_across_protected_routes"
                self.findings.append(
                    create_finding(
                        title=f"Missing MFA enforcement after password authentication on {route_path}",
                        description=(
                            f"Protected route {route_path} accepted a pre-MFA session for account "
                            f"'{config.account_label}' with HTTP 200 before second-factor verification was completed."
                        ),
                        category=FindingCategory.MFA,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        cwe="CWE-287",
                        affected_url=target_url,
                        http_method="GET",
                        evidence=ev,
                        expected_behavior="All protected routes verify that the session has completed MFA after password authentication.",
                        observed_behavior=f"GET {route_path} with pre-MFA session returned HTTP 200.",
                        potential_impact="Attackers with compromised passwords can access protected routes without completing MFA.",
                        remediation="Enforce a centralized MFA-verified session attribute check on every protected route.",
                        validation_status=ValidationStatus.CONFIRMED,
                        deduplication_key=f"mfa_multi_route_bypass:{route_path}",
                    )
                )

            control_records.append(
                {
                    "security_control_tested": "mfa_enforcement_across_protected_routes",
                    "expected_behavior": "Protected route denies pre-MFA sessions with HTTP 401/403 or MFA challenge redirect.",
                    "observed_behavior": f"GET {route_path} with pre-MFA session returned HTTP {status}.",
                    "control_status": "failed" if bypassed else "passed",
                    "affected_endpoint": target_url,
                    "impact": "Primary password compromise allows full access to protected route without second factor."
                    if bypassed
                    else "MFA gate enforced properly on protected route.",
                    "reproduction_steps": [
                        f"1. Complete primary password step for account '{config.account_label}'.",
                        f"2. Before submitting OTP at {config.mfa_verify_path}, send GET {target_url}.",
                        f"3. Observe HTTP {status}.",
                    ],
                    "remediation": "Require server-side mfa_verified=true claim in session middleware for all protected routes.",
                }
            )

        return {
            "tested": True,
            "status": "completed",
            "routes_checked": len(route_results),
            "bypasses_found": bypasses_found,
            "route_results": route_results,
            "control_records": control_records,
        }

    def assess_otp_rate_limiting(
        self,
        config: MFAWorkflowConfig,
        *,
        probe_count: int = 4,
    ) -> Dict[str, Any]:
        """
        Perform a controlled, bounded OTP rate-limiting check (capped at <=5 probes)
        without performing brute-force attacks (Section 4 #8).
        """
        if self.safety is not None:
            self.safety.require_module_permission("mfa_testing")

        bounded_probes = max(2, min(int(probe_count), 5))
        mfa_verify_url = self.scope_policy.validate_form_action(config.mfa_verify_path, self.base_url)
        pre_headers = self._build_pre_mfa_headers(config)

        statuses: List[int] = []
        rate_headers: List[str] = []
        last_resp = None

        for idx in range(bounded_probes):
            synthetic_invalid_otp = f"00000{idx}"
            resp = self.request_fn(
                "POST",
                mfa_verify_url,
                data={config.otp_field_name: synthetic_invalid_otp},
                headers=pre_headers,
            )
            last_resp = resp
            status = int(getattr(resp, "status_code", 0))
            statuses.append(status)
            hdrs = {str(k).lower(): str(v) for k, v in (getattr(resp, "headers", {}) or {}).items()}
            for hname in ("ratelimit-remaining", "x-ratelimit-remaining", "retry-after", "ratelimit-limit", "x-ratelimit-limit"):
                if hname in hdrs and hname not in rate_headers:
                    rate_headers.append(hname)
            if status in (429, 423):
                break

        throttled_or_locked = any(s in (429, 423) for s in statuses)
        has_rate_limit_signal = throttled_or_locked or bool(rate_headers)

        if not has_rate_limit_signal and last_resp is not None:
            ev = self.evidence.capture_http_exchange(
                method="POST",
                url=mfa_verify_url,
                response=last_resp,
                notes=f"Controlled {len(statuses)}-probe OTP rate-limit check observed no 429/423 or RateLimit headers",
            )
            ev["mfa_check"] = "otp_rate_limiting"
            ev["probes_sent"] = str(len(statuses))
            self.findings.append(
                create_finding(
                    title=f"OTP verification endpoint lacks observable rate-limiting indicators ({config.mfa_verify_path})",
                    description=(
                        f"A controlled {len(statuses)}-probe check against {config.mfa_verify_path} did not "
                        "trigger HTTP 429/423 lockout or return RateLimit-* / Retry-After headers."
                    ),
                    category=FindingCategory.MFA,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    cwe="CWE-307",
                    affected_url=mfa_verify_url,
                    http_method="POST",
                    evidence=ev,
                    expected_behavior="OTP verification endpoints enforce strict attempt limits (e.g. <=5 attempts) and temporary lockout.",
                    observed_behavior=f"{len(statuses)} consecutive invalid OTP probes returned {statuses} with no rate-limit headers.",
                    potential_impact="Insufficient OTP rate limiting can expose 6-digit OTP codes to automated guessing within their validity window.",
                    remediation="Enforce strict per-account and per-IP OTP attempt throttling, exponential backoff, and temporary MFA lockout.",
                    validation_status=ValidationStatus.REPRODUCIBLE_WEAKNESS,
                    deduplication_key=f"mfa_otp_rate_limit:{config.mfa_verify_path}",
                )
            )

        control_record = {
            "security_control_tested": "otp_rate_limiting",
            "expected_behavior": "OTP verification enforces strict rate limiting (HTTP 429/423 or RateLimit headers) within <=5 failed attempts.",
            "observed_behavior": f"Probes returned statuses={statuses}, rate_limit_headers={rate_headers}.",
            "control_status": "passed" if has_rate_limit_signal else "failed",
            "affected_endpoint": mfa_verify_url,
            "impact": "6-digit OTP endpoints without strict throttling are vulnerable to rapid automated guessing.",
            "reproduction_steps": [
                f"1. Initiate pre-MFA session for approved test account '{config.account_label}'.",
                f"2. Submit {len(statuses)} controlled invalid OTP probes to POST {mfa_verify_url}.",
                f"3. Observe HTTP statuses {statuses} and response rate-limit headers.",
            ],
            "remediation": "Cap invalid OTP attempts at 3-5 per code window and invalidate the pre-MFA challenge upon threshold breach.",
        }

        return {
            "endpoint": mfa_verify_url,
            "probes_sent": len(statuses),
            "statuses": statuses,
            "throttled_or_locked": throttled_or_locked,
            "rate_limit_headers": rate_headers,
            "control_record": control_record,
        }

    def assess_remember_device_security(
        self,
        mfa_response: Any,
        *,
        endpoint_path: str = "/mfa/verify",
    ) -> Dict[str, Any]:
        """
        Inspect remember-device / trusted-device cookies issued during MFA verification
        for weak entropy, excessive lifetime (>30 days), or missing HttpOnly/Secure flags (Section 4 #9).
        """
        target_url = self.scope_policy.validate_api_endpoint(endpoint_path, base_url=self.base_url)
        raw_hdrs = getattr(mfa_response, "headers", None) or {}
        set_cookie = str(raw_hdrs.get("Set-Cookie") or "")
        remember_cookies_found: List[Dict[str, Any]] = []
        weaknesses: List[str] = []

        for line in set_cookie.split("\n"):
            parts = [p.strip() for p in line.split(";") if p.strip()]
            if not parts or "=" not in parts[0]:
                continue
            cname, cval = parts[0].split("=", 1)
            cname_clean = cname.strip()
            cval_clean = cval.strip()
            lower_name = cname_clean.lower()
            if not any(tok in lower_name for tok in ("remember", "trust", "device", "mfa_trust", "skip_mfa")):
                continue

            self.vault.register_sensitive_value(cval_clean)
            attrs_lower = [p.lower() for p in parts[1:]]
            has_httponly = "httponly" in attrs_lower
            has_secure = "secure" in attrs_lower
            max_age_val: Optional[int] = None
            for attr in attrs_lower:
                if attr.startswith("max-age="):
                    raw_ma = attr.split("=", 1)[1].strip()
                    if raw_ma.lstrip("-").isdigit():
                        max_age_val = int(raw_ma)

            cookie_issues: List[str] = []
            if not has_httponly:
                cookie_issues.append("missing HttpOnly flag")
            if target_url.lower().startswith("https://") and not has_secure:
                cookie_issues.append("missing Secure flag")
            if len(cval_clean) < 24 or cval_clean.lower() in ("true", "1", "yes", "trusted"):
                cookie_issues.append(f"weak/predictable token length ({len(cval_clean)} chars)")
            if max_age_val is not None and max_age_val > 30 * 86400:
                cookie_issues.append(f"excessive Max-Age ({max_age_val}s > 30 days)")

            remember_cookies_found.append(
                {
                    "cookie_name": cname_clean,
                    "token_length": len(cval_clean),
                    "httponly": has_httponly,
                    "secure": has_secure,
                    "max_age": max_age_val,
                    "issues": cookie_issues,
                }
            )
            if cookie_issues:
                weaknesses.append(f"{cname_clean}: {', '.join(cookie_issues)}")

        if weaknesses:
            ev = self.evidence.capture_http_exchange(
                method="POST",
                url=target_url,
                response=mfa_response,
                notes=f"Remember-device cookie weaknesses detected: {'; '.join(weaknesses)}",
            )
            ev["mfa_check"] = "remember_device_security"
            ev["weaknesses"] = "; ".join(weaknesses)
            self.findings.append(
                create_finding(
                    title=f"Weak remember-device / trusted-device MFA token configuration ({endpoint_path})",
                    description=(
                        f"MFA verification at {endpoint_path} issued a remember-device/trusted-device cookie "
                        f"with security weaknesses: {'; '.join(weaknesses)}."
                    ),
                    category=FindingCategory.MFA,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    cwe="CWE-522",
                    affected_url=target_url,
                    http_method="POST",
                    evidence=ev,
                    expected_behavior=(
                        "Remember-device tokens use high-entropy cryptographic values (>=128 bits), "
                        "HttpOnly and Secure flags, device binding, and bounded lifetimes (<=30 days)."
                    ),
                    observed_behavior=f"Observed remember-device cookie issues: {'; '.join(weaknesses)}.",
                    potential_impact="Attackers who steal or forge a weak remember-device cookie can bypass MFA persistently.",
                    remediation="Issue cryptographically random, server-revocable remember-device tokens with Secure, HttpOnly, SameSite, and <=30-day expiry.",
                    validation_status=ValidationStatus.CONFIRMED,
                    deduplication_key=f"mfa_remember_device:{endpoint_path}",
                )
            )

        control_record = {
            "security_control_tested": "remember_device_and_trusted_device_security",
            "expected_behavior": "Remember-device cookies are high-entropy, HttpOnly, Secure, and expire within <=30 days.",
            "observed_behavior": "; ".join(weaknesses) if weaknesses else (
                f"Inspected {len(remember_cookies_found)} remember-device cookie(s); no weaknesses found."
                if remember_cookies_found
                else "No remember-device cookies were issued in the MFA response."
            ),
            "control_status": "failed" if weaknesses else ("passed" if remember_cookies_found else "not_tested"),
            "affected_endpoint": target_url,
            "impact": "Weak trusted-device tokens allow persistent second-factor bypass.",
            "reproduction_steps": [
                f"1. Complete MFA verification at {target_url} with remember-device option enabled.",
                "2. Inspect Set-Cookie headers for remember/trust/device tokens, entropy, flags, and Max-Age.",
            ],
            "remediation": "Bind trusted-device tokens to server-side device records with Secure, HttpOnly, and bounded expiration.",
        }

        return {
            "cookies_inspected": len(remember_cookies_found),
            "cookies": remember_cookies_found,
            "weaknesses": weaknesses,
            "control_record": control_record,
        }

    def assess_session_invalidation_after_mfa_change(
        self,
        *,
        pre_change_headers: Optional[Mapping[str, str]],
        mfa_change_path: str = "/mfa/settings",
        protected_verify_path: str = "/account/dashboard",
        mfa_change_payload: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Verify whether existing sessions are invalidated or re-challenged after MFA
        settings are modified (Section 4 #11).
        """
        if self.safety is not None:
            self.safety.require_module_permission("mfa_testing")

        change_url = self.scope_policy.validate_api_endpoint(mfa_change_path, base_url=self.base_url)
        verify_url = self.scope_policy.validate_api_endpoint(protected_verify_path, base_url=self.base_url)

        if not pre_change_headers:
            prereq = "Session invalidation after MFA change requires an authenticated test account session and MFA change fixture."
            return {
                "tested": False,
                "status": "prerequisite_missing",
                "required_prerequisite": prereq,
                "control_record": {
                    "security_control_tested": "session_invalidation_after_mfa_change",
                    "expected_behavior": "Modifying MFA enrollment invalidates pre-existing concurrent sessions.",
                    "observed_behavior": "Not tested: authenticated pre-change session fixture was not supplied.",
                    "control_status": "prerequisite_missing",
                    "affected_endpoint": verify_url,
                    "impact": "If pre-existing sessions survive MFA enrollment changes, an attacker's active session remains valid after the victim rotates MFA.",
                    "reproduction_steps": [
                        "1. Establish two concurrent sessions (Session A and Session B) for an approved test account.",
                        f"2. Rotate or reset MFA settings via {change_url} in Session A.",
                        f"3. Replay Session B credentials against {verify_url} and verify HTTP 401/403 rejection.",
                    ],
                    "remediation": "Revoke all other active sessions and remember-device tokens whenever MFA settings change.",
                    "required_prerequisite": prereq,
                },
            }

        headers = dict(pre_change_headers)
        if mfa_change_payload is not None:
            self.request_fn("POST", change_url, json=dict(mfa_change_payload), headers=headers)

        verify_resp = self.request_fn("GET", verify_url, headers=headers)
        verify_status = int(getattr(verify_resp, "status_code", 0))
        still_valid = verify_status == 200

        if still_valid:
            ev = self.evidence.capture_http_exchange(
                method="GET",
                url=verify_url,
                response=verify_resp,
                notes="Pre-existing session token remained valid (HTTP 200) after MFA configuration change",
            )
            ev["mfa_check"] = "session_invalidation_after_mfa_change"
            ev["mfa_change_endpoint"] = change_url
            self.findings.append(
                create_finding(
                    title=f"Pre-existing session remains valid after MFA settings change ({protected_verify_path})",
                    description=(
                        f"After modifying MFA settings at {mfa_change_path}, a pre-existing session token "
                        f"was replayed against {protected_verify_path} and remained accepted with HTTP 200."
                    ),
                    category=FindingCategory.MFA,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    cwe="CWE-613",
                    affected_url=verify_url,
                    http_method="GET",
                    evidence=ev,
                    expected_behavior="Changing MFA settings immediately revokes prior sessions and remember-device tokens.",
                    observed_behavior=f"Pre-change session returned HTTP 200 at {protected_verify_path} after MFA update.",
                    potential_impact="A stolen session remains active even after the user rotates or resets their MFA factor.",
                    remediation="Invalidate all active sessions and trusted-device tokens when MFA factors are added, rotated, or reset.",
                    validation_status=ValidationStatus.CONFIRMED,
                    deduplication_key=f"mfa_session_invalidation:{protected_verify_path}",
                )
            )

        return {
            "tested": True,
            "status": "completed",
            "verify_status": verify_status,
            "session_invalidated": not still_valid,
            "control_record": {
                "security_control_tested": "session_invalidation_after_mfa_change",
                "expected_behavior": "Pre-existing sessions are invalidated (HTTP 401/403) when MFA configuration changes.",
                "observed_behavior": f"Pre-change session replay against {verify_url} returned HTTP {verify_status}.",
                "control_status": "failed" if still_valid else "passed",
                "affected_endpoint": verify_url,
                "impact": "Compromised sessions persist across victim MFA resets if not invalidated.",
                "reproduction_steps": [
                    f"1. Record active session token before MFA change.",
                    f"2. Trigger MFA update at {change_url}.",
                    f"3. Replay recorded session token at GET {verify_url} (observed HTTP {verify_status}).",
                ],
                "remediation": "Revoke server-side sessions and increment the user's token security stamp upon MFA changes.",
            },
        }

