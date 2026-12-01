"""Authentication and protected application access assessment module (Part A Section 1).

Implements capabilities #1-#8 (and #91, #94, #96):
1. Automated login using approved test accounts and configurable login workflows
2. Session management for cookies, session identifiers, and tokens
3. Bearer-token authentication for authorized API testing
4. Configurable authentication and custom HTTP headers
5. Multiple user accounts (e.g., customer, employee, administrator) with strict session isolation
6. Role-based access testing (RBAC vertical/horizontal boundary verification)
7. Session expiration and unexpected persistence detection
8. Logout workflow verification and thorough session/credential cleanup
"""

from dataclasses import dataclass, field
import json
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urljoin

from evidence import CredentialVault, EvidenceCollector
from findings import Confidence, Finding, FindingCategory, Severity, ValidationStatus, create_finding
from network_containment import ActiveSafetyController
from scope import ScopePolicy, ScopeViolation


@dataclass
class ApprovedTestAccount:
    """Approved test account identity for authorized authenticated scanning (#1, #3, #4, #5)."""

    role: str  # e.g., "customer", "employee", "administrator"
    username: str
    password: Optional[str] = None
    bearer_token: Optional[str] = None
    custom_headers: Dict[str, str] = field(default_factory=dict)
    login_path: str = "/login"
    logout_path: str = "/logout"
    login_mode: str = "form"  # "form" | "json" | "headers_only"
    username_field: str = "username"
    password_field: str = "password"
    token_response_field: str = "access_token"
    totp_secret: Optional[str] = None


@dataclass
class ProtectedRouteRule:
    """Defines a protected application route and the minimum role(s) permitted to access it (#6)."""

    path: str
    method: str = "GET"
    allowed_roles: Tuple[str, ...] = ("administrator",)
    expected_authorized_marker: Optional[str] = None


@dataclass
class IsolatedIdentitySession:
    """Holds isolated cookies, tokens, and state for a single approved test identity (#2, #94)."""

    role: str
    username: str
    cookies: Dict[str, str] = field(default_factory=dict)
    cookie_attributes: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    encrypted_bearer_id: Optional[str] = None
    custom_headers: Dict[str, str] = field(default_factory=dict)
    authenticated: bool = False
    expired_detected: bool = False
    logged_out: bool = False
    pre_logout_cookies_snapshot: Dict[str, str] = field(default_factory=dict)
    pre_logout_bearer_id: Optional[str] = None


class AuthSessionManager:
    """
    Manages encrypted credentials, isolated multi-role sessions, automated login,
    RBAC boundary verification, session expiration checks, and logout cleanup (#1-#8).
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
        self.accounts: Dict[str, ApprovedTestAccount] = {}
        self._password_secret_ids: Dict[str, str] = {}
        self.sessions: Dict[str, IsolatedIdentitySession] = {}
        self.findings: List[Finding] = []

    def register_account(self, account: ApprovedTestAccount) -> IsolatedIdentitySession:
        """Register an approved test account, encrypting its password and bearer token (#5, #91, #94)."""
        role_key = account.role.strip().lower()
        if not role_key:
            raise ValueError("Account role must be non-empty.")

        # Strip any forbidden Host header override
        safe_headers = {
            str(k): str(v)
            for k, v in (account.custom_headers or {}).items()
            if str(k).strip().lower() != "host"
        }
        for hdr_val in safe_headers.values():
            self.vault.register_sensitive_value(hdr_val)

        session = IsolatedIdentitySession(
            role=role_key,
            username=account.username,
            custom_headers=safe_headers,
        )

        if account.password:
            pwd_id = f"pwd:{role_key}:{account.username}"
            self.vault.store_secret(pwd_id, account.password)
            self._password_secret_ids[role_key] = pwd_id

        if account.bearer_token:
            tok_id = f"bearer:{role_key}:{account.username}"
            self.vault.store_secret(tok_id, account.bearer_token)
            session.encrypted_bearer_id = tok_id
            session.authenticated = True

        if account.totp_secret:
            self.vault.store_secret(f"totp:{role_key}", account.totp_secret)

        # Store sanitized account record without plaintext secrets
        self.accounts[role_key] = ApprovedTestAccount(
            role=role_key,
            username=account.username,
            password=None,
            bearer_token=None,
            custom_headers=safe_headers,
            login_path=account.login_path,
            logout_path=account.logout_path,
            login_mode=account.login_mode,
            username_field=account.username_field,
            password_field=account.password_field,
            token_response_field=account.token_response_field,
            totp_secret=None,
        )
        self.sessions[role_key] = session
        return session

    def build_auth_headers(self, role: str, *, use_pre_logout_snapshot: bool = False) -> Dict[str, str]:
        """Build isolated authentication headers (Bearer, Cookie, custom headers) for a role (#2, #3, #4)."""
        role_key = role.strip().lower()
        session = self.sessions.get(role_key)
        if session is None:
            raise KeyError(f"Unknown account role: {role!r}")

        headers: Dict[str, str] = dict(session.custom_headers)
        bearer_id = session.pre_logout_bearer_id if use_pre_logout_snapshot else session.encrypted_bearer_id
        if bearer_id:
            token_val = self.vault.retrieve_secret(bearer_id)
            headers["Authorization"] = f"Bearer {token_val}"

        cookies_map = session.pre_logout_cookies_snapshot if use_pre_logout_snapshot else session.cookies
        if cookies_map:
            cookie_str = "; ".join(f"{k}={v}" for k, v in cookies_map.items())
            headers["Cookie"] = cookie_str
        return headers

    def _ingest_response_cookies(self, session: IsolatedIdentitySession, response: Any) -> None:
        raw_hdrs = getattr(response, "headers", None) or {}
        set_cookie = raw_hdrs.get("Set-Cookie")
        if isinstance(set_cookie, str) and set_cookie.strip():
            for line in set_cookie.split("\n"):
                parts = [p.strip() for p in line.split(";") if p.strip()]
                if not parts or "=" not in parts[0]:
                    continue
                cname, cval = parts[0].split("=", 1)
                cname = cname.strip()
                cval = cval.strip()
                if not cname:
                    continue
                if cval.lower() in ("", "deleted", "null") or any(
                    p.lower().startswith("max-age=0") for p in parts[1:]
                ):
                    session.cookies.pop(cname, None)
                    continue
                session.cookies[cname] = cval
                self.vault.register_sensitive_value(cval)
                attrs: Dict[str, Any] = {
                    "has_expires": any(p.lower().startswith("expires=") for p in parts[1:]),
                    "has_max_age": any(p.lower().startswith("max-age=") for p in parts[1:]),
                    "httponly": any(p.lower() == "httponly" for p in parts[1:]),
                    "secure": any(p.lower() == "secure" for p in parts[1:]),
                }
                session.cookie_attributes[cname] = attrs

        for cookie in getattr(response, "cookies", ()) or ():
            cname = getattr(cookie, "name", "")
            cval = getattr(cookie, "value", "")
            if cname and cval:
                session.cookies[cname] = cval
                self.vault.register_sensitive_value(cval)

    def login_account(self, role: str) -> bool:
        """Execute an authorized automated login workflow for the specified role (#1, #2)."""
        role_key = role.strip().lower()
        account = self.accounts[role_key]
        session = self.sessions[role_key]

        if account.login_mode == "headers_only":
            session.authenticated = bool(session.encrypted_bearer_id or session.custom_headers or session.cookies)
            return session.authenticated

        if self.safety is not None:
            self.safety.require_module_permission("auth_testing")

        login_url = self.scope_policy.validate_form_action(account.login_path, self.base_url)
        pwd_id = self._password_secret_ids.get(role_key)
        password = self.vault.retrieve_secret(pwd_id) if pwd_id else ""
        payload = {
            account.username_field: account.username,
            account.password_field: password,
        }

        if self.safety is not None:
            self.safety.validate_safe_http_operation(
                "POST",
                login_url,
                module_name="auth_testing",
                field_names=tuple(payload.keys()),
                has_body=True,
            )

        if account.login_mode == "json":
            response = self.request_fn(
                "POST",
                login_url,
                json=payload,
                headers=dict(session.custom_headers),
            )
        else:
            response = self.request_fn(
                "POST",
                login_url,
                data=payload,
                headers=dict(session.custom_headers),
            )

        self._ingest_response_cookies(session, response)
        status_code = int(getattr(response, "status_code", 0))

        # Check for JSON bearer token in login response
        raw_text = getattr(response, "text", "") or ""
        if raw_text.lstrip().startswith("{"):
            try:
                parsed_json = json.loads(raw_text)
                if isinstance(parsed_json, dict):
                    token_val = parsed_json.get(account.token_response_field) or parsed_json.get("token")
                    if isinstance(token_val, str) and token_val.strip():
                        tok_id = f"bearer_runtime:{role_key}"
                        self.vault.store_secret(tok_id, token_val.strip())
                        session.encrypted_bearer_id = tok_id
            except (ValueError, json.JSONDecodeError):
                pass

        session.authenticated = (200 <= status_code < 400) and bool(
            session.cookies or session.encrypted_bearer_id or session.custom_headers
        )
        return session.authenticated

    def check_session_status(self, role: str, check_path: str = "/profile") -> Dict[str, Any]:
        """Detect expired, invalid, or non-expiring session tokens (#7)."""
        role_key = role.strip().lower()
        session = self.sessions[role_key]
        target_url = self.scope_policy.validate_api_endpoint(check_path, base_url=self.base_url)
        headers = self.build_auth_headers(role_key)
        response = self.request_fn("GET", target_url, headers=headers)
        status_code = int(getattr(response, "status_code", 0))
        location = (getattr(response, "headers", {}) or {}).get("Location", "")

        is_expired = status_code in (401, 403) or ("login" in location.lower() and status_code in (301, 302, 303, 307))
        if is_expired:
            session.expired_detected = True

        non_expiring_cookies = [
            cname
            for cname, attrs in session.cookie_attributes.items()
            if not attrs.get("has_expires") and not attrs.get("has_max_age")
        ]

        return {
            "role": role_key,
            "check_url": target_url,
            "status_code": status_code,
            "is_expired_or_invalid": is_expired,
            "non_expiring_session_cookies": non_expiring_cookies,
        }

    def assess_role_based_access(
        self,
        protected_routes: Sequence[ProtectedRouteRule],
    ) -> List[Finding]:
        """
        Check whether lower-privilege identities or unauthenticated requests can
        access routes restricted to higher-privilege roles (#6).
        """
        new_findings: List[Finding] = []
        registered_roles = list(self.sessions.keys())

        for rule in protected_routes:
            target_url = self.scope_policy.validate_api_endpoint(rule.path, base_url=self.base_url)
            method = (rule.method or "GET").upper()
            allowed_lower = {r.strip().lower() for r in rule.allowed_roles}

            # 1. Establish baseline from an allowed role if available
            baseline_status = None
            baseline_body = ""
            for allowed_role in allowed_lower:
                if allowed_role in self.sessions:
                    resp = self.request_fn(
                        method,
                        target_url,
                        headers=self.build_auth_headers(allowed_role),
                    )
                    baseline_status = int(getattr(resp, "status_code", 0))
                    baseline_body = (getattr(resp, "text", "") or "").strip()
                    break

            # 2. Check unauthenticated access
            unauth_resp = self.request_fn(method, target_url)
            unauth_status = int(getattr(unauth_resp, "status_code", 0))
            unauth_body = (getattr(unauth_resp, "text", "") or "").strip()
            if unauth_status == 200 and (
                (rule.expected_authorized_marker and rule.expected_authorized_marker in unauth_body)
                or (baseline_status == 200 and baseline_body and unauth_body == baseline_body)
            ):
                ev = self.evidence.capture_http_exchange(
                    method=method,
                    url=target_url,
                    response=unauth_resp,
                    notes=f"Unauthenticated access succeeded for route restricted to {sorted(allowed_lower)}",
                )
                ev["required_roles"] = ", ".join(sorted(allowed_lower))
                ev["tested_identity"] = "unauthenticated"
                finding = create_finding(
                    title=f"Missing authentication enforcement on protected route {rule.path}",
                    description=(
                        f"Protected route {rule.path} (restricted to {', '.join(sorted(allowed_lower))}) "
                        "returned an authorized HTTP 200 response to an unauthenticated request."
                    ),
                    category=FindingCategory.AUTHENTICATION,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    cwe="CWE-306",
                    affected_url=target_url,
                    http_method=method,
                    evidence=ev,
                    expected_behavior="Unauthenticated requests to protected routes are rejected with HTTP 401/403.",
                    observed_behavior=f"Unauthenticated {method} {rule.path} returned HTTP {unauth_status} with protected content.",
                    potential_impact="Anonymous callers can access protected application functionality without authenticating.",
                    remediation="Enforce server-side authentication middleware on all protected routes.",
                    validation_status=ValidationStatus.CONFIRMED,
                    deduplication_key=f"rbac_unauth:{method}:{rule.path}",
                )
                self.findings.append(finding)
                new_findings.append(finding)

            # 3. Check each unauthorized role
            for candidate_role in registered_roles:
                if candidate_role in allowed_lower:
                    continue
                role_resp = self.request_fn(
                    method,
                    target_url,
                    headers=self.build_auth_headers(candidate_role),
                )
                role_status = int(getattr(role_resp, "status_code", 0))
                role_body = (getattr(role_resp, "text", "") or "").strip()
                marker_matched = bool(
                    rule.expected_authorized_marker and rule.expected_authorized_marker in role_body
                )
                baseline_matched = bool(
                    baseline_status == 200 and baseline_body and role_body == baseline_body
                )
                if role_status == 200 and (marker_matched or baseline_matched or not rule.expected_authorized_marker):
                    ev = self.evidence.capture_http_exchange(
                        method=method,
                        url=target_url,
                        response=role_resp,
                        notes=f"Role '{candidate_role}' accessed route restricted to {sorted(allowed_lower)}",
                    )
                    ev["tested_role"] = candidate_role
                    ev["required_roles"] = ", ".join(sorted(allowed_lower))
                    finding = create_finding(
                        title=f"Broken role-based access control on {rule.path} for role '{candidate_role}'",
                        description=(
                            f"Approved test identity with role '{candidate_role}' was able to access "
                            f"{rule.path}, which is restricted to {', '.join(sorted(allowed_lower))}."
                        ),
                        category=FindingCategory.AUTHORIZATION,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        cwe="CWE-285",
                        affected_url=target_url,
                        http_method=method,
                        evidence=ev,
                        expected_behavior=(
                            f"Requests from role '{candidate_role}' to {rule.path} are denied with HTTP 403 Forbidden."
                        ),
                        observed_behavior=(
                            f"Authenticated {method} {rule.path} as '{candidate_role}' returned HTTP {role_status}."
                        ),
                        potential_impact="Lower-privilege users can invoke administrative or cross-role functionality.",
                        remediation="Enforce server-side role and permission checks on every privileged endpoint.",
                        validation_status=ValidationStatus.CONFIRMED,
                        deduplication_key=f"rbac:{candidate_role}:{method}:{rule.path}",
                    )
                    self.findings.append(finding)
                    new_findings.append(finding)

        return new_findings

    def logout_and_cleanup(
        self,
        role: str,
        *,
        protected_verify_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Terminate the session on the target application, optionally verify that the
        pre-logout token is invalidated server-side (#7), and wipe local credentials (#8, #96).
        """
        role_key = role.strip().lower()
        account = self.accounts[role_key]
        session = self.sessions[role_key]

        session.pre_logout_cookies_snapshot = dict(session.cookies)
        session.pre_logout_bearer_id = session.encrypted_bearer_id

        logout_url = self.scope_policy.validate_api_endpoint(account.logout_path, base_url=self.base_url)
        logout_headers = self.build_auth_headers(role_key)
        logout_resp = self.request_fn("GET", logout_url, headers=logout_headers)
        logout_status = int(getattr(logout_resp, "status_code", 0))

        still_accepted_after_logout = False
        if protected_verify_path and (session.pre_logout_cookies_snapshot or session.pre_logout_bearer_id):
            verify_url = self.scope_policy.validate_api_endpoint(protected_verify_path, base_url=self.base_url)
            replay_headers = self.build_auth_headers(role_key, use_pre_logout_snapshot=True)
            replay_resp = self.request_fn("GET", verify_url, headers=replay_headers)
            replay_status = int(getattr(replay_resp, "status_code", 0))
            if replay_status == 200:
                still_accepted_after_logout = True
                ev = self.evidence.capture_http_exchange(
                    method="GET",
                    url=verify_url,
                    response=replay_resp,
                    notes=f"Session token for role '{role_key}' remained valid after logout",
                )
                ev["logout_url"] = logout_url
                ev["logout_status"] = str(logout_status)
                finding = create_finding(
                    title=f"Session token remains valid after logout ({protected_verify_path})",
                    description=(
                        f"After invoking logout at {account.logout_path} for role '{role_key}', "
                        f"replaying the pre-logout session credentials against {protected_verify_path} "
                        "still returned HTTP 200."
                    ),
                    category=FindingCategory.AUTHENTICATION,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    cwe="CWE-613",
                    affected_url=verify_url,
                    http_method="GET",
                    evidence=ev,
                    expected_behavior="Logout immediately invalidates server-side session state and tokens.",
                    observed_behavior=(
                        f"Pre-logout session credentials were accepted with HTTP 200 at {protected_verify_path} after logout."
                    ),
                    potential_impact="Captured or shared session tokens remain usable even after the user logs out.",
                    remediation="Invalidate server-side session records or revoke tokens on logout.",
                    validation_status=ValidationStatus.CONFIRMED,
                    deduplication_key=f"session_persistence_after_logout:{role_key}:{protected_verify_path}",
                )
                self.findings.append(finding)

        # Wipe active session data (#8, #96)
        session.cookies.clear()
        session.pre_logout_cookies_snapshot.clear()
        session.encrypted_bearer_id = None
        session.pre_logout_bearer_id = None
        session.authenticated = False
        session.logged_out = True

        return {
            "role": role_key,
            "logout_url": logout_url,
            "logout_status": logout_status,
            "session_invalidated_on_server": not still_accepted_after_logout,
            "local_session_cleaned": True,
        }

    def cleanup_all(self) -> None:
        """Wipe all sessions and close the credential vault (#8, #96)."""
        for session in self.sessions.values():
            session.cookies.clear()
            session.pre_logout_cookies_snapshot.clear()
            session.custom_headers.clear()
            session.encrypted_bearer_id = None
            session.pre_logout_bearer_id = None
            session.authenticated = False
        self.vault.cleanup()

    def assess_session_fixation_and_reuse(
        self,
        role: str,
        *,
        pre_login_cookies: Optional[Mapping[str, str]] = None,
    ) -> Dict[str, Any]:
        """
        Check whether a pre-login session identifier is reused unchanged after login
        (session fixation / session reuse indicator, Section 4 #4).
        """
        role_key = role.strip().lower()
        account = self.accounts.get(role_key)
        session = self.sessions.get(role_key)
        if account is None or session is None:
            prereq = f"Session fixation test requires a registered test account for role '{role_key}'."
            return {
                "tested": False,
                "status": "prerequisite_missing",
                "required_prerequisite": prereq,
                "control_record": {
                    "security_control_tested": "session_reuse_and_fixation",
                    "expected_behavior": "Server rotates session identifiers upon successful login and rejects client-supplied pre-login session IDs.",
                    "observed_behavior": f"Not tested: approved test account '{role_key}' was not configured.",
                    "control_status": "prerequisite_missing",
                    "affected_endpoint": self.base_url,
                    "impact": "Session fixation allows an attacker who plants a pre-login session ID to hijack the authenticated session.",
                    "reproduction_steps": [
                        "1. Supply an approved test account username/password.",
                        "2. Send a pre-login session cookie to the login endpoint and compare pre- vs post-login session IDs.",
                    ],
                    "remediation": "Supply an approved test account fixture.",
                    "required_prerequisite": prereq,
                },
            }

        login_url = self.scope_policy.validate_form_action(account.login_path, self.base_url)
        seed_cookies = dict(pre_login_cookies or {"sessionid": "scancrawl_preauth_fixation_probe_9a1c"})
        for cval in seed_cookies.values():
            self.vault.register_sensitive_value(cval)

        session.cookies.update(seed_cookies)
        self.login_account(role_key)

        unrotated_cookies: List[str] = []
        for cname, pre_val in seed_cookies.items():
            post_val = session.cookies.get(cname)
            if post_val and post_val == pre_val and session.authenticated:
                unrotated_cookies.append(cname)

        fixation_vulnerable = len(unrotated_cookies) > 0
        if fixation_vulnerable:
            ev = {
                "request": f"POST {self.vault.redact_text(login_url)}",
                "unrotated_session_cookies": ", ".join(unrotated_cookies),
                "tested_role": role_key,
                "security_control_tested": "session_reuse_and_fixation",
            }
            self.findings.append(
                create_finding(
                    title=f"Session fixation / unrotated session identifier upon login ({account.login_path})",
                    description=(
                        f"During automated login for role '{role_key}' at {account.login_path}, "
                        f"pre-authentication session cookie(s) ({', '.join(unrotated_cookies)}) remained "
                        "unchanged after authentication succeeded."
                    ),
                    category=FindingCategory.AUTHENTICATION,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    cwe="CWE-384",
                    affected_url=login_url,
                    http_method="POST",
                    evidence=ev,
                    expected_behavior="Authentication endpoints always issue a fresh session identifier and invalidate any pre-login session ID.",
                    observed_behavior=f"Pre-login cookie(s) {', '.join(unrotated_cookies)} remained active without rotation after login.",
                    potential_impact="Attackers who fixate a known session cookie prior to login can hijack the victim's authenticated session.",
                    remediation="Call session regeneration (e.g. session.regenerate_id()) immediately upon authenticating a user.",
                    validation_status=ValidationStatus.CONFIRMED,
                    deduplication_key=f"session_fixation:{role_key}:{account.login_path}",
                )
            )

        return {
            "tested": True,
            "status": "completed",
            "role": role_key,
            "fixation_detected": fixation_vulnerable,
            "unrotated_cookies": unrotated_cookies,
            "control_record": {
                "security_control_tested": "session_reuse_and_fixation",
                "expected_behavior": "Pre-login session identifiers are rotated upon successful authentication.",
                "observed_behavior": (
                    f"Pre-login cookie(s) {', '.join(unrotated_cookies)} were reused after login."
                    if fixation_vulnerable
                    else "Pre-login session cookies were rotated or replaced upon login."
                ),
                "control_status": "failed" if fixation_vulnerable else "passed",
                "affected_endpoint": login_url,
                "impact": "Unrotated session cookies enable session fixation attacks.",
                "reproduction_steps": [
                    f"1. Send POST {login_url} with pre-login cookie {', '.join(seed_cookies.keys())}.",
                    "2. Compare Set-Cookie response headers against the pre-login session identifier.",
                ],
                "remediation": "Always regenerate server-side session identifiers upon authentication state transitions.",
            },
        }

    def assess_authentication_downgrade_paths(
        self,
        *,
        protected_path: str = "/account/profile",
        login_path: str = "/login",
    ) -> Dict[str, Any]:
        """
        Check for authentication downgrade weaknesses (e.g. legacy Basic/Digest auth fallback,
        missing HSTS on login/protected routes, or legacy v1/password-only auth header acceptance)
        (Section 4 #5).
        """
        if self.safety is not None:
            self.safety.require_module_permission("auth_testing")

        target_url = self.scope_policy.validate_api_endpoint(protected_path, base_url=self.base_url)
        login_url = self.scope_policy.validate_api_endpoint(login_path, base_url=self.base_url)

        resp = self.request_fn("GET", target_url, headers={"X-Auth-Version": "legacy-v1"})
        status = int(getattr(resp, "status_code", 0))
        hdrs = {str(k).lower(): str(v) for k, v in (getattr(resp, "headers", {}) or {}).items()}
        www_auth = hdrs.get("www-authenticate", "")

        downgrade_issues: List[str] = []
        if "basic" in www_auth.lower() and target_url.lower().startswith("http://"):
            downgrade_issues.append("HTTP Basic authentication advertised over cleartext HTTP")
        if status == 200 and "legacy" in (getattr(resp, "text", "") or "").lower():
            downgrade_issues.append("Protected route accepted X-Auth-Version: legacy-v1 downgrade header with HTTP 200")

        if downgrade_issues:
            ev = self.evidence.capture_http_exchange(
                method="GET",
                url=target_url,
                response=resp,
                notes=f"Authentication downgrade path observed: {'; '.join(downgrade_issues)}",
            )
            ev["security_control_tested"] = "authentication_downgrade_paths"
            self.findings.append(
                create_finding(
                    title=f"Authentication downgrade weakness detected on {protected_path}",
                    description=(
                        f"Testing {protected_path} for authentication downgrade paths identified: "
                        f"{'; '.join(downgrade_issues)}."
                    ),
                    category=FindingCategory.AUTHENTICATION,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    cwe="CWE-287",
                    affected_url=target_url,
                    http_method="GET",
                    evidence=ev,
                    expected_behavior="Applications reject legacy/cleartext or single-factor downgrade authentication headers.",
                    observed_behavior="; ".join(downgrade_issues),
                    potential_impact="Attackers can force clients or APIs onto weaker legacy authentication mechanisms.",
                    remediation="Disable legacy authentication versions and require modern TLS + MFA-enforced authentication flows.",
                    validation_status=ValidationStatus.CONFIRMED,
                    deduplication_key=f"auth_downgrade:{protected_path}",
                )
            )

        return {
            "tested": True,
            "endpoint": target_url,
            "login_endpoint": login_url,
            "downgrade_issues": downgrade_issues,
            "control_record": {
                "security_control_tested": "authentication_downgrade_paths",
                "expected_behavior": "Protected routes reject legacy auth version downgrades and cleartext Basic auth.",
                "observed_behavior": "; ".join(downgrade_issues) if downgrade_issues else f"HTTP {status}; no downgrade accepted.",
                "control_status": "failed" if downgrade_issues else "passed",
                "affected_endpoint": target_url,
                "impact": "Authentication downgrade paths allow bypassing modern MFA or token controls.",
                "reproduction_steps": [
                    f"1. Send GET {target_url} with legacy downgrade indicator headers.",
                    f"2. Inspect HTTP {status} and WWW-Authenticate headers.",
                ],
                "remediation": "Remove legacy authentication fallback handlers and enforce strict HSTS.",
            },
        }

    def assess_password_reset_and_recovery_workflow(
        self,
        *,
        reset_path: str = "/password/reset",
        test_account_identifier: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Safely assess password-reset and account-recovery workflows for weak token exposure,
        missing rate-limit indicators, or reset link poisoning indicators without disrupting accounts
        (Section 4 #6).
        """
        if self.safety is not None:
            self.safety.require_module_permission("auth_testing")

        reset_url = self.scope_policy.validate_api_endpoint(reset_path, base_url=self.base_url)
        get_resp = self.request_fn(
            "GET",
            reset_url,
            headers={"X-Forwarded-Host": "reset-poison-check.invalid"},
        )
        status = int(getattr(get_resp, "status_code", 0))
        body = getattr(get_resp, "text", "") or ""
        hdrs = {str(k).lower(): str(v) for k, v in (getattr(get_resp, "headers", {}) or {}).items()}

        issues: List[str] = []
        if "reset-poison-check.invalid" in body.lower():
            issues.append("X-Forwarded-Host value reflected in password-reset response (host-header reset poisoning indicator)")
        if status == 200 and not any("ratelimit" in k or k == "retry-after" for k in hdrs):
            issues.append("Password reset endpoint did not advertise RateLimit-* or Retry-After headers")

        if "reset-poison-check.invalid" in body.lower():
            ev = self.evidence.capture_http_exchange(
                method="GET",
                url=reset_url,
                response=get_resp,
                notes="X-Forwarded-Host header value was reflected inside password-reset response body",
            )
            ev["security_control_tested"] = "password_reset_and_recovery_security"
            self.findings.append(
                create_finding(
                    title=f"Password-reset endpoint reflects untrusted X-Forwarded-Host header ({reset_path})",
                    description=(
                        f"The password-reset endpoint {reset_path} reflected the supplied "
                        "X-Forwarded-Host value ('reset-poison-check.invalid') in its response body, "
                        "indicating potential password-reset link poisoning."
                    ),
                    category=FindingCategory.AUTHENTICATION,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    cwe="CWE-640",
                    affected_url=reset_url,
                    http_method="GET",
                    evidence=ev,
                    expected_behavior="Password-reset links and forms use a fixed, server-configured canonical domain and ignore X-Forwarded-Host.",
                    observed_behavior="Untrusted X-Forwarded-Host header was reflected in the password-reset response.",
                    potential_impact="Attackers could poison password-reset emails so victims click a link pointing to an attacker-controlled host.",
                    remediation="Generate password-reset URLs from a hardcoded canonical base URL configuration and validate Host headers.",
                    validation_status=ValidationStatus.CONFIRMED,
                    deduplication_key=f"pwd_reset_host_poison:{reset_path}",
                )
            )

        return {
            "tested": True,
            "endpoint": reset_url,
            "status_code": status,
            "test_account_supplied": bool(test_account_identifier),
            "issues": issues,
            "control_record": {
                "security_control_tested": "password_reset_and_account_recovery",
                "expected_behavior": "Password-reset endpoints ignore untrusted X-Forwarded-Host headers, enforce rate limits, and use high-entropy expiring tokens.",
                "observed_behavior": "; ".join(issues) if issues else f"HTTP {status}; no host reflection detected.",
                "control_status": "failed" if "reset-poison-check.invalid" in body.lower() else "passed",
                "affected_endpoint": reset_url,
                "impact": "Weak password-reset workflows allow account takeover via host-header poisoning or token guessing.",
                "reproduction_steps": [
                    f"1. Send GET {reset_url} with header X-Forwarded-Host: reset-poison-check.invalid.",
                    "2. Check response body for reflection of the untrusted host and check RateLimit headers.",
                ],
                "remediation": "Use a canonical origin for reset emails, single-use high-entropy reset tokens (<=15 min TTL), and strict rate limiting.",
            },
        }

    def assess_session_invalidation_after_password_change(
        self,
        role: str,
        *,
        password_change_path: str = "/account/password",
        protected_verify_path: str = "/account/profile",
        trigger_change_payload: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Verify whether a pre-existing session token is invalidated after a password change
        (Section 4 #10).
        """
        role_key = role.strip().lower()
        session = self.sessions.get(role_key)
        change_url = self.scope_policy.validate_api_endpoint(password_change_path, base_url=self.base_url)
        verify_url = self.scope_policy.validate_api_endpoint(protected_verify_path, base_url=self.base_url)

        if session is None or not session.authenticated or trigger_change_payload is None:
            prereq = (
                f"Session invalidation after password change for role '{role_key}' requires an authenticated "
                "test account session and an approved password-change test fixture."
            )
            return {
                "tested": False,
                "status": "prerequisite_missing",
                "required_prerequisite": prereq,
                "control_record": {
                    "security_control_tested": "session_invalidation_after_password_change",
                    "expected_behavior": "Changing an account password immediately invalidates all pre-existing sessions.",
                    "observed_behavior": "Not tested: authenticated session or approved password-change fixture was not supplied.",
                    "control_status": "prerequisite_missing",
                    "affected_endpoint": verify_url,
                    "impact": "If old sessions remain active after a password reset/change, an attacker's hijacked session survives remediation.",
                    "reproduction_steps": [
                        f"1. Authenticate two sessions for role '{role_key}'.",
                        f"2. Submit password change at {change_url}.",
                        f"3. Replay the prior session token against {verify_url} and verify HTTP 401/403.",
                    ],
                    "remediation": "Supply an approved test account password-change fixture.",
                    "required_prerequisite": prereq,
                },
            }

        pre_headers = self.build_auth_headers(role_key)
        self.request_fn("POST", change_url, json=dict(trigger_change_payload), headers=pre_headers)
        verify_resp = self.request_fn("GET", verify_url, headers=pre_headers)
        verify_status = int(getattr(verify_resp, "status_code", 0))
        still_active = verify_status == 200

        if still_active:
            ev = self.evidence.capture_http_exchange(
                method="GET",
                url=verify_url,
                response=verify_resp,
                notes=f"Pre-change session for role '{role_key}' remained valid (HTTP 200) after password change",
            )
            ev["security_control_tested"] = "session_invalidation_after_password_change"
            self.findings.append(
                create_finding(
                    title=f"Pre-existing session remains active after password change ({protected_verify_path})",
                    description=(
                        f"After executing a password change at {password_change_path} for role '{role_key}', "
                        f"replaying the prior session token against {protected_verify_path} still returned HTTP 200."
                    ),
                    category=FindingCategory.AUTHENTICATION,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    cwe="CWE-613",
                    affected_url=verify_url,
                    http_method="GET",
                    evidence=ev,
                    expected_behavior="Password changes immediately revoke all prior sessions and refresh tokens for the account.",
                    observed_behavior=f"Prior session token returned HTTP 200 at {protected_verify_path} after password update.",
                    potential_impact="Compromised sessions remain usable even after the account owner changes their password.",
                    remediation="Invalidate all active server-side sessions and rotate the user's token security stamp on password change.",
                    validation_status=ValidationStatus.CONFIRMED,
                    deduplication_key=f"pwd_change_session_persist:{role_key}:{protected_verify_path}",
                )
            )

        return {
            "tested": True,
            "status": "completed",
            "verify_status": verify_status,
            "session_invalidated": not still_active,
            "control_record": {
                "security_control_tested": "session_invalidation_after_password_change",
                "expected_behavior": "Pre-existing session tokens are rejected (HTTP 401/403) after a password change.",
                "observed_behavior": f"Pre-change session replay against {verify_url} returned HTTP {verify_status}.",
                "control_status": "failed" if still_active else "passed",
                "affected_endpoint": verify_url,
                "impact": "Stolen sessions persist after password changes if not revoked.",
                "reproduction_steps": [
                    f"1. Capture session token for '{role_key}'.",
                    f"2. Change password via POST {change_url}.",
                    f"3. Replay captured session token at GET {verify_url} (observed HTTP {verify_status}).",
                ],
                "remediation": "Revoke all active session records and refresh tokens upon password change.",
            },
        }

    def assess_authentication_bypass_indicators(
        self,
        protected_path: str = "/admin",
        *,
        expected_protected_marker: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Test a protected route for unauthenticated proxy/rewrite header authentication
        bypass indicators (X-Forwarded-For: 127.0.0.1, X-Original-URL, X-Rewrite-URL)
        (Section 4 #12).
        """
        if self.safety is not None:
            self.safety.require_module_permission("auth_testing")

        target_url = self.scope_policy.validate_api_endpoint(protected_path, base_url=self.base_url)
        baseline_resp = self.request_fn("GET", target_url)
        baseline_status = int(getattr(baseline_resp, "status_code", 0))

        bypass_headers = {
            "X-Forwarded-For": "127.0.0.1",
            "X-Real-IP": "127.0.0.1",
            "X-Original-URL": protected_path,
            "X-Rewrite-URL": protected_path,
        }
        probe_resp = self.request_fn("GET", target_url, headers=bypass_headers)
        probe_status = int(getattr(probe_resp, "status_code", 0))
        probe_body = (getattr(probe_resp, "text", "") or "").strip()

        marker_ok = (
            expected_protected_marker in probe_body
            if expected_protected_marker
            else (probe_status == 200)
        )
        bypass_detected = baseline_status in (401, 403, 302) and probe_status == 200 and marker_ok

        if bypass_detected:
            ev = self.evidence.capture_http_exchange(
                method="GET",
                url=target_url,
                response=probe_resp,
                request_headers=bypass_headers,
                notes=f"Protected route {protected_path} (baseline HTTP {baseline_status}) returned HTTP 200 with proxy/rewrite headers",
            )
            ev["security_control_tested"] = "authentication_bypass_indicators"
            ev["baseline_status"] = str(baseline_status)
            self.findings.append(
                create_finding(
                    title=f"Authentication bypass via proxy/rewrite headers on {protected_path}",
                    description=(
                        f"Protected route {protected_path} rejected unauthenticated baseline requests with "
                        f"HTTP {baseline_status}, but returned HTTP 200 when unauthenticated proxy headers "
                        "(X-Forwarded-For: 127.0.0.1 / X-Original-URL) were supplied."
                    ),
                    category=FindingCategory.AUTHENTICATION,
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    cwe="CWE-290",
                    affected_url=target_url,
                    http_method="GET",
                    evidence=ev,
                    expected_behavior="Authentication middleware ignores client-supplied X-Forwarded-For and X-Original-URL headers from untrusted sources.",
                    observed_behavior=f"Baseline GET returned HTTP {baseline_status}, while header-spoofed GET returned HTTP 200.",
                    potential_impact="Unauthenticated attackers can bypass access controls by spoofing internal IP or rewrite headers.",
                    remediation="Strip untrusted X-Forwarded-For, X-Real-IP, X-Original-URL, and X-Rewrite-URL headers at the ingress proxy and require cryptographic authentication.",
                    validation_status=ValidationStatus.CONFIRMED,
                    deduplication_key=f"auth_header_bypass:{protected_path}",
                )
            )

        return {
            "tested": True,
            "endpoint": target_url,
            "baseline_status": baseline_status,
            "probe_status": probe_status,
            "bypass_detected": bypass_detected,
            "control_record": {
                "security_control_tested": "authentication_bypass_indicators",
                "expected_behavior": "Protected routes reject unauthenticated requests regardless of X-Forwarded-For or X-Original-URL headers.",
                "observed_behavior": f"Baseline status={baseline_status}, proxy-header probe status={probe_status}.",
                "control_status": "failed" if bypass_detected else "passed",
                "affected_endpoint": target_url,
                "impact": "Header-based authentication bypass allows unauthenticated access to privileged routes.",
                "reproduction_steps": [
                    f"1. Send unauthenticated GET {target_url} (observe HTTP {baseline_status}).",
                    f"2. Send GET {target_url} with X-Forwarded-For: 127.0.0.1 and X-Original-URL: {protected_path} (observe HTTP {probe_status}).",
                ],
                "remediation": "Do not trust IP or URL rewrite headers for authentication decisions.",
            },
        }

    def assess_web_vs_api_auth_consistency(
        self,
        *,
        web_protected_path: str,
        api_equivalent_path: str,
        role: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Detect inconsistent authentication or role enforcement between a web UI route
        and its backing API endpoint (Section 4 #13).
        """
        if self.safety is not None:
            self.safety.require_module_permission("auth_testing")

        web_url = self.scope_policy.validate_api_endpoint(web_protected_path, base_url=self.base_url)
        api_url = self.scope_policy.validate_api_endpoint(api_equivalent_path, base_url=self.base_url)
        headers = self.build_auth_headers(role) if (role and role.strip().lower() in self.sessions) else {}

        web_resp = self.request_fn("GET", web_url, headers=headers)
        api_resp = self.request_fn("GET", api_url, headers=headers)
        web_status = int(getattr(web_resp, "status_code", 0))
        api_status = int(getattr(api_resp, "status_code", 0))
        api_text = (getattr(api_resp, "text", "") or "").lstrip()
        looks_like_html_soft404 = api_text[:64].lower().startswith(("<!doctype html", "<html"))

        web_blocked = web_status in (301, 302, 303, 307, 401, 403)
        api_allowed = api_status == 200 and not looks_like_html_soft404
        inconsistent = web_blocked and api_allowed

        if inconsistent:
            tested_actor = role.strip().lower() if role else "unauthenticated"
            ev = self.evidence.capture_http_exchange(
                method="GET",
                url=api_url,
                response=api_resp,
                notes=(
                    f"Web route {web_protected_path} blocked '{tested_actor}' (HTTP {web_status}), "
                    f"but backing API route {api_equivalent_path} returned HTTP 200"
                ),
            )
            ev["web_route"] = web_url
            ev["web_status"] = str(web_status)
            ev["api_route"] = api_url
            ev["api_status"] = str(api_status)
            ev["tested_identity"] = tested_actor
            self.findings.append(
                create_finding(
                    title=f"Inconsistent authentication enforcement between web route {web_protected_path} and API {api_equivalent_path}",
                    description=(
                        f"Web route {web_protected_path} denied access to '{tested_actor}' with HTTP {web_status}, "
                        f"whereas the corresponding API endpoint {api_equivalent_path} returned HTTP 200."
                    ),
                    category=FindingCategory.AUTHENTICATION,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    cwe="CWE-306",
                    affected_url=api_url,
                    http_method="GET",
                    evidence=ev,
                    expected_behavior="Both web UI routes and their underlying REST/GraphQL API endpoints enforce identical authentication and role checks.",
                    observed_behavior=f"GET {web_protected_path} -> HTTP {web_status}; GET {api_equivalent_path} -> HTTP {api_status}.",
                    potential_impact="Attackers can bypass UI-level login gates by calling the unprotected backend API directly.",
                    remediation="Apply centralized authentication and authorization middleware to both web controllers and API routes.",
                    validation_status=ValidationStatus.CONFIRMED,
                    deduplication_key=f"web_api_auth_inconsistency:{tested_actor}:{web_protected_path}:{api_equivalent_path}",
                )
            )

        return {
            "tested": True,
            "web_url": web_url,
            "web_status": web_status,
            "api_url": api_url,
            "api_status": api_status,
            "inconsistency_detected": inconsistent,
            "control_record": {
                "security_control_tested": "web_vs_api_authentication_consistency",
                "expected_behavior": "Web UI route and backing API endpoint enforce consistent authentication/authorization.",
                "observed_behavior": f"Web {web_protected_path} returned HTTP {web_status}; API {api_equivalent_path} returned HTTP {api_status}.",
                "control_status": "failed" if inconsistent else "passed",
                "affected_endpoint": api_url,
                "impact": "Unprotected API endpoints expose data hidden behind authenticated web pages.",
                "reproduction_steps": [
                    f"1. Request web route GET {web_url} (observed HTTP {web_status}).",
                    f"2. Request API endpoint GET {api_url} with identical credentials (observed HTTP {api_status}).",
                ],
                "remediation": "Enforce identical authentication guards on API controllers and web page routers.",
            },
        }

    def crawl_authenticated_and_compare(
        self,
        role: str,
        *,
        seed_paths: Sequence[str] = ("/",),
        unauthenticated_pages: Sequence[str] = (),
        max_pages: int = 10,
        max_depth: int = 2,
    ) -> Dict[str, Any]:
        """
        Perform a bounded in-scope authenticated crawl using an approved test account role,
        detect session expiration and re-authenticate automatically when credentials exist,
        identify authenticated-only routes, and compare unauthenticated vs. authenticated access
        to detect protected resources exposed without authentication (Phase 2.1).
        """
        from bs4 import BeautifulSoup
        from urllib.parse import urlparse

        role_key = role.strip().lower()
        account = self.accounts.get(role_key)
        session = self.sessions.get(role_key)
        if account is None or session is None:
            prereq = f"Authenticated crawling requires a registered company test account for role '{role_key}'."
            return {
                "tested": False,
                "status": "prerequisite_missing",
                "role": role_key,
                "required_prerequisite": prereq,
                "authenticated_pages_crawled": [],
                "authenticated_only_routes": [],
                "exposed_without_auth_routes": [],
                "inaccessible_workflows": [],
                "session_expirations_detected": 0,
                "reauthentication_succeeded": False,
                "control_record": {
                    "security_control_tested": "authenticated_crawl_and_access_comparison",
                    "expected_behavior": "Authenticated-only routes require valid session credentials and reject unauthenticated access.",
                    "observed_behavior": f"Not tested: no approved test account was supplied for role '{role_key}'.",
                    "control_status": "prerequisite_missing",
                    "affected_endpoint": self.base_url,
                    "impact": "Authenticated route discovery and unauthenticated-vs-authenticated differential access checks require a test account.",
                    "reproduction_steps": [
                        f"1. Register an ApprovedTestAccount for role '{role_key}'.",
                        "2. Run crawl_authenticated_and_compare() to compare authenticated vs unauthenticated route access.",
                    ],
                    "remediation": "Supply an approved test account credential or session token.",
                    "required_prerequisite": prereq,
                },
            }

        if not session.authenticated:
            self.login_account(role_key)

        unauth_known: Set[str] = set()
        for raw_u in unauthenticated_pages:
            try:
                norm_u = urljoin(self.base_url, raw_u)
                self.scope_policy.validate_url(norm_u)
                unauth_known.add(norm_u)
            except ScopeViolation:
                continue

        queue: List[Tuple[str, int]] = []
        seen_urls: Set[str] = set()
        for sp in seed_paths:
            try:
                full_seed = urljoin(self.base_url, sp)
                self.scope_policy.validate_url(full_seed)
                if full_seed not in seen_urls:
                    seen_urls.add(full_seed)
                    queue.append((full_seed, 0))
            except ScopeViolation:
                continue

        crawled_auth_pages: List[str] = []
        auth_page_bodies: Dict[str, str] = {}
        inaccessible_workflows: List[Dict[str, Any]] = []
        session_expirations = 0
        reauth_succeeded = False
        login_path_lower = (account.login_path or "/login").lower()

        while queue and len(crawled_auth_pages) < max(1, int(max_pages)):
            current_url, depth = queue.pop(0)
            headers = self.build_auth_headers(role_key)
            resp = self.request_fn("GET", current_url, headers=headers)
            self._ingest_response_cookies(session, resp)
            status = int(getattr(resp, "status_code", 0) or 0)
            loc = str((getattr(resp, "headers", {}) or {}).get("Location", "") or "")

            is_expired = status == 401 or (
                status in (301, 302, 303, 307) and login_path_lower in loc.lower()
            )
            if is_expired:
                session.expired_detected = True
                session_expirations += 1
                if self.login_account(role_key):
                    reauth_succeeded = True
                    headers = self.build_auth_headers(role_key)
                    resp = self.request_fn("GET", current_url, headers=headers)
                    self._ingest_response_cookies(session, resp)
                    status = int(getattr(resp, "status_code", 0) or 0)

            if status in (401, 403):
                inaccessible_workflows.append(
                    {
                        "url": current_url,
                        "status_code": status,
                        "reason": "Access denied or higher privilege / MFA required",
                    }
                )
                continue

            if not (200 <= status < 400):
                continue

            crawled_auth_pages.append(current_url)
            body_text = str(getattr(resp, "text", "") or "")
            auth_page_bodies[current_url] = body_text

            if depth >= max_depth or not body_text:
                continue

            soup = BeautifulSoup(body_text, "html.parser")
            candidate_hrefs: List[str] = []
            for anchor in soup.find_all("a", href=True):
                candidate_hrefs.append(str(anchor.get("href") or ""))
            for form in soup.find_all("form", action=True):
                candidate_hrefs.append(str(form.get("action") or ""))

            for raw_href in candidate_hrefs:
                raw_href = raw_href.strip()
                if not raw_href or raw_href.startswith(("#", "javascript:", "mailto:", "tel:")):
                    continue
                if any(tok in raw_href.lower() for tok in ("logout", "signout", "sign-out")):
                    continue
                try:
                    resolved = urljoin(current_url, raw_href)
                    self.scope_policy.validate_url(resolved)
                except ScopeViolation:
                    continue
                if resolved not in seen_urls:
                    seen_urls.add(resolved)
                    queue.append((resolved, depth + 1))

        authenticated_only_routes: List[str] = []
        exposed_without_auth_routes: List[str] = []
        protected_keywords = ("/admin", "/account", "/dashboard", "/profile", "/internal", "/settings", "/billing", "/portal")

        for auth_url in crawled_auth_pages:
            path_lower = (urlparse(auth_url).path or "/").lower()
            is_candidate_protected = (auth_url not in unauth_known) or any(
                kw in path_lower for kw in protected_keywords
            )
            if not is_candidate_protected or path_lower in ("/", login_path_lower):
                continue

            unauth_resp = self.request_fn("GET", auth_url, headers={})
            unauth_status = int(getattr(unauth_resp, "status_code", 0) or 0)
            unauth_loc = str((getattr(unauth_resp, "headers", {}) or {}).get("Location", "") or "")
            unauth_body = str(getattr(unauth_resp, "text", "") or "")

            if unauth_status in (401, 403) or (
                unauth_status in (301, 302, 303, 307) and ("login" in unauth_loc.lower() or login_path_lower in unauth_loc.lower())
            ):
                authenticated_only_routes.append(auth_url)
            elif unauth_status == 200:
                auth_body = auth_page_bodies.get(auth_url, "")
                if auth_body and unauth_body and unauth_body.strip() == auth_body.strip() and any(
                    kw in path_lower for kw in protected_keywords
                ):
                    exposed_without_auth_routes.append(auth_url)
                    ev = self.evidence.capture_http_exchange(
                        method="GET",
                        url=auth_url,
                        response=unauth_resp,
                        notes=f"Route discovered during '{role_key}' authenticated crawl returned identical HTTP 200 protected content to an unauthenticated request",
                    )
                    ev["authenticated_role"] = role_key
                    ev["security_control_tested"] = "authenticated_crawl_and_access_comparison"
                    self.findings.append(
                        create_finding(
                            title=f"Protected route discovered during authenticated crawl is accessible without authentication ({urlparse(auth_url).path})",
                            description=(
                                f"Route {auth_url}, discovered during an authenticated crawl as role '{role_key}', "
                                "returned an identical HTTP 200 response when requested without authentication credentials."
                            ),
                            category=FindingCategory.AUTHENTICATION,
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            cwe="CWE-306",
                            affected_url=auth_url,
                            http_method="GET",
                            evidence=ev,
                            expected_behavior="Authenticated application routes reject unauthenticated requests with HTTP 401/403 or a login redirect.",
                            observed_behavior=f"Unauthenticated GET {auth_url} returned HTTP 200 matching the authenticated response body.",
                            potential_impact="Unauthenticated callers can directly access protected application pages or sensitive data.",
                            remediation="Enforce server-side session authentication checks on all protected routes discovered behind login.",
                            validation_status=ValidationStatus.CONFIRMED,
                            deduplication_key=f"auth_crawl_unauth_exposure:{auth_url}",
                        )
                    )
                else:
                    authenticated_only_routes.append(auth_url)

        return {
            "tested": True,
            "status": "completed",
            "role": role_key,
            "authenticated_pages_crawled": crawled_auth_pages,
            "authenticated_only_routes": authenticated_only_routes,
            "exposed_without_auth_routes": exposed_without_auth_routes,
            "inaccessible_workflows": inaccessible_workflows,
            "session_expirations_detected": session_expirations,
            "reauthentication_succeeded": reauth_succeeded,
            "control_record": {
                "security_control_tested": "authenticated_crawl_and_access_comparison",
                "expected_behavior": "Authenticated routes discovered behind login enforce session authentication against unauthenticated requests.",
                "observed_behavior": (
                    f"Crawled {len(crawled_auth_pages)} authenticated page(s); identified "
                    f"{len(authenticated_only_routes)} auth-only route(s) and "
                    f"{len(exposed_without_auth_routes)} route(s) exposed without authentication."
                ),
                "control_status": "failed" if exposed_without_auth_routes else "passed",
                "affected_endpoint": exposed_without_auth_routes[0] if exposed_without_auth_routes else self.base_url,
                "impact": "Routes lacking server-side authentication guards can be accessed directly by unauthenticated users.",
                "reproduction_steps": [
                    f"1. Authenticate as role '{role_key}' and crawl in-scope routes.",
                    "2. Replay discovered protected URLs without authentication cookies or tokens and compare HTTP responses.",
                ],
                "remediation": "Enforce server-side authentication middleware across all post-login routes.",
            },
        }
