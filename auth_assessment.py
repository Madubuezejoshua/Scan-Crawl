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
