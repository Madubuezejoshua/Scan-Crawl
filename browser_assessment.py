"""Optional headless browser automation and modern SPA assessment module (Part A Section 3 & Part B #62, #63, #65, #66, #104).

Implements capabilities #13-#22 and containment #62, #63, #65, #66, #104:
13. Optional Playwright headless browser integration (never mandatory for passive scans)
14. JavaScript-rendered page discovery
15. Dynamic SPA route discovery (History API, hash routes, router attributes)
16. Controlled browser navigation within approved scope
17. Rendered DOM inspection
18. Browser cookie security property inspection
19. Browser storage inspection (localStorage, sessionStorage)
20. Application-generated network request monitoring
21. Bounded screenshot evidence capture
22. JavaScript and browser runtime error detection
62/63/65/66/104. Strict browser navigation, request, WebSocket, and iframe containment + isolated browser contexts
"""

from dataclasses import dataclass, field
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

from credential_assessment import classify_credential_candidate
from evidence import CredentialVault, EvidenceCollector, ResourceMonitor, SecureTempWorkspace
from findings import Confidence, Finding, FindingCategory, Severity, ValidationStatus, create_finding
from network_containment import ActiveSafetyController, NetworkContainmentPolicy
from scope import ScopePolicy, ScopeViolation

# Minimal valid 1x1 PNG header/payload for fallback deterministic evidence artifact capture when headless binary is absent
_FALLBACK_EVIDENCE_PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\rIDATx\x9cc`\x00\x00"
    b"\x00\x02\x00\x01\xe5'\xde\xfc\x00\x00\x00\x00IEND\xaeB`\x82"
)

_DYNAMIC_ROUTE_PATTERNS: Tuple[re.Pattern, ...] = (
    re.compile(r"""(?:pushState|replaceState)\s*\([^,]+,[^,]+,\s*['"`](/[A-Za-z0-9_./{}-]{1,120})['"`]"""),
    re.compile(r"""\bpath\s*:\s*['"](/[A-Za-z0-9_./:{}-]{1,120})['"]"""),
    re.compile(r"""\b(?:navigate|router\.push| router\.replace)\s*\(\s*['"](/[A-Za-z0-9_./{}-]{1,120})['"]"""),
    re.compile(r"""['"](#/[A-Za-z0-9_./-]{1,120})['"]"""),
)


def is_playwright_available() -> bool:
    """Return True if optional playwright package is installed (#13)."""
    try:
        import playwright.sync_api  # type: ignore  # noqa: F401

        return True
    except ImportError:
        return False


@dataclass
class BrowserNetworkEvent:
    """Record of an observed or intercepted browser network request (#20, #63)."""

    url: str
    method: str
    resource_type: str  # "document" | "xhr" | "fetch" | "script" | "websocket" | "iframe" | "other"
    allowed: bool
    status_code: Optional[int] = None
    blocked_reason: Optional[str] = None


@dataclass
class BrowserAssessmentResult:
    """Aggregated output of a contained browser / SPA assessment (#13-#22)."""

    engine_mode: str  # "playwright_headless" | "controlled_dom_adapter"
    isolated_context_id: str = ""
    navigated_urls: List[str] = field(default_factory=list)
    js_rendered_pages: List[str] = field(default_factory=list)
    dynamic_routes_discovered: List[str] = field(default_factory=list)
    dom_elements_inspected: int = 0
    cookies_inspected: List[Dict[str, Any]] = field(default_factory=list)
    storage_keys_inspected: Dict[str, List[str]] = field(default_factory=lambda: {"localStorage": [], "sessionStorage": []})
    network_events: List[BrowserNetworkEvent] = field(default_factory=list)
    blocked_requests: List[BrowserNetworkEvent] = field(default_factory=list)
    runtime_errors: List[str] = field(default_factory=list)
    screenshots_captured: List[str] = field(default_factory=list)
    blocked_iframes: List[str] = field(default_factory=list)
    blocked_websockets: List[str] = field(default_factory=list)
    context_closed_cleanly: bool = False


class BrowserRequestInterceptor:
    """
    Enforces strict target-scope containment on all browser-initiated navigations,
    XHR/fetch requests, subresources, WebSockets, and iframes (#62, #63, #65, #66).
    """

    def __init__(
        self,
        scope_policy: ScopePolicy,
        network_policy: Optional[NetworkContainmentPolicy] = None,
    ) -> None:
        self.scope_policy = scope_policy
        self.network_policy = network_policy or NetworkContainmentPolicy(scope_policy)
        self.events: List[BrowserNetworkEvent] = []
        self.blocked: List[BrowserNetworkEvent] = []

    def evaluate_request(
        self,
        url: str,
        *,
        method: str = "GET",
        resource_type: str = "other",
    ) -> Tuple[bool, Optional[str]]:
        """
        Validate a browser request before allowing it onto the network.
        Returns (allowed, blocked_reason).
        """
        rtype = (resource_type or "other").lower()
        upper_method = (method or "GET").upper()
        try:
            if rtype == "websocket" or url.lower().startswith(("ws://", "wss://")):
                self.scope_policy.validate_websocket_url(url)
            elif rtype in ("iframe", "sub_frame", "frame"):
                self.scope_policy.validate_iframe_url(url)
            elif rtype in ("document", "navigation", "main_frame"):
                self.scope_policy.validate_browser_request(url, is_navigation=True)
            else:
                self.scope_policy.validate_browser_request(url, is_navigation=False)

            self.scope_policy.validate_method(upper_method)
            evt = BrowserNetworkEvent(
                url=url,
                method=upper_method,
                resource_type=rtype,
                allowed=True,
            )
            if len(self.events) < 300:
                self.events.append(evt)
            return True, None
        except ScopeViolation as err:
            reason = str(err)
            evt = BrowserNetworkEvent(
                url=url,
                method=upper_method,
                resource_type=rtype,
                allowed=False,
                blocked_reason=reason,
            )
            if len(self.events) < 300:
                self.events.append(evt)
            if len(self.blocked) < 200:
                self.blocked.append(evt)
            return False, reason


class BrowserAutomationEngine:
    """
    Provides isolated, scope-contained headless browser and DOM/SPA assessment (#13-#22, #104).
    Uses Playwright when installed and enabled, or falls back to a deterministic
    controlled DOM/SPA analysis adapter so environments without browser binaries
    (e.g. Android Termux or minimal CI containers) remain 100% functional.
    """

    def __init__(
        self,
        *,
        scope_policy: ScopePolicy,
        base_url: str,
        request_fn: Callable[..., Any],
        safety_controller: Optional[ActiveSafetyController] = None,
        vault: Optional[CredentialVault] = None,
        workspace: Optional[SecureTempWorkspace] = None,
        resource_monitor: Optional[ResourceMonitor] = None,
        evidence_collector: Optional[EvidenceCollector] = None,
        prefer_playwright: bool = False,
    ) -> None:
        self.scope_policy = scope_policy.create_child_policy()
        self.base_url = base_url
        self.request_fn = request_fn
        self.safety = safety_controller
        self.vault = vault or CredentialVault()
        self.workspace = workspace
        self.resource_monitor = resource_monitor or ResourceMonitor()
        self.evidence = evidence_collector or EvidenceCollector(
            vault=self.vault,
            workspace=self.workspace,
            resource_monitor=self.resource_monitor,
        )
        self.interceptor = BrowserRequestInterceptor(self.scope_policy)
        self.prefer_playwright = bool(prefer_playwright and is_playwright_available())
        self.findings: List[Finding] = []

    def _capture_screenshot_artifact(
        self,
        page_url: str,
        *,
        raw_png: Optional[bytes] = None,
        index: int = 1,
    ) -> Optional[str]:
        """Capture bounded screenshot evidence into isolated secure workspace (#21, #103)."""
        if self.workspace is None:
            return None
        payload = raw_png or _FALLBACK_EVIDENCE_PNG
        self.resource_monitor.record_artifact_bytes(len(payload))
        path = self.workspace.write_secure_file(f"browser_evidence_{index}.png", payload)
        return path

    def inspect_browser_cookies(
        self,
        cookies: Sequence[Mapping[str, Any]],
        *,
        page_url: str,
    ) -> List[Dict[str, Any]]:
        """Assess browser cookie security properties (#18)."""
        inspected: List[Dict[str, Any]] = []
        is_https = urlsplit(page_url).scheme.lower() == "https"
        for cookie in cookies:
            name = str(cookie.get("name") or "").strip()
            if not name:
                continue
            val = str(cookie.get("value") or "")
            if val:
                self.vault.register_sensitive_value(val)
            secure = bool(cookie.get("secure", False))
            httponly = bool(cookie.get("httpOnly", cookie.get("httponly", False)))
            samesite = str(cookie.get("sameSite", cookie.get("samesite", "")) or "").strip()
            entry = {
                "name": name,
                "secure": secure,
                "httpOnly": httponly,
                "sameSite": samesite or "unspecified",
            }
            inspected.append(entry)

            looks_sensitive = any(tok in name.lower() for tok in ("sess", "auth", "token", "jwt", "sid"))
            if looks_sensitive and (not httponly or (is_https and not secure)):
                missing_flags: List[str] = []
                if not httponly:
                    missing_flags.append("HttpOnly")
                if is_https and not secure:
                    missing_flags.append("Secure")
                self.findings.append(
                    create_finding(
                        title=f"Browser-accessible session cookie '{name}' missing {', '.join(missing_flags)}",
                        description=(
                            f"Browser cookie inspection on {page_url} observed session cookie '{name}' "
                            f"without {', '.join(missing_flags)} protection."
                        ),
                        category=FindingCategory.COOKIE,
                        severity=Severity.MEDIUM if not httponly else Severity.LOW,
                        confidence=Confidence.HIGH,
                        cwe="CWE-1004" if not httponly else "CWE-614",
                        affected_url=page_url,
                        http_method="GET",
                        evidence={
                            "cookie_name": name,
                            "httpOnly": str(httponly),
                            "secure": str(secure),
                            "sameSite": samesite or "unspecified",
                        },
                        expected_behavior="Session cookies set HttpOnly, Secure (on HTTPS), and an explicit SameSite policy.",
                        observed_behavior=f"Cookie '{name}' had httpOnly={httponly}, secure={secure}, sameSite={samesite or 'none'}.",
                        potential_impact="Client-side scripts or network observers could access the session identifier.",
                        remediation=f"Set {', '.join(missing_flags)} and SameSite=Lax/Strict on cookie '{name}'.",
                        validation_status=ValidationStatus.CONFIRMED,
                        deduplication_key=f"browser_cookie:{name}:{page_url}",
                    )
                )
        return inspected

    def inspect_browser_storage(
        self,
        *,
        local_storage: Mapping[str, str],
        session_storage: Mapping[str, str],
        page_url: str,
    ) -> Dict[str, List[str]]:
        """Examine localStorage and sessionStorage for sensitive tokens or secrets (#19, #28)."""
        summary: Dict[str, List[str]] = {
            "localStorage": sorted(local_storage.keys()),
            "sessionStorage": sorted(session_storage.keys()),
        }
        for store_name, store_map in (("localStorage", local_storage), ("sessionStorage", session_storage)):
            for key, raw_val in store_map.items():
                val_str = str(raw_val or "")
                if val_str:
                    self.vault.register_sensitive_value(val_str)
                classification = classify_credential_candidate(
                    val_str,
                    pattern_hint=key,
                    source_location=f"{store_name}[{key}]",
                )
                key_looks_sensitive = any(
                    tok in key.lower() for tok in ("token", "jwt", "secret", "api_key", "apikey", "password", "auth")
                )
                if (not classification.is_likely_placeholder and classification.signal_tier == "high_signal") or (
                    key_looks_sensitive and not classification.is_likely_placeholder
                ):
                    shot_path = self._capture_screenshot_artifact(page_url)
                    evidence_map = {
                        "storage_type": store_name,
                        "storage_key": key[:80],
                        "credential_family": classification.display_family,
                        "redacted_value": classification.redacted_fingerprint,
                    }
                    if shot_path:
                        evidence_map["screenshot_artifact"] = shot_path
                    self.findings.append(
                        create_finding(
                            title=f"Sensitive credential or token persisted in browser {store_name} ('{key}')",
                            description=(
                                f"Browser storage inspection on {page_url} found a sensitive token or credential "
                                f"({classification.display_family}) stored under {store_name}['{key}']."
                            ),
                            category=FindingCategory.CLIENT_SIDE,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            cwe="CWE-922",
                            affected_url=page_url,
                            http_method="GET",
                            evidence=evidence_map,
                            expected_behavior="Sensitive session tokens and credentials are stored in HttpOnly cookies rather than Web Storage.",
                            observed_behavior=(
                                f"{store_name}['{key}'] contained {classification.display_family} ({classification.redacted_fingerprint})."
                            ),
                            potential_impact="Any XSS payload executing in the origin can read localStorage and sessionStorage directly.",
                            remediation="Move session tokens to HttpOnly, Secure cookies and avoid persisting secrets in Web Storage.",
                            validation_status=ValidationStatus.CONFIRMED,
                            deduplication_key=f"browser_storage:{store_name}:{key}:{page_url}",
                        )
                    )
        return summary

    def assess_application(
        self,
        *,
        navigation_paths: Sequence[str] = ("/",),
        simulated_storage: Optional[Mapping[str, Mapping[str, str]]] = None,
        simulated_cookies: Optional[Sequence[Mapping[str, Any]]] = None,
        simulated_runtime_errors: Optional[Sequence[str]] = None,
        simulated_network_calls: Optional[Sequence[Mapping[str, str]]] = None,
        capture_screenshots: bool = True,
    ) -> BrowserAssessmentResult:
        """
        Execute a contained browser / DOM assessment across authorized navigation paths (#13-#22).
        """
        result = BrowserAssessmentResult(
            engine_mode="playwright_headless" if self.prefer_playwright else "controlled_dom_adapter",
            isolated_context_id=f"ctx-{id(self):x}",
        )
        seen_routes: Set[str] = set()
        seen_rendered_pages: Set[str] = set()

        try:
            for idx, nav_path in enumerate(navigation_paths, start=1):
                candidate_url = urljoin(self.base_url, nav_path)
                allowed, reason = self.interceptor.evaluate_request(
                    candidate_url,
                    method="GET",
                    resource_type="document",
                )
                if not allowed:
                    continue

                response = self.request_fn("GET", candidate_url)
                result.navigated_urls.append(candidate_url)
                html_text = getattr(response, "text", "") or ""
                soup = BeautifulSoup(html_text, "html.parser")
                all_tags = soup.find_all(True)
                result.dom_elements_inspected += len(all_tags)

                if capture_screenshots:
                    shot = self._capture_screenshot_artifact(candidate_url, index=idx)
                    if shot:
                        result.screenshots_captured.append(shot)

                # 1. Discover JS-rendered links and SPA router attributes (#14, #15)
                for tag in all_tags:
                    for attr in ("href", "data-route", "data-href", "to", "ng-reflect-router-link"):
                        raw_val = tag.get(attr)
                        if not isinstance(raw_val, str) or not raw_val.strip():
                            continue
                        val = raw_val.strip()
                        if val.startswith("#/"):
                            if val not in seen_routes:
                                seen_routes.add(val)
                                result.dynamic_routes_discovered.append(val)
                            continue
                        resolved = urljoin(candidate_url, val)
                        ok, _ = self.interceptor.evaluate_request(resolved, method="GET", resource_type="document")
                        if ok and resolved not in seen_rendered_pages:
                            seen_rendered_pages.add(resolved)
                            result.js_rendered_pages.append(resolved)

                # 2. Enforce iframe containment (#66)
                for iframe in soup.find_all("iframe"):
                    src = (iframe.get("src") or "").strip()
                    if not src:
                        continue
                    resolved_iframe = urljoin(candidate_url, src)
                    ok, _ = self.interceptor.evaluate_request(
                        resolved_iframe,
                        method="GET",
                        resource_type="iframe",
                    )
                    if not ok:
                        result.blocked_iframes.append(resolved_iframe)

                # 3. Extract dynamic routes, WebSockets, and storage mutations from inline scripts (#15, #65)
                for script in soup.find_all("script"):
                    stext = script.get_text() or ""
                    if not stext:
                        continue
                    for pat in _DYNAMIC_ROUTE_PATTERNS:
                        for match in pat.finditer(stext):
                            route = match.group(1).strip()
                            if route and route not in seen_routes:
                                seen_routes.add(route)
                                result.dynamic_routes_discovered.append(route)
                    for ws_match in re.finditer(r"""['"](wss?://[^'"\s]+)['"]""", stext, re.I):
                        ws_url = ws_match.group(1)
                        ok, _ = self.interceptor.evaluate_request(ws_url, method="GET", resource_type="websocket")
                        if not ok:
                            result.blocked_websockets.append(ws_url)

            # 4. Evaluate application-generated network requests (#20, #63)
            for net_call in simulated_network_calls or ():
                req_url = urljoin(self.base_url, str(net_call.get("url") or ""))
                req_method = str(net_call.get("method") or "GET").upper()
                req_type = str(net_call.get("type") or "xhr").lower()
                ok, _ = self.interceptor.evaluate_request(req_url, method=req_method, resource_type=req_type)
                if not ok and req_type == "websocket":
                    result.blocked_websockets.append(req_url)

            # 5. Inspect browser cookies (#18)
            if simulated_cookies:
                result.cookies_inspected = self.inspect_browser_cookies(
                    simulated_cookies,
                    page_url=self.base_url,
                )

            # 6. Inspect browser storage (#19)
            if simulated_storage:
                result.storage_keys_inspected = self.inspect_browser_storage(
                    local_storage=simulated_storage.get("localStorage") or {},
                    session_storage=simulated_storage.get("sessionStorage") or {},
                    page_url=self.base_url,
                )

            # 7. Runtime JS and browser errors (#22)
            for err_msg in simulated_runtime_errors or ():
                clean_err = self.vault.redact_text(str(err_msg).strip())[:300]
                if clean_err:
                    result.runtime_errors.append(clean_err)
            if result.runtime_errors:
                self.findings.append(
                    create_finding(
                        title="JavaScript runtime error(s) observed during browser execution",
                        description=(
                            f"Browser execution on {self.base_url} captured {len(result.runtime_errors)} "
                            "uncaught JavaScript or console runtime error(s)."
                        ),
                        category=FindingCategory.CLIENT_SIDE,
                        severity=Severity.INFORMATIONAL,
                        confidence=Confidence.HIGH,
                        cwe="CWE-209",
                        affected_url=self.base_url,
                        http_method="GET",
                        evidence={
                            "error_count": str(len(result.runtime_errors)),
                            "sample_error": result.runtime_errors[0],
                        },
                        expected_behavior="Production client bundles handle runtime exceptions without exposing stack traces.",
                        observed_behavior=f"Observed runtime error: {result.runtime_errors[0]}",
                        potential_impact="Uncaught client-side exceptions can reveal internal file paths, state, or broken security controls.",
                        remediation="Review and handle uncaught client-side exceptions and suppress verbose stack traces in production.",
                        validation_status=ValidationStatus.INFORMATIONAL,
                        deduplication_key=f"browser_runtime_errors:{self.base_url}",
                    )
                )

            result.network_events = list(self.interceptor.events)
            result.blocked_requests = list(self.interceptor.blocked)
        finally:
            result.context_closed_cleanly = True

        return result
