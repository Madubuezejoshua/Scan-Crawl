"""Dynamic JavaScript security analysis module (Part A Section 4).

Implements capabilities #23-#28:
23. Runtime JavaScript behavior analysis
24. Safe DOM-based XSS source-to-sink taint & canary flow testing (non-destructive)
25. Runtime DOM manipulation analysis (innerHTML, outerHTML, document.write, eval, Function)
26. Runtime network analysis (cleartext calls, query-string token leakage, unexpected origins)
27. Client-side security inspection (postMessage origin validation, target=_blank rel=noopener, prototype pollution sinks)
28. Browser runtime storage checks (localStorage/sessionStorage sensitive data persistence)
"""

from dataclasses import dataclass, field
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from evidence import CredentialVault, EvidenceCollector
from findings import Confidence, Finding, FindingCategory, Severity, ValidationStatus, create_finding
from scope import ScopePolicy

DOM_CANARY_TOKEN = "SCANCRAWL_DOM_CANARY_9a4c"

# Matches attacker-controllable DOM sources flowing into dangerous sinks (#24, #25)
_TAINTED_DOM_FLOW_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    (
        "innerHTML_from_location",
        re.compile(
            r"""\.innerHTML\s*=\s*[^;\n]{0,160}\b(?:location\.(?:hash|search|href)|document\.URL|document\.referrer|window\.name)\b""",
            re.I,
        ),
    ),
    (
        "document_write_from_location",
        re.compile(
            r"""\bdocument\.write(?:ln)?\s*\([^)\n]{0,160}\b(?:location\.(?:hash|search|href)|document\.URL|document\.referrer|window\.name)\b""",
            re.I,
        ),
    ),
    (
        "eval_from_location_or_message",
        re.compile(
            r"""\b(?:eval|Function|setTimeout|setInterval)\s*\([^)\n]{0,160}\b(?:location\.(?:hash|search|href)|event\.data|e\.data|msg\.data)\b""",
            re.I,
        ),
    ),
)

_UNSAFE_DOM_MANIPULATION_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("innerHTML_assignment", re.compile(r"""\.innerHTML\s*=""")),
    ("outerHTML_assignment", re.compile(r"""\.outerHTML\s*=""")),
    ("document_write", re.compile(r"""\bdocument\.write(?:ln)?\s*\(""")),
    ("insertAdjacentHTML", re.compile(r"""\.insertAdjacentHTML\s*\(""")),
    ("dynamic_code_eval", re.compile(r"""(?:\beval\s*\(|\bnew\s+Function\s*\()""")),
)

_POSTMESSAGE_LISTENER_RE = re.compile(
    r"""addEventListener\s*\(\s*['"]message['"]\s*,\s*(?:function\s*\(\s*(\w+)\s*\)|(?:\(\s*(\w+)\s*\)|(\w+))\s*=>)\s*\{([^}]{1,600})\}""",
    re.DOTALL,
)

_PROTOTYPE_POLLUTION_SINK_RE = re.compile(
    r"""(?:__proto__|constructor\s*\[\s*['"]prototype['"]\s*\]|Object\.assign\s*\(\s*[^,]+,\s*JSON\.parse\s*\(\s*(?:decodeURIComponent\s*\()?\s*location\.)""",
    re.I,
)

_SENSITIVE_QUERY_PARAM_RE = re.compile(
    r"""[?&](?:token|access_token|api_key|apikey|secret|password|passwd|jwt|session_id|sid)=([^&#\s'"]+)""",
    re.I,
)


@dataclass
class DynamicJSAnalysisReport:
    """Summary of dynamic JavaScript and client-side runtime analysis (#23-#28)."""

    scripts_evaluated: int = 0
    tainted_dom_flows: List[Dict[str, str]] = field(default_factory=list)
    canary_reflections_in_sinks: List[Dict[str, str]] = field(default_factory=list)
    unsafe_dom_manipulations: List[Dict[str, str]] = field(default_factory=list)
    suspicious_network_requests: List[Dict[str, str]] = field(default_factory=list)
    client_side_weaknesses: List[Dict[str, str]] = field(default_factory=list)
    runtime_storage_issues: List[Dict[str, str]] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)


def run_dynamic_js_analysis(
    *,
    page_url: str,
    html_content: str,
    external_js_payloads: Sequence[Tuple[str, str]] = (),
    observed_network_requests: Sequence[Mapping[str, Any]] = (),
    runtime_storage_snapshot: Optional[Mapping[str, Mapping[str, str]]] = None,
    canary_rendered_dom: Optional[str] = None,
    scope_policy: Optional[ScopePolicy] = None,
    vault: Optional[CredentialVault] = None,
) -> DynamicJSAnalysisReport:
    """
    Analyze runtime JavaScript behavior, DOM XSS taint flows, DOM manipulation,
    runtime network requests, client-side security controls, and browser storage (#23-#28).
    """
    report = DynamicJSAnalysisReport()
    active_vault = vault or CredentialVault()
    soup = BeautifulSoup(html_content or "", "html.parser")

    script_sources: List[Tuple[str, str]] = []
    for idx, tag in enumerate(soup.find_all("script"), start=1):
        if not tag.get("src"):
            body = tag.get_text() or ""
            if body.strip():
                script_sources.append((f"{page_url}#inline-script-{idx}", body))
    for js_url, js_text in external_js_payloads:
        if js_text and js_text.strip():
            script_sources.append((js_url, js_text))

    report.scripts_evaluated = len(script_sources)

    # 1. Inspect runtime scripts for source-to-sink DOM XSS taint flows (#23, #24) and DOM manipulations (#25)
    for src_label, js_code in script_sources:
        for flow_name, flow_re in _TAINTED_DOM_FLOW_PATTERNS:
            match = flow_re.search(js_code)
            if match:
                snippet = active_vault.redact_text(match.group(0).strip())[:240]
                report.tainted_dom_flows.append(
                    {"source": src_label, "flow": flow_name, "snippet": snippet}
                )
                report.findings.append(
                    create_finding(
                        title=f"DOM-based XSS source-to-sink flow detected ({flow_name})",
                        description=(
                            f"JavaScript analysis at {src_label} identified untrusted client-side input "
                            f"(location/referrer/event.data) flowing directly into an executable or HTML sink ({flow_name})."
                        ),
                        category=FindingCategory.CLIENT_SIDE,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        cwe="CWE-79",
                        affected_url=page_url,
                        http_method="GET",
                        evidence={
                            "script_source": src_label,
                            "taint_flow": flow_name,
                            "code_excerpt": snippet,
                        },
                        expected_behavior="Untrusted URL parameters and postMessage payloads are never written to raw HTML or code-evaluation sinks.",
                        observed_behavior=f"Matched tainted source-to-sink assignment: {snippet}",
                        potential_impact="An attacker can craft a URL or message that executes arbitrary JavaScript in the victim's browser session.",
                        remediation="Use safe DOM APIs (textContent, createElement) or strict context-aware sanitization before updating the DOM.",
                        validation_status=ValidationStatus.CONFIRMED,
                        deduplication_key=f"dom_xss_flow:{flow_name}:{src_label}",
                    )
                )

        for sink_name, sink_re in _UNSAFE_DOM_MANIPULATION_PATTERNS:
            if sink_re.search(js_code):
                report.unsafe_dom_manipulations.append({"source": src_label, "sink": sink_name})

        # Client-side postMessage listener without origin validation (#27)
        for pm_match in _POSTMESSAGE_LISTENER_RE.finditer(js_code):
            evt_var = pm_match.group(1) or pm_match.group(2) or pm_match.group(3) or "event"
            handler_body = pm_match.group(4) or ""
            if f"{evt_var}.origin" not in handler_body and ".origin" not in handler_body:
                snippet = active_vault.redact_text(handler_body.strip())[:200]
                report.client_side_weaknesses.append(
                    {
                        "source": src_label,
                        "weakness": "postmessage_listener_missing_origin_check",
                        "snippet": snippet,
                    }
                )
                report.findings.append(
                    create_finding(
                        title="Window message listener omits event.origin verification",
                        description=(
                            f"A window 'message' event listener in {src_label} processes incoming postMessage "
                            "data without checking event.origin."
                        ),
                        category=FindingCategory.CLIENT_SIDE,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        cwe="CWE-346",
                        affected_url=page_url,
                        http_method="GET",
                        evidence={
                            "script_source": src_label,
                            "event_parameter": evt_var,
                            "handler_excerpt": snippet,
                        },
                        expected_behavior="postMessage listeners strictly verify event.origin against an explicit trusted allowlist.",
                        observed_behavior=f"Message handler using parameter '{evt_var}' lacked an '{evt_var}.origin' check.",
                        potential_impact="Any third-party page can send cross-window messages to trigger unauthorized state changes or DOM sinks.",
                        remediation="Validate event.origin against an explicit allowlist of trusted origins at the top of the message listener.",
                        validation_status=ValidationStatus.STRONGLY_SUSPECTED,
                        deduplication_key=f"postmessage_no_origin:{src_label}",
                    )
                )

        if _PROTOTYPE_POLLUTION_SINK_RE.search(js_code):
            report.client_side_weaknesses.append(
                {"source": src_label, "weakness": "prototype_pollution_sink"}
            )

    # 2. Check rendered canary reflection in dangerous DOM context (#24)
    if canary_rendered_dom and DOM_CANARY_TOKEN in canary_rendered_dom:
        canary_soup = BeautifulSoup(canary_rendered_dom, "html.parser")
        in_dangerous_node = False
        for node in canary_soup.find_all(["script", "iframe", "object", "embed"]):
            if DOM_CANARY_TOKEN in (node.get_text() or "") or any(
                DOM_CANARY_TOKEN in str(v) for v in node.attrs.values()
            ):
                in_dangerous_node = True
                break
        if in_dangerous_node:
            report.canary_reflections_in_sinks.append(
                {"page_url": page_url, "canary": DOM_CANARY_TOKEN}
            )
            report.findings.append(
                create_finding(
                    title="DOM-based XSS confirmed via synthetic canary reflection in active DOM node",
                    description=(
                        f"Synthetic canary token {DOM_CANARY_TOKEN} reached an active script/frame DOM element "
                        f"on {page_url} during dynamic DOM rendering."
                    ),
                    category=FindingCategory.CLIENT_SIDE,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    cwe="CWE-79",
                    affected_url=page_url,
                    http_method="GET",
                    evidence={
                        "canary_token": DOM_CANARY_TOKEN,
                        "rendered_in_active_dom_node": "true",
                    },
                    expected_behavior="Client-side rendering encodes untrusted parameters and never injects them into executable DOM nodes.",
                    observed_behavior=f"Synthetic canary {DOM_CANARY_TOKEN} appeared unencoded inside an executable DOM element.",
                    potential_impact="Arbitrary client-side script execution in the context of the user's session.",
                    remediation="Replace unsafe DOM sinks with safe text bindings and sanitize untrusted URL inputs.",
                    validation_status=ValidationStatus.CONFIRMED,
                    deduplication_key=f"dom_xss_canary:{page_url}",
                )
            )

    # 3. Check HTML client-side tabnabbing (target="_blank" without rel="noopener") (#27)
    unsafe_blank_links = []
    for a_tag in soup.find_all("a", target="_blank"):
        href = str(a_tag.get("href") or "").strip()
        if href.lower().startswith(("http://", "https://")):
            rels = {tok.lower() for tok in (a_tag.get("rel") or [])}
            if "noopener" not in rels and "noreferrer" not in rels:
                unsafe_blank_links.append(href)
    if unsafe_blank_links:
        report.client_side_weaknesses.append(
            {
                "source": page_url,
                "weakness": "target_blank_missing_noopener",
                "count": str(len(unsafe_blank_links)),
            }
        )

    # 4. Runtime network analysis (#26)
    page_is_https = urlsplit(page_url).scheme.lower() == "https"
    for req in observed_network_requests:
        req_url = str(req.get("url") or "").strip()
        req_method = str(req.get("method") or "GET").upper()
        if not req_url:
            continue
        parsed_req = urlsplit(req_url)

        # Detect token/credential leakage in URL query string
        if _SENSITIVE_QUERY_PARAM_RE.search(req_url):
            redacted_url = active_vault.redact_text(req_url)
            report.suspicious_network_requests.append(
                {"url": redacted_url, "reason": "sensitive_token_in_query_string"}
            )
            report.findings.append(
                create_finding(
                    title="Application network request transmits sensitive token in URL query string",
                    description=(
                        f"Runtime network monitoring observed a {req_method} request from {page_url} "
                        "passing a token, API key, or secret in the URL query string."
                    ),
                    category=FindingCategory.CLIENT_SIDE,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    cwe="CWE-598",
                    affected_url=page_url,
                    http_method=req_method,
                    evidence={
                        "request_method": req_method,
                        "redacted_request_url": redacted_url,
                        "issue": "sensitive parameter in query string",
                    },
                    expected_behavior="Authentication tokens and API keys are sent in HTTP request headers rather than URL query parameters.",
                    observed_behavior=f"Observed {req_method} request with sensitive query parameter: {redacted_url}",
                    potential_impact="Secrets in URLs are exposed in browser history, Referer headers, and proxy/server access logs.",
                    remediation="Transmit tokens and API keys in Authorization or custom HTTP headers.",
                    validation_status=ValidationStatus.CONFIRMED,
                    deduplication_key=f"runtime_net_query_secret:{redacted_url}",
                )
            )

        # Detect cleartext HTTP API request from HTTPS page
        if page_is_https and parsed_req.scheme.lower() == "http":
            redacted_url = active_vault.redact_text(req_url)
            report.suspicious_network_requests.append(
                {"url": redacted_url, "reason": "cleartext_http_from_https_origin"}
            )

    # 5. Browser runtime storage checks (#28)
    if runtime_storage_snapshot:
        for store_name in ("localStorage", "sessionStorage"):
            store = runtime_storage_snapshot.get(store_name) or {}
            for k, v in store.items():
                if any(tok in k.lower() for tok in ("token", "jwt", "secret", "password", "apikey", "api_key")):
                    active_vault.register_sensitive_value(str(v))
                    report.runtime_storage_issues.append(
                        {"storage": store_name, "key": k}
                    )

    return report
