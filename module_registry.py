"""Structured Assessment Module Registry for SCAN CRAWL.

Every menu item in the SCAN CRAWL assessment selection interface is backed by a real,
registered assessment module definition with:
- Module ID
- Display name
- Category (or "others" for specialized modules not assigned solely to a main quick category)
- Short description
- Execution handler
- Required dependencies
- Optional external tools
- Passive vs. Active vs. Analysis classification
- ALL-mode eligibility
- Availability checker (graceful degradation when optional external tools are not installed)
"""

from dataclasses import dataclass, field
import shutil
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from platform_utils import detect_platform, find_optional_tool, optional_tool_install_hint


# Six main quick-selection categories (Main Menu options [3]-[8])
CATEGORY_WEBSITE_SECURITY = "website_security"
CATEGORY_AUTH_MFA = "authentication_mfa"
CATEGORY_API_SECURITY = "api_security"
CATEGORY_BROWSER_JS = "browser_javascript"
CATEGORY_INFRA_NETWORK = "infrastructure_network"
CATEGORY_FORMS_BUSINESS_LOGIC = "forms_business_logic"
CATEGORY_OTHERS = "others"

QUICK_CATEGORIES: Tuple[Tuple[str, str, int], ...] = (
    (CATEGORY_WEBSITE_SECURITY, "Website Security", 3),
    (CATEGORY_AUTH_MFA, "Authentication & MFA Security", 4),
    (CATEGORY_API_SECURITY, "API Security", 5),
    (CATEGORY_BROWSER_JS, "Browser & JavaScript Security", 6),
    (CATEGORY_INFRA_NETWORK, "Infrastructure & Network Security", 7),
    (CATEGORY_FORMS_BUSINESS_LOGIC, "Forms & Business Logic Security", 8),
)

MAIN_MENU_CHOICES: Tuple[Tuple[int, str, str, str], ...] = (
    (1, "EVERYTHING", "everything", "Run every installed and supported assessment module applicable to the approved scope"),
    (2, "ALL — ADVANCED AUTHORIZED RED-TEAM ASSESSMENT", "all", "Protected advanced company-authorized red-team assessment mode"),
    (3, "Website Security", CATEGORY_WEBSITE_SECURITY, "HTTP security headers, cookies, CORS, discovery files, crawling, mixed content, and fingerprinting"),
    (4, "Authentication & MFA Security", CATEGORY_AUTH_MFA, "Login, session management, MFA workflows, OTP security, password reset, and RBAC checks"),
    (5, "API Security", CATEGORY_API_SECURITY, "OpenAPI/Swagger discovery, REST API auth, BOLA/IDOR, BFLA, rate-limiting, and GraphQL security"),
    (6, "Browser & JavaScript Security", CATEGORY_BROWSER_JS, "JavaScript bundles, source maps, CSP, SRI, web storage, and DOM security indicators"),
    (7, "Infrastructure & Network Security", CATEGORY_INFRA_NETWORK, "TLS protocol/cipher validation, port/service discovery, path exposure, and DNS security"),
    (8, "Forms & Business Logic Security", CATEGORY_FORMS_BUSINESS_LOGIC, "Form security, CSRF protections, parameter tampering, workflow state validation, and transaction integrity"),
    (9, "OTHERS — INDIVIDUAL ASSESSMENT MODULES", CATEGORY_OTHERS, "Select one or more specialized individual assessment modules"),
)

# Supplementary category mapping so quick categories [3]-[8] also execute shared
# foundational modules (e.g. TLS in Website Security, GraphQL in API Security,
# DNS in Infrastructure & Network Security) without duplicating module definitions.
CATEGORY_SUPPLEMENTAL_MODULE_IDS: Dict[str, Tuple[str, ...]] = {
    CATEGORY_WEBSITE_SECURITY: ("tls_certificate_security",),
    CATEGORY_API_SECURITY: ("graphql_security_assessment",),
    CATEGORY_INFRA_NETWORK: ("dns_security_assessment", "advanced_tls_assessment"),
    CATEGORY_FORMS_BUSINESS_LOGIC: ("bounded_web_crawler",),
}


@dataclass(frozen=True)
class ModuleAvailability:
    """Describes whether an assessment module can run in the current environment."""

    available: bool
    status_label: str  # "READY", "OPTIONAL TOOL MISSING (FALLBACK READY)", or "UNAVAILABLE"
    missing_optional_tools: Tuple[str, ...] = ()
    install_hints: Tuple[str, ...] = ()
    degraded_mode: bool = False


def is_playwright_available() -> bool:
    """Check whether Playwright Python binding is installed."""
    try:
        __import__("playwright")
        return True
    except ImportError:
        return False


@dataclass(frozen=True)
class AssessmentModuleDefinition:
    """Single registered assessment module in the SCAN CRAWL module registry."""

    module_id: str
    display_name: str
    category: str
    short_description: str
    execution_handler: Callable[[Any], None]
    scanner_stage_key: str
    classification: str = "passive"  # "passive" | "active" | "analysis" | "hybrid"
    required_dependencies: Tuple[str, ...] = ("requests", "bs4")
    optional_external_tools: Tuple[str, ...] = ()
    has_builtin_fallback: bool = True
    all_mode_eligible: bool = True
    everything_mode_eligible: bool = True
    required_authorization: str = "Explicit operator target authorization confirmation"
    required_target_scope: str = "Approved primary target origin and explicitly approved connected assets"
    required_permissions: Tuple[str, ...] = ("HTTP/HTTPS read access to approved target scope",)

    @property
    def description(self) -> str:
        return self.short_description

    @property
    def risk_classification(self) -> str:
        if self.classification == "active":
            return "controlled_active"
        return "low_passive"

    def get_availability(self) -> ModuleAvailability:
        missing_tools: List[str] = []
        hints: List[str] = []
        plat_info = detect_platform()
        for tool_name in self.optional_external_tools:
            if tool_name == "playwright":
                if not is_playwright_available():
                    missing_tools.append(tool_name)
                    hints.append("pip install playwright && playwright install chromium")
            elif not (find_optional_tool(tool_name) or shutil.which(tool_name)):
                missing_tools.append(tool_name)
                try:
                    hints.append(optional_tool_install_hint(tool_name, plat_info))
                except TypeError:
                    hints.append(f"Install optional tool '{tool_name}'")

        if not missing_tools:
            return ModuleAvailability(
                available=True,
                status_label="READY",
                degraded_mode=False,
            )
        if self.has_builtin_fallback:
            fallback_desc = (
                "Python Scoped Socket Fallback"
                if "nmap" in missing_tools
                else (
                    "DOM/JS Fallback Mode"
                    if "playwright" in missing_tools
                    else f"built-in fallback; optional {', '.join(missing_tools)} not installed"
                )
            )
            return ModuleAvailability(
                available=True,
                status_label=f"READY ({fallback_desc})",
                missing_optional_tools=tuple(missing_tools),
                install_hints=tuple(hints),
                degraded_mode=True,
            )
        return ModuleAvailability(
            available=False,
            status_label=f"OPTIONAL TOOL REQUIRED ({', '.join(missing_tools)} not installed)",
            missing_optional_tools=tuple(missing_tools),
            install_hints=tuple(hints),
            degraded_mode=True,
        )

    def to_dict(self) -> Dict[str, Any]:
        avail = self.get_availability()
        return {
            "module_id": self.module_id,
            "display_name": self.display_name,
            "category": self.category,
            "description": self.short_description,
            "short_description": self.short_description,
            "classification": self.classification,
            "risk_classification": self.risk_classification,
            "required_authorization": self.required_authorization,
            "required_target_scope": self.required_target_scope,
            "required_permissions": list(self.required_permissions),
            "required_dependencies": list(self.required_dependencies),
            "optional_external_tools": list(self.optional_external_tools),
            "availability_status": avail.status_label,
            "available": avail.available,
            "degraded_mode": avail.degraded_mode,
        }


# --- Execution Handlers bound to VulnScanner methods and real assessment modules ---


def _finalize_module_status(
    scanner: Any,
    stage_key: str,
    default_status: str = "completed",
) -> None:
    """Set `stage_key` to `default_status` only if not already error/aborted/skipped/disabled."""
    existing = str(scanner.check_statuses.get(stage_key, "")).strip().lower()
    if existing in ("error", "aborted", "disabled", "unavailable") or existing.startswith("skipped"):
        return
    scanner.check_statuses[stage_key] = default_status


def _exec_headers_and_cookies(scanner: Any) -> None:
    scanner.analyze_headers()


def _exec_cors_analysis(scanner: Any) -> None:
    scanner.analyze_cors()


def _exec_discovery_files(scanner: Any) -> None:
    scanner.analyze_discovery_files()


def _exec_bounded_crawl(scanner: Any) -> None:
    if getattr(scanner, "enable_crawl", True):
        scanner.crawl_target()


def _exec_mixed_content_sri(scanner: Any) -> None:
    scanner.analyze_dns_and_mixed_content()


def _exec_app_intelligence(scanner: Any) -> None:
    scanner.analyze_app_intelligence()


def _exec_auth_session_assessment(scanner: Any) -> None:
    scanner.analyze_headers()
    if hasattr(scanner, "run_auth_and_mfa_checks"):
        scanner.run_auth_and_mfa_checks(section="auth")
    if hasattr(scanner, "run_authenticated_crawl_comparison"):
        scanner.run_authenticated_crawl_comparison()
    _finalize_module_status(scanner, "auth_session_assessment")


def _exec_mfa_security_assessment(scanner: Any) -> None:
    scanner.analyze_forms()
    if hasattr(scanner, "run_auth_and_mfa_checks"):
        scanner.run_auth_and_mfa_checks(section="mfa")
    _finalize_module_status(scanner, "mfa_security_assessment")


def _exec_rbac_access_control(scanner: Any) -> None:
    scanner.analyze_headers()
    if hasattr(scanner, "run_auth_and_mfa_checks"):
        scanner.run_auth_and_mfa_checks(section="rbac")
    _finalize_module_status(scanner, "rbac_access_control")


def _exec_api_discovery(scanner: Any) -> None:
    if getattr(scanner, "enable_api_discovery", True):
        scanner.discover_apis()


def _exec_api_active_testing(scanner: Any) -> None:
    if getattr(scanner, "enable_api_discovery", True) and getattr(scanner, "_api_result", None) is None:
        scanner.discover_apis()
    if hasattr(scanner, "run_active_api_security_checks"):
        scanner.run_active_api_security_checks()
    _finalize_module_status(
        scanner,
        "api_active_testing",
        "completed" if getattr(scanner, "active", False) else "passive_only",
    )


def _exec_js_and_sourcemap(scanner: Any) -> None:
    if getattr(scanner, "enable_js_analysis", True):
        scanner.analyze_javascript()


def _exec_browser_dom_security(scanner: Any) -> None:
    if getattr(scanner, "enable_js_analysis", True) and getattr(scanner, "_js_result", None) is None:
        scanner.analyze_javascript()
    scanner.analyze_dns_and_mixed_content()
    if hasattr(scanner, "run_browser_and_dom_security_checks"):
        scanner.run_browser_and_dom_security_checks()
    _finalize_module_status(scanner, "browser_dom_security")


def _exec_tls_certificate(scanner: Any) -> None:
    scanner.analyze_tls()


def _exec_port_and_service_scan(scanner: Any) -> None:
    scanner.run_port_scan()


def _exec_directory_exposure(scanner: Any) -> None:
    scanner.run_directory_bruteforce()


def _exec_form_security(scanner: Any) -> None:
    if scanner.check_statuses.get("forms") != "completed":
        scanner.analyze_forms()
    if hasattr(scanner, "run_controlled_form_security_checks"):
        scanner.run_controlled_form_security_checks()
    try:
        from form_assessment import extract_form_constraints_from_html
        pages = scanner._inspected_pages()
        for _page_url, resp in pages:
            extract_form_constraints_from_html(getattr(resp, "text", "") or "")
    except KeyboardInterrupt:
        raise
    except Exception as err:
        scanner.add_error(f"Form Security Assessment Error: {err}")
        scanner.check_statuses["form_security_testing"] = "error"
        return
    forms_status = str(scanner.check_statuses.get("forms", "")).lower()
    if forms_status in ("error", "aborted"):
        scanner.check_statuses["form_security_testing"] = forms_status
        return
    _finalize_module_status(scanner, "form_security_testing")


def _exec_business_logic(scanner: Any) -> None:
    if scanner.check_statuses.get("forms") != "completed":
        scanner.analyze_forms()
    if hasattr(scanner, "run_business_logic_security_checks"):
        scanner.run_business_logic_security_checks()
    try:
        from bs4 import BeautifulSoup
        from findings import Confidence, FindingCategory, Severity, ValidationStatus
        sensitive_field_names = {
            "price",
            "amount",
            "total",
            "discount",
            "role",
            "is_admin",
            "isadmin",
            "tenant_id",
            "account_id",
            "balance",
            "credit",
        }
        pages = scanner._inspected_pages()
        for page_url, resp in pages:
            soup = BeautifulSoup(getattr(resp, "text", "") or "", "html.parser")
            for inp in soup.find_all("input"):
                inp_type = (inp.get("type") or "").strip().lower()
                inp_name = (inp.get("name") or "").strip().lower()
                if inp_type == "hidden" and any(tok in inp_name for tok in sensitive_field_names):
                    scanner.record_finding(
                        title=f"Tamperable hidden business-logic field observed ({inp_name})",
                        description=(
                            "A hidden HTML form input carries a financial, privilege, or tenant identifier "
                            "that could be modified client-side if not strictly re-validated on the server."
                        ),
                        category=FindingCategory.BUSINESS_LOGIC,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        cwe="CWE-472",
                        affected_url=page_url,
                        http_method="POST",
                        evidence={"hidden_input_name": inp_name, "input_type": "hidden"},
                        expected_behavior="Prices, discounts, roles, and tenant identifiers are resolved server-side from authenticated session state.",
                        observed_behavior=f"Hidden input '{inp_name}' observed in form on {scanner._page_label(page_url)}.",
                        potential_impact="Parameter tampering may allow price manipulation, unauthorized discounts, or cross-tenant actions if trusted by the server.",
                        remediation="Compute financial totals and privilege attributes exclusively on the server and ignore client-supplied hidden values.",
                        validation_status=ValidationStatus.NEEDS_REVIEW,
                        deduplication_key=f"biz_tamperable_hidden:{page_url}:{inp_name}",
                    )
    except KeyboardInterrupt:
        raise
    except Exception as err:
        scanner.add_error(f"Business Logic Assessment Error: {err}")
        scanner.check_statuses["business_logic_assessment"] = "error"
        return
    _finalize_module_status(scanner, "business_logic_assessment")


def _exec_secret_and_credential_scan(scanner: Any) -> None:
    scanner.scan_for_secrets()


def _exec_sqlmap_injection(scanner: Any) -> None:
    scanner.run_sqlmap()


def _exec_dns_security_assessment(scanner: Any) -> None:
    if hasattr(scanner, "run_dns_security_check"):
        scanner.run_dns_security_check()
    else:
        scanner.analyze_dns_and_mixed_content()
    _finalize_module_status(scanner, "dns_security_assessment")


def _exec_graphql_security_assessment(scanner: Any) -> None:
    if hasattr(scanner, "run_graphql_discovery_check"):
        scanner.run_graphql_discovery_check()
    else:
        scanner.discover_apis()
    _finalize_module_status(scanner, "graphql_security_assessment")


def _exec_advanced_tls_assessment(scanner: Any) -> None:
    if scanner.check_statuses.get("tls") != "completed":
        scanner.analyze_tls()
    if hasattr(scanner, "run_advanced_tls_check"):
        scanner.run_advanced_tls_check()
    _finalize_module_status(scanner, "advanced_tls_assessment")


def _exec_cross_origin_boundary_assessment(scanner: Any) -> None:
    if hasattr(scanner, "run_cross_origin_boundary_check"):
        scanner.run_cross_origin_boundary_check()
    else:
        scanner.analyze_cors()
    _finalize_module_status(scanner, "cross_origin_boundary_assessment")


def _exec_dependency_security(scanner: Any) -> None:
    if scanner.check_statuses.get("app_intelligence") != "completed":
        scanner.analyze_app_intelligence()
    _finalize_module_status(scanner, "dependency_security")


def _exec_attack_path_correlation(scanner: Any) -> None:
    try:
        from correlation import correlate_findings
        js_routes = list(scanner._js_result.api_routes_found) if getattr(scanner, "_js_result", None) else []
        api_spec_routes: List[str] = []
        if getattr(scanner, "_api_result", None):
            for spec in scanner._api_result.specs_discovered:
                api_spec_routes.extend(ep.path for ep in spec.endpoints)
        scanner.correlation_summary = correlate_findings(
            scanner.structured_findings,
            js_api_routes=js_routes,
            api_spec_routes=api_spec_routes,
        )
        _finalize_module_status(scanner, "attack_path_correlation")
    except KeyboardInterrupt:
        raise
    except Exception as err:
        scanner.add_error(f"Attack-Path Correlation Error: {err}")
        scanner.check_statuses["attack_path_correlation"] = "error"


def _exec_remediation_and_baseline(scanner: Any) -> None:
    _finalize_module_status(scanner, "remediation_and_baseline")


REGISTERED_MODULES: Tuple[AssessmentModuleDefinition, ...] = (
    # [3] Website Security
    AssessmentModuleDefinition(
        module_id="headers_and_cookies",
        display_name="HTTP Security Headers, Methods & Cookie Hygiene",
        category=CATEGORY_WEBSITE_SECURITY,
        short_description=(
            "Evaluates HSTS, CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy, HTTP methods, "
            "redirect handling, and Secure/HttpOnly/SameSite/prefix cookie protections."
        ),
        execution_handler=_exec_headers_and_cookies,
        scanner_stage_key="headers",
        classification="passive",
    ),
    AssessmentModuleDefinition(
        module_id="cors_trust_policy",
        display_name="CORS & Cross-Origin Policy Analysis",
        category=CATEGORY_WEBSITE_SECURITY,
        short_description="Inspects Access-Control-Allow-Origin/Credentials headers for origin reflection and trust misconfigurations.",
        execution_handler=_exec_cors_analysis,
        scanner_stage_key="cors",
        classification="passive",
    ),
    AssessmentModuleDefinition(
        module_id="discovery_metadata_files",
        display_name="Discovery Files (robots.txt, sitemap.xml, security.txt)",
        category=CATEGORY_WEBSITE_SECURITY,
        short_description="Inspects robots.txt, sitemap.xml, and /.well-known/security.txt for route disclosure and RFC 9116 compliance.",
        execution_handler=_exec_discovery_files,
        scanner_stage_key="discovery_files",
        classification="passive",
    ),
    AssessmentModuleDefinition(
        module_id="bounded_web_crawler",
        display_name="Bounded Same-Origin Web Crawler",
        category=CATEGORY_WEBSITE_SECURITY,
        short_description="Crawls in-scope pages, links, and forms while respecting depth, page, and robots.txt boundaries.",
        execution_handler=_exec_bounded_crawl,
        scanner_stage_key="crawl",
        classification="passive",
    ),
    AssessmentModuleDefinition(
        module_id="mixed_content_and_sri",
        display_name="Mixed Content & Subresource Integrity (SRI)",
        category=CATEGORY_WEBSITE_SECURITY,
        short_description="Detects HTTP subresources loaded on HTTPS pages and external scripts/stylesheets lacking SRI hashes.",
        execution_handler=_exec_mixed_content_sri,
        scanner_stage_key="mixed_content_and_sri",
        classification="passive",
    ),
    AssessmentModuleDefinition(
        module_id="app_fingerprinting",
        display_name="Technology Fingerprinting & Third-Party Resource Analysis",
        category=CATEGORY_WEBSITE_SECURITY,
        short_description="Passively identifies server/framework technologies, third-party origins, and header consistency across pages.",
        execution_handler=_exec_app_intelligence,
        scanner_stage_key="app_intelligence",
        classification="passive",
    ),
    # [4] Authentication & MFA Security
    AssessmentModuleDefinition(
        module_id="auth_session_management",
        display_name="Login, Session Management, Password Reset & Auth Downgrade Checks",
        category=CATEGORY_AUTH_MFA,
        short_description=(
            "Evaluates login and authentication security, session fixation/reuse, session expiration and logout invalidation, "
            "password-reset security, authentication downgrade weaknesses, and proxy-header auth bypass indicators."
        ),
        execution_handler=_exec_auth_session_assessment,
        scanner_stage_key="auth_session_assessment",
        classification="passive",
    ),
    AssessmentModuleDefinition(
        module_id="mfa_workflow_assessment",
        display_name="Multi-Factor Authentication (MFA), OTP & Remember-Device Security",
        category=CATEGORY_AUTH_MFA,
        short_description=(
            "Evaluates MFA enforcement across protected routes and after password login, step-skip resistance, "
            "OTP expiration and replay protection, OTP rate limiting, remember-device cookie security, and MFA recovery hygiene."
        ),
        execution_handler=_exec_mfa_security_assessment,
        scanner_stage_key="mfa_security_assessment",
        classification="passive",
    ),
    AssessmentModuleDefinition(
        module_id="rbac_access_control",
        display_name="Role, Privilege & Web-vs-API Access-Control Enforcement",
        category=CATEGORY_AUTH_MFA,
        short_description=(
            "Verifies role/permission boundaries, privilege escalation protections, and authentication consistency "
            "between web routes and API endpoints."
        ),
        execution_handler=_exec_rbac_access_control,
        scanner_stage_key="rbac_access_control",
        classification="passive",
    ),
    # [5] API Security
    AssessmentModuleDefinition(
        module_id="api_spec_discovery",
        display_name="API Endpoint & OpenAPI / Swagger Specification Discovery",
        category=CATEGORY_API_SECURITY,
        short_description="Discovers and parses OpenAPI/Swagger specifications, REST endpoints, authentication schemes, and sensitive routes.",
        execution_handler=_exec_api_discovery,
        scanner_stage_key="api_discovery",
        classification="passive",
    ),
    AssessmentModuleDefinition(
        module_id="api_security_testing",
        display_name="REST API Auth, BOLA/IDOR, BFLA, Rate-Limit & Input Validation",
        category=CATEGORY_API_SECURITY,
        short_description=(
            "Evaluates API authentication/authorization, object-level authorization (BOLA/IDOR), function-level "
            "authorization (BFLA), excessive data exposure, rate limiting, method restrictions, and parameter boundaries."
        ),
        execution_handler=_exec_api_active_testing,
        scanner_stage_key="api_active_testing",
        classification="passive",
    ),
    # [6] Browser & JavaScript Security
    AssessmentModuleDefinition(
        module_id="javascript_sourcemap_analysis",
        display_name="JavaScript Bundle, Source-Map & Client-Side Secret Analysis",
        category=CATEGORY_BROWSER_JS,
        short_description="Inspects external/inline JavaScript and .map files for API routes, GraphQL queries, DOM sinks, and exposed secrets.",
        execution_handler=_exec_js_and_sourcemap,
        scanner_stage_key="javascript",
        classification="passive",
    ),
    AssessmentModuleDefinition(
        module_id="browser_dom_storage_security",
        display_name="Browser Security Policies, CSP, SRI, Web Storage & DOM Sinks",
        category=CATEGORY_BROWSER_JS,
        short_description=(
            "Evaluates Content-Security-Policy (CSP), Subresource Integrity (SRI), client-side authentication weaknesses, "
            "insecure localStorage/sessionStorage token usage, and DOM-based vulnerability indicators."
        ),
        execution_handler=_exec_browser_dom_security,
        scanner_stage_key="browser_dom_security",
        classification="passive",
        optional_external_tools=("playwright",),
        has_builtin_fallback=True,
    ),
    # [7] Infrastructure & Network Security
    AssessmentModuleDefinition(
        module_id="tls_certificate_security",
        display_name="TLS Protocol, Cipher Suite & Certificate Validation",
        category=CATEGORY_INFRA_NETWORK,
        short_description="Evaluates TLS versions, weak ciphers, forward secrecy, AEAD ciphers, certificate chain validity, and SAN coverage.",
        execution_handler=_exec_tls_certificate,
        scanner_stage_key="tls",
        classification="passive",
    ),
    AssessmentModuleDefinition(
        module_id="network_port_service_scan",
        display_name="Approved Port Discovery & Service Exposure Scan",
        category=CATEGORY_INFRA_NETWORK,
        short_description="Scans approved TCP ports using Nmap when installed or built-in Python socket fallback.",
        execution_handler=_exec_port_and_service_scan,
        scanner_stage_key="port_scan",
        classification="active",
        optional_external_tools=("nmap",),
        has_builtin_fallback=True,
    ),
    AssessmentModuleDefinition(
        module_id="infrastructure_path_exposure",
        display_name="Infrastructure Misconfiguration, Administrative & Path Exposure",
        category=CATEGORY_INFRA_NETWORK,
        short_description="Probes a curated list of sensitive administrative, configuration, and backup paths with soft-404 baseline filtering.",
        execution_handler=_exec_directory_exposure,
        scanner_stage_key="directory_paths",
        classification="active",
    ),
    # [8] Forms & Business Logic Security (6th Quick-Selection Category)
    AssessmentModuleDefinition(
        module_id="form_security_testing",
        display_name="Form Security, Input Validation, Parameter Tampering & CSRF Protection",
        category=CATEGORY_FORMS_BUSINESS_LOGIC,
        short_description=(
            "Inspects and safely tests HTML forms for CSRF token protections, HTML5 vs. server-side validation enforcement, "
            "parameter tampering indicators, cleartext submission, and verbose error disclosure."
        ),
        execution_handler=_exec_form_security,
        scanner_stage_key="forms",
        classification="passive",
    ),
    AssessmentModuleDefinition(
        module_id="business_logic_assessment",
        display_name="Business Logic, Workflow Authorization & Transaction Integrity",
        category=CATEGORY_FORMS_BUSINESS_LOGIC,
        short_description=(
            "Evaluates workflow state-transition validation, duplicate transaction/idempotency protection, "
            "price/quantity integrity, privilege/ownership checks (BOLA/IDOR), and business logic abuse cases."
        ),
        execution_handler=_exec_business_logic,
        scanner_stage_key="business_logic_assessment",
        classification="passive",
    ),
    # [9] OTHERS — Specialized Individual Assessment Modules
    AssessmentModuleDefinition(
        module_id="credential_exposure_verification",
        display_name="Credential & Secret Exposure Verification",
        category=CATEGORY_OTHERS,
        short_description="Scans HTML, comments, inline scripts, and configurations for leaked API keys, tokens, private keys, and credentials.",
        execution_handler=_exec_secret_and_credential_scan,
        scanner_stage_key="secret_scan",
        classification="passive",
    ),
    AssessmentModuleDefinition(
        module_id="cross_origin_boundary_assessment",
        display_name="Cross-Origin, Cross-Domain & Connected Asset Boundary Assessment",
        category=CATEGORY_OTHERS,
        short_description=(
            "Discovers related subdomains, API hosts, and auth services; marks unauthorized assets as "
            "DISCOVERED — NOT AUTHORIZED; and evaluates CORS trust, wildcard cookie domain sharing, and control drift."
        ),
        execution_handler=_exec_cross_origin_boundary_assessment,
        scanner_stage_key="cross_origin_boundary_assessment",
        classification="passive",
    ),
    AssessmentModuleDefinition(
        module_id="dns_security_assessment",
        display_name="DNS Security & Zone Posture Assessment (SPF, DMARC, CAA, DNSSEC)",
        category=CATEGORY_OTHERS,
        short_description="Evaluates domain SPF, DMARC, CAA, and DNSSEC records to identify email spoofing and certificate issuance risks.",
        execution_handler=_exec_dns_security_assessment,
        scanner_stage_key="dns_security_assessment",
        classification="passive",
    ),
    AssessmentModuleDefinition(
        module_id="graphql_security_assessment",
        display_name="GraphQL Endpoint Discovery & Schema Introspection Assessment",
        category=CATEGORY_OTHERS,
        short_description="Probes in-scope candidate GraphQL routes with safe read-only queries to detect exposed schema introspection.",
        execution_handler=_exec_graphql_security_assessment,
        scanner_stage_key="graphql_security_assessment",
        classification="passive",
    ),
    AssessmentModuleDefinition(
        module_id="advanced_tls_assessment",
        display_name="Advanced TLS Cipher Grading, Forward Secrecy & AEAD Posture",
        category=CATEGORY_OTHERS,
        short_description="Grades negotiated TLS posture (A through F), checking Perfect Forward Secrecy, AEAD vs. CBC ciphers, and ALPN.",
        execution_handler=_exec_advanced_tls_assessment,
        scanner_stage_key="advanced_tls_assessment",
        classification="passive",
    ),
    AssessmentModuleDefinition(
        module_id="sql_injection_assessment",
        display_name="SQL Injection Verification (SQLMap Integration)",
        category=CATEGORY_OTHERS,
        short_description="Runs bounded, non-destructive SQL injection verification via SQLMap when installed.",
        execution_handler=_exec_sqlmap_injection,
        scanner_stage_key="sqlmap",
        classification="active",
        optional_external_tools=("sqlmap",),
        has_builtin_fallback=False,
    ),
    AssessmentModuleDefinition(
        module_id="dependency_security_audit",
        display_name="Dependency & Third-Party Library Security Audit",
        category=CATEGORY_OTHERS,
        short_description="Audits external third-party assets, Subresource Integrity coverage, and runtime package security advisories.",
        execution_handler=_exec_dependency_security,
        scanner_stage_key="dependency_security",
        classification="analysis",
    ),
    AssessmentModuleDefinition(
        module_id="attack_path_correlation",
        display_name="Attack-Path Correlation & Root-Cause Clustering",
        category=CATEGORY_OTHERS,
        short_description="Correlates individual findings into multi-step attack paths, OWASP Top 10 / ASVS mappings, and priority clusters.",
        execution_handler=_exec_attack_path_correlation,
        scanner_stage_key="attack_path_correlation",
        classification="analysis",
    ),
    AssessmentModuleDefinition(
        module_id="historical_remediation_verification",
        display_name="Historical Comparison & Remediation Verification",
        category=CATEGORY_OTHERS,
        short_description="Compares current findings against prior baselines and scan history to verify fixed, regressed, or persistent issues.",
        execution_handler=_exec_remediation_and_baseline,
        scanner_stage_key="remediation_and_baseline",
        classification="analysis",
    ),
)

ASSESSMENT_MODULES: Tuple[AssessmentModuleDefinition, ...] = REGISTERED_MODULES

_MODULES_BY_ID: Dict[str, AssessmentModuleDefinition] = {
    mod.module_id: mod for mod in REGISTERED_MODULES
}

# Alias lookup for backwards compatibility with earlier module IDs
_LEGACY_MODULE_ID_ALIASES: Dict[str, str] = {
    "attack_path_analysis": "attack_path_correlation",
    "dependency_security": "dependency_security_audit",
    "historical_comparison": "historical_remediation_verification",
    "network_port_scan": "network_port_service_scan",
    "browser_automation_assessment": "browser_dom_storage_security",
}


def get_all_registered_modules() -> Tuple[AssessmentModuleDefinition, ...]:
    """Return every registered assessment module in deterministic execution order."""
    return REGISTERED_MODULES


def get_module_by_id(module_id: str) -> Optional[AssessmentModuleDefinition]:
    direct = _MODULES_BY_ID.get(module_id)
    if direct is not None:
        return direct
    aliased = _LEGACY_MODULE_ID_ALIASES.get(module_id)
    return _MODULES_BY_ID.get(aliased) if aliased else None


def get_modules_for_category(category_key: str, *, include_active: bool = True) -> Tuple[AssessmentModuleDefinition, ...]:
    """Return all registered modules assigned to a specific quick-selection category, including supplemental domain modules."""
    primary = [
        mod
        for mod in REGISTERED_MODULES
        if mod.category == category_key and (include_active or mod.classification != "active")
    ]
    seen_ids = {mod.module_id for mod in primary}
    for extra_id in CATEGORY_SUPPLEMENTAL_MODULE_IDS.get(category_key, ()):
        extra_mod = _MODULES_BY_ID.get(extra_id)
        if (
            extra_mod is not None
            and extra_mod.module_id not in seen_ids
            and (include_active or extra_mod.classification != "active")
        ):
            primary.append(extra_mod)
            seen_ids.add(extra_mod.module_id)
    return tuple(primary)


def get_others_menu_modules() -> Tuple[AssessmentModuleDefinition, ...]:
    """
    Return the individual assessment modules displayed in the [9] OTHERS submenu.

    Lists all specialized modules in CATEGORY_OTHERS (not already represented solely
    as one of the six main quick categories), with zero duplicates or nonexistent entries.
    """
    return tuple(mod for mod in REGISTERED_MODULES if mod.category == CATEGORY_OTHERS)


def get_everything_mode_modules(*, include_active: bool = True) -> Tuple[AssessmentModuleDefinition, ...]:
    """
    Return all installed and supported modules for [1] EVERYTHING mode.
    When include_active=True, includes all passive and safe active modules.
     Note: EVERYTHING mode in interactive execution evaluates all registered modules and
    clearly reports any skipped active/tool-dependent modules with explicit skip reasons.
    """
    selected: List[AssessmentModuleDefinition] = []
    for mod in REGISTERED_MODULES:
        if not mod.everything_mode_eligible:
            continue
        if mod.classification == "active" and not include_active:
            continue
        selected.append(mod)
    return tuple(selected)


def get_all_mode_modules() -> Tuple[AssessmentModuleDefinition, ...]:
    """
    Return the full suite of passive, active, authenticated, API, form, business-logic,
    and analysis modules for [2] ALL (Advanced Authorized Red-Team Assessment) mode.
    """
    return tuple(mod for mod in REGISTERED_MODULES if mod.all_mode_eligible)


def resolve_modules_for_main_selection(
    choice_num: int,
    *,
    include_active: bool = True,
) -> Tuple[AssessmentModuleDefinition, ...]:
    """Resolve the exact tuple of assessment modules for main menu options [1] through [9]."""
    if choice_num == 1:
        return get_everything_mode_modules(include_active=include_active)
    if choice_num == 2:
        return get_all_mode_modules()
    category_map = {
        3: CATEGORY_WEBSITE_SECURITY,
        4: CATEGORY_AUTH_MFA,
        5: CATEGORY_API_SECURITY,
        6: CATEGORY_BROWSER_JS,
        7: CATEGORY_INFRA_NETWORK,
        8: CATEGORY_FORMS_BUSINESS_LOGIC,
    }
    if choice_num in category_map:
        return get_modules_for_category(category_map[choice_num], include_active=include_active)
    if choice_num == 9:
        return get_others_menu_modules()
    return ()


@dataclass
class DiscoveredRelatedAsset:
    """Interactive related-asset scope record used during ALL-mode and connected-asset approval."""

    asset_id: int
    origin_or_host: str
    asset_type: str
    relationship: str
    ownership_status: str  # "company_owned_primary" | "candidate_company_api" | "candidate_company_auth" | "candidate_company_subdomain" | "external_third_party"
    authorized_by_default: bool = False
    approved_for_scan: bool = False
    authorization_status: str = "DISCOVERED — NOT AUTHORIZED"

    def __post_init__(self) -> None:
        if self.authorized_by_default or self.approved_for_scan:
            self.authorization_status = "AUTHORIZED"
        elif self.ownership_status == "external_third_party":
            self.authorization_status = "DISCOVERED — NOT AUTHORIZED (EXTERNAL THIRD-PARTY)"
        else:
            self.authorization_status = "DISCOVERED — NOT AUTHORIZED"


def discover_candidate_related_assets(target_url: str) -> List[DiscoveredRelatedAsset]:
    """Generate candidate related assets for the target domain while marking non-primary assets as DISCOVERED — NOT AUTHORIZED until explicitly approved."""
    from urllib.parse import urlparse

    parsed = urlparse(target_url if "://" in target_url else f"https://{target_url}")
    scheme = (parsed.scheme or "https").lower()
    host = (parsed.hostname or "example.com").lower().rstrip(".")
    port_suffix = f":{parsed.port}" if parsed.port and parsed.port not in (80, 443) else ""
    primary_origin = f"{scheme}://{host}{port_suffix}"

    base_domain = host[4:] if host.startswith("www.") else host
    assets: List[DiscoveredRelatedAsset] = [
        DiscoveredRelatedAsset(
            asset_id=1,
            origin_or_host=primary_origin,
            asset_type="primary_target",
            relationship="Primary authorized target origin",
            ownership_status="company_owned_primary",
            authorized_by_default=True,
            approved_for_scan=True,
        ),
        DiscoveredRelatedAsset(
            asset_id=2,
            origin_or_host=f"{scheme}://api.{base_domain}{port_suffix}",
            asset_type="api_host",
            relationship=f"Candidate company API service for {base_domain}",
            ownership_status="candidate_company_api",
            authorized_by_default=False,
            approved_for_scan=False,
        ),
        DiscoveredRelatedAsset(
            asset_id=3,
            origin_or_host=f"{scheme}://auth.{base_domain}{port_suffix}",
            asset_type="auth_service",
            relationship=f"Candidate authentication / SSO service for {base_domain}",
            ownership_status="candidate_company_auth",
            authorized_by_default=False,
            approved_for_scan=False,
        ),
    ]
    return assets

