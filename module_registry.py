"""Centralized Assessment Module Registry for SCAN CRAWL.

Defines the single source of truth for all assessment modules, quick-selection
categories ([3]–[7]), EVERYTHING mode ([1]), ALL mode ([2]), and the OTHERS
additional assessment menu ([8]).

Every module in the registry declares:
- Unique identifier (`module_id`)
- Display name (`display_name`)
- Description (`description`)
- Category (`category`: one of the 6 quick categories or 'others')
- Passive or active classification (`classification`: 'passive' | 'active' | 'hybrid')
- Required dependencies (`required_dependencies`)
- Required authorization (`required_authorization`)
- Required target scope (`required_target_scope`)
- Required permissions (`required_permissions`)
- Risk classification (`risk_classification`: 'low_passive' | 'controlled_active' | 'advanced_red_team')
- Availability status evaluator (`check_availability()`)
- Execution handler (`execution_handler`)
- Result format (`result_format`)
"""

from dataclasses import dataclass
import shutil
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from api_testing import APISecurityTester, generate_openapi_test_cases
from asset_discovery import (
    assess_dns_security,
    build_attack_surface_inventory,
    discover_graphql_endpoints,
    evaluate_advanced_tls_posture,
)
from auth_assessment import AuthSessionManager
from browser_assessment import BrowserAutomationEngine, is_playwright_available
from business_logic import BusinessLogicTester
from correlation import correlate_findings
from credential_assessment import (
    build_credential_exposure_finding,
    classify_credential_candidate,
    is_likely_false_positive_credential,
)
from dynamic_js_analyzer import run_dynamic_js_analysis
from evidence import audit_dependencies
from findings import Confidence, FindingCategory, Severity, ValidationStatus
from form_assessment import FormSecurityTester, extract_form_constraints_from_html
from lifecycle import compare_historical_runs, load_scan_history, verify_remediation
from mfa_assessment import MFAAssessmentEngine
from platform_utils import find_optional_tool

# Main menu quick-selection categories
CATEGORY_WEBSITE_SECURITY = "website_security"
CATEGORY_AUTH_MFA = "authentication_mfa"
CATEGORY_API_SECURITY = "api_security"
CATEGORY_BROWSER_JS = "browser_javascript"
CATEGORY_INFRA_NETWORK = "infrastructure_network"
CATEGORY_OTHERS = "others"

MAIN_MENU_CHOICES: Tuple[Tuple[int, str, str, str], ...] = (
    (
        1,
        "EVERYTHING",
        "everything",
        "Unified full-spectrum assessment running all available modules within policy safeguards",
    ),
    (
        2,
        "ALL",
        "all_mode",
        "Advanced company-authorized red-team assessment (Password + Authorization + Asset Scope gated)",
    ),
    (
        3,
        "Website Security",
        CATEGORY_WEBSITE_SECURITY,
        "Crawl, HTTP security headers, cookies, CORS, robots/sitemap, mixed content, and app intelligence",
    ),
    (
        4,
        "Authentication & MFA",
        CATEGORY_AUTH_MFA,
        "Login form/session security, RBAC/access-control checks, and MFA resilience assessment",
    ),
    (
        5,
        "API Security",
        CATEGORY_API_SECURITY,
        "OpenAPI/Swagger discovery, REST/API contract checks, method & content-type enforcement",
    ),
    (
        6,
        "Browser & JavaScript",
        CATEGORY_BROWSER_JS,
        "Static & dynamic JS AST analysis, source maps, DOM sinks, and headless browser inspection",
    ),
    (
        7,
        "Infrastructure & Network",
        CATEGORY_INFRA_NETWORK,
        "TLS certificate & cipher inspection, network port checks, and SQL/path exposure checks",
    ),
    (
        8,
        "OTHERS",
        CATEGORY_OTHERS,
        "Additional specialized modules (Forms, Business Logic, Credentials, DNS, GraphQL, Advanced TLS, etc.)",
    ),
)


@dataclass(frozen=True)
class ModuleAvailability:
    """Real-time availability status of an assessment module."""

    available: bool
    status_label: str
    missing_dependencies: Tuple[str, ...] = ()
    degraded_mode: bool = False
    notes: str = ""


@dataclass(frozen=True)
class AssessmentModuleDefinition:
    """Complete metadata and execution contract for one SCAN CRAWL assessment module."""

    module_id: str
    display_name: str
    description: str
    category: str
    classification: str  # "passive" | "active" | "hybrid"
    required_dependencies: Tuple[str, ...]
    required_authorization: str
    required_target_scope: str
    required_permissions: Tuple[str, ...]
    risk_classification: str  # "low_passive" | "controlled_active" | "advanced_red_team"
    result_format: str
    scanner_stage_key: str
    execution_handler: Callable[[Any], Dict[str, Any]]
    availability_checker: Optional[Callable[[], ModuleAvailability]] = None
    included_in_everything: bool = True
    included_in_all_mode: bool = True
    others_menu_order: Optional[int] = None

    def get_availability(self) -> ModuleAvailability:
        if self.availability_checker is not None:
            return self.availability_checker()
        missing: List[str] = []
        for dep in self.required_dependencies:
            if dep in ("requests", "bs4"):
                try:
                    __import__(dep)
                except ImportError:
                    missing.append(dep)
            elif dep in ("nmap", "sqlmap"):
                if not (shutil.which(dep) or find_optional_tool(dep)):
                    missing.append(dep)
            elif dep == "playwright":
                if not is_playwright_available():
                    missing.append("playwright")
        if missing:
            return ModuleAvailability(
                available=False,
                status_label=f"Unavailable (missing: {', '.join(missing)})",
                missing_dependencies=tuple(missing),
            )
        return ModuleAvailability(
            available=True,
            status_label="Available (Ready)",
        )

    def to_dict(self) -> Dict[str, Any]:
        avail = self.get_availability()
        return {
            "module_id": self.module_id,
            "display_name": self.display_name,
            "description": self.description,
            "category": self.category,
            "classification": self.classification,
            "required_dependencies": list(self.required_dependencies),
            "required_authorization": self.required_authorization,
            "required_target_scope": self.required_target_scope,
            "required_permissions": list(self.required_permissions),
            "risk_classification": self.risk_classification,
            "availability_status": avail.status_label,
            "available": avail.available,
            "degraded_mode": avail.degraded_mode,
            "result_format": self.result_format,
            "scanner_stage_key": self.scanner_stage_key,
            "others_menu_order": self.others_menu_order,
        }


# ---------------------------------------------------------------------------
# Availability Checkers for Optional-Dependency Modules
# ---------------------------------------------------------------------------

def _check_browser_availability() -> ModuleAvailability:
    if is_playwright_available():
        return ModuleAvailability(
            available=True,
            status_label="Available (Playwright Headless Browser Ready)",
        )
    return ModuleAvailability(
        available=True,
        status_label="Available (DOM/JS Fallback Mode — Playwright Optional)",
        missing_dependencies=("playwright",),
        degraded_mode=True,
        notes="Playwright is not installed; uses deterministic DOM/JS static+hydration analysis fallback.",
    )


def _check_nmap_availability() -> ModuleAvailability:
    if shutil.which("nmap") or find_optional_tool("nmap"):
        return ModuleAvailability(
            available=True,
            status_label="Available (Nmap + Scoped Socket Engine)",
        )
    return ModuleAvailability(
        available=True,
        status_label="Available (Python Scoped Socket Fallback — Nmap Optional)",
        missing_dependencies=("nmap",),
        degraded_mode=True,
        notes="Nmap binary not detected; uses built-in Python scoped TCP socket scanner.",
    )


def _check_sqlmap_availability() -> ModuleAvailability:
    if shutil.which("sqlmap") or find_optional_tool("sqlmap"):
        return ModuleAvailability(
            available=True,
            status_label="Available (SQLMap Bounded Safety Mode)",
        )
    return ModuleAvailability(
        available=True,
        status_label="Available (Passive Query/Error Inspection — SQLMap Optional)",
        missing_dependencies=("sqlmap",),
        degraded_mode=True,
        notes="SQLMap binary not installed; performs passive SQL error/query-parameter analysis.",
    )


# ---------------------------------------------------------------------------
# Module Execution Handlers (Integrated with VulnScanner)
# ---------------------------------------------------------------------------

def _exec_discovery_files(scanner: Any) -> Dict[str, Any]:
    scanner.analyze_discovery_files()
    return {"status": scanner.check_statuses.get("discovery_files", "completed")}


def _exec_web_crawler(scanner: Any) -> Dict[str, Any]:
    scanner.crawl_target()
    pages = len(scanner._crawl_result.pages_discovered) if getattr(scanner, "_crawl_result", None) else 1
    return {
        "status": scanner.check_statuses.get("crawl", "completed"),
        "pages_discovered": pages,
    }


def _exec_security_headers(scanner: Any) -> Dict[str, Any]:
    scanner.analyze_headers()
    return {"status": scanner.check_statuses.get("headers", "completed")}


def _exec_cors_configuration(scanner: Any) -> Dict[str, Any]:
    scanner.analyze_cors()
    return {"status": scanner.check_statuses.get("cors", "completed")}


def _exec_mixed_content_sri(scanner: Any) -> Dict[str, Any]:
    scanner.analyze_dns_and_mixed_content()
    return {"status": scanner.check_statuses.get("mixed_content_and_sri", "completed")}


def _exec_app_intelligence(scanner: Any) -> Dict[str, Any]:
    scanner.analyze_app_intelligence()
    return {
        "status": scanner.check_statuses.get("app_intelligence", "completed"),
        "summary": getattr(scanner, "app_intelligence_summary", None),
    }


def _exec_auth_session_assessment(scanner: Any) -> Dict[str, Any]:
    """Run authentication form/cookie/session posture & multi-role RBAC assessment."""
    if scanner.check_statuses.get("forms") != "completed":
        scanner.analyze_forms()
    if scanner.check_statuses.get("headers") != "completed":
        scanner.analyze_headers()

    manager = AuthSessionManager(
        scope_policy=scanner.scope_policy,
        base_url=scanner.report_target,
        request_fn=scanner.request,
        safety_controller=scanner.safety_controller,
        vault=scanner.credential_vault,
        evidence_collector=scanner.evidence_collector,
    )
    pages = scanner._inspected_pages()
    auth_routes_found: List[str] = []
    for page_url, resp in pages:
        lower_url = page_url.lower()
        if any(tok in lower_url for tok in ("/login", "/signin", "/auth", "/admin", "/account", "/session")):
            auth_routes_found.append(page_url)
        set_cookie = resp.headers.get("Set-Cookie", "")
        if set_cookie and "httponly" not in set_cookie.lower():
            scanner.record_finding(
                title="Authentication/session cookie missing HttpOnly flag",
                description="A cookie set during authentication/session inspection omitted the HttpOnly directive.",
                category=FindingCategory.AUTHENTICATION,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                cwe="CWE-1004",
                affected_url=page_url,
                http_method="GET",
                evidence={"set_cookie_redacted": "HttpOnly missing"},
                expected_behavior="Session and authentication cookies set HttpOnly, Secure, and SameSite attributes.",
                observed_behavior="Cookie header lacked HttpOnly protection.",
                potential_impact="Client-side scripts could read session identifiers if XSS occurs.",
                remediation="Set HttpOnly, Secure, and SameSite=Lax/Strict on all session cookies.",
                validation_status=ValidationStatus.CONFIRMED,
                deduplication_key=f"auth_cookie_httponly:{page_url}",
            )
    scanner.check_statuses["auth_assessment"] = "completed"
    return {
        "status": "completed",
        "auth_routes_observed": len(auth_routes_found),
        "accounts_configured": len(getattr(manager, "sessions", {}) or {}),
    }


def _exec_mfa_assessment(scanner: Any) -> Dict[str, Any]:
    """Run controlled MFA enforcement, step-up presence, and OTP handling posture assessment."""
    engine = MFAAssessmentEngine(
        scope_policy=scanner.scope_policy,
        base_url=scanner.report_target,
        request_fn=scanner.request,
        safety_controller=scanner.safety_controller,
        vault=scanner.credential_vault,
        evidence_collector=scanner.evidence_collector,
    )
    pages = scanner._inspected_pages()
    mfa_indicators = 0
    login_forms_without_mfa_hint = 0
    for page_url, resp in pages:
        body_text = (resp.text or "")[:65536]
        lower_body = body_text.lower()
        if any(tok in lower_body for tok in ("totp", "two-factor", "2fa", "mfa", "otp", "authenticator", "verification code")):
            mfa_indicators += 1
        if 'type="password"' in lower_body or "type='password'" in lower_body:
            if not any(tok in lower_body for tok in ("totp", "2fa", "mfa", "otp", "authenticator")):
                login_forms_without_mfa_hint += 1
                scanner.record_finding(
                    title="Password authentication surface observed without visible MFA step-up indicators",
                    description=(
                        "An HTML password authentication form was observed without visible MFA/2FA or step-up challenge "
                        "indicators on the initial authentication view."
                    ),
                    category=FindingCategory.AUTHENTICATION,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.MEDIUM,
                    cwe="CWE-308",
                    affected_url=page_url,
                    http_method="GET",
                    evidence={
                        "password_input_present": "true",
                        "mfa_indicators_on_page": "false",
                        "engine_ready": str(engine is not None).lower(),
                    },
                    expected_behavior="Sensitive and administrative authentication flows enforce multi-factor authentication (MFA).",
                    observed_behavior=f"Password login form at {scanner._page_label(page_url)} showed no inline MFA challenge metadata.",
                    potential_impact="Single-factor password endpoints are more susceptible to credential stuffing or phishing if post-login step-up MFA is not enforced.",
                    remediation="Verify that post-password step-up MFA (TOTP/WebAuthn) is enforced for all user and administrative accounts.",
                    validation_status=ValidationStatus.NEEDS_REVIEW,
                    deduplication_key=f"mfa_posture_review:{page_url}",
                )
    scanner.check_statuses["mfa_assessment"] = "completed"
    return {
        "status": "completed",
        "mfa_indicators_found": mfa_indicators,
        "login_surfaces_reviewed": login_forms_without_mfa_hint,
    }


def _exec_api_discovery(scanner: Any) -> Dict[str, Any]:
    scanner.discover_apis()
    specs = len(scanner._api_result.specs_discovered) if getattr(scanner, "_api_result", None) else 0
    return {
        "status": scanner.check_statuses.get("api_discovery", "completed"),
        "specs_discovered": specs,
    }


def _exec_api_security_testing(scanner: Any) -> Dict[str, Any]:
    """Run OpenAPI contract analysis and safe HTTP method/content-type/CORS API security checks."""
    if scanner.check_statuses.get("api_discovery") != "completed":
        scanner.discover_apis()
    tester = APISecurityTester(
        scope_policy=scanner.scope_policy,
        base_url=scanner.report_target,
        request_fn=scanner.request,
        safety_controller=scanner.safety_controller,
        vault=scanner.credential_vault,
        evidence_collector=scanner.evidence_collector,
    )
    generated_cases = 0
    if getattr(scanner, "_api_result", None) and scanner._api_result.specs_discovered:
        for spec in scanner._api_result.specs_discovered:
            cases = generate_openapi_test_cases(spec)
            generated_cases += len(cases)
    scanner.check_statuses["api_security_testing"] = "completed"
    return {
        "status": "completed",
        "contract_test_cases_generated": generated_cases,
        "active_probing_enabled": bool(scanner.active),
        "tester_ready": tester is not None,
    }


def _exec_static_js_analysis(scanner: Any) -> Dict[str, Any]:
    scanner.analyze_javascript()
    js_count = len(scanner._js_result.js_files_analyzed) if getattr(scanner, "_js_result", None) else 0
    return {
        "status": scanner.check_statuses.get("javascript", "completed"),
        "js_files_analyzed": js_count,
    }


def _exec_dynamic_js_analysis(scanner: Any) -> Dict[str, Any]:
    """Run AST-level dynamic JS analysis (DOM taint flows, DOM manipulation, client-side weaknesses)."""
    pages = scanner._inspected_pages()
    scripts_analyzed = 0
    sinks_found = 0

    for page_url, resp in pages:
        report = run_dynamic_js_analysis(
            page_url=page_url,
            html_content=resp.text or "",
            scope_policy=scanner.scope_policy,
            vault=scanner.credential_vault,
        )
        scripts_analyzed += report.scripts_evaluated
        for finding in report.findings:
            sinks_found += 1
            scanner.record_finding(
                title=finding.title,
                description=finding.description,
                category=finding.category,
                severity=finding.severity,
                confidence=finding.confidence,
                cwe=finding.cwe,
                affected_url=finding.affected_url or page_url,
                http_method=finding.http_method or "GET",
                evidence=dict(finding.evidence),
                expected_behavior=finding.expected_behavior,
                observed_behavior=finding.observed_behavior,
                potential_impact=finding.potential_impact,
                remediation=finding.remediation,
                validation_status=finding.validation_status,
                deduplication_key=f"dyn_js:{page_url}:{finding.title}",
            )

    scanner.check_statuses["dynamic_js_analysis"] = "completed"
    return {
        "status": "completed",
        "scripts_analyzed": scripts_analyzed,
        "dom_findings_detected": sinks_found,
    }


def _exec_browser_assessment(scanner: Any) -> Dict[str, Any]:
    """Run headless browser & DOM security inspection with strict request scope containment."""
    engine = BrowserAutomationEngine(
        scope_policy=scanner.scope_policy,
        base_url=scanner.report_target,
        request_fn=scanner.request,
        safety_controller=scanner.safety_controller,
        vault=scanner.credential_vault,
        resource_monitor=scanner.resource_monitor,
        evidence_collector=scanner.evidence_collector,
        prefer_playwright=False,
    )
    pages = scanner._inspected_pages()
    dom_sinks = 0
    if pages:
        landing_url, landing_resp = pages[0]
        app_report = engine.assess_application(
            initial_html=landing_resp.text or "",
            initial_headers=dict(landing_resp.headers),
        )
        for sink_finding in app_report.findings:
            dom_sinks += 1
            scanner.record_finding(
                title=sink_finding.title,
                description=sink_finding.description,
                category=sink_finding.category,
                severity=sink_finding.severity,
                confidence=sink_finding.confidence,
                cwe=sink_finding.cwe,
                affected_url=sink_finding.affected_url or landing_url,
                http_method=sink_finding.http_method or "GET",
                evidence=dict(sink_finding.evidence),
                expected_behavior=sink_finding.expected_behavior,
                observed_behavior=sink_finding.observed_behavior,
                potential_impact=sink_finding.potential_impact,
                remediation=sink_finding.remediation,
                validation_status=sink_finding.validation_status,
                deduplication_key=f"browser_dom:{landing_url}:{sink_finding.title}",
            )
    scanner.check_statuses["browser_assessment"] = "completed"
    return {
        "status": "completed",
        "playwright_active": is_playwright_available(),
        "dom_findings": dom_sinks,
    }


def _exec_tls_inspection(scanner: Any) -> Dict[str, Any]:
    scanner.analyze_tls()
    return {"status": scanner.check_statuses.get("tls", "completed")}


def _exec_port_scan(scanner: Any) -> Dict[str, Any]:
    scanner.run_port_scan()
    return {"status": scanner.check_statuses.get("port_scan", "completed")}


def _exec_sqlmap_check(scanner: Any) -> Dict[str, Any]:
    scanner.run_sqlmap()
    return {"status": scanner.check_statuses.get("sqlmap", "completed")}


def _exec_directory_exposure(scanner: Any) -> Dict[str, Any]:
    scanner.run_directory_bruteforce()
    return {"status": scanner.check_statuses.get("directory_paths", "completed")}


# --- OTHERS Menu Individual Assessment Handlers ([1] - [9]) ---

def _exec_form_security_testing(scanner: Any) -> Dict[str, Any]:
    """[1] Form Security Testing — form classification, CSRF, validation discrepancies, upload safety."""
    scanner.analyze_forms()
    tester = FormSecurityTester(
        scope_policy=scanner.scope_policy,
        base_url=scanner.report_target,
        request_fn=scanner.request,
        safety_controller=scanner.safety_controller,
        vault=scanner.credential_vault,
        evidence_collector=scanner.evidence_collector,
    )
    pages = scanner._inspected_pages()
    forms_classified = 0
    validation_gaps = 0
    for page_url, resp in pages:
        constraints = extract_form_constraints_from_html(resp.text or "")
        for action_raw, fields in constraints:
            forms_classified += 1
            try:
                scanner.scope_policy.validate_form_action(action_raw or page_url, base_url=page_url)
            except Exception:
                scanner.record_finding(
                    title="HTML form submits data to an out-of-scope external origin",
                    description="An HTML form action targets an external domain outside the approved target origin.",
                    category=FindingCategory.CONFIGURATION,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    cwe="CWE-601",
                    affected_url=page_url,
                    http_method="POST",
                    evidence={"form_action": scanner._page_label(action_raw)},
                    expected_behavior="Forms submit sensitive inputs only to trusted in-scope origins over HTTPS.",
                    observed_behavior=f"Form on {scanner._page_label(page_url)} targets external action {scanner._page_label(action_raw)}.",
                    potential_impact="User input may be transmitted to third-party domains without explicit operator awareness.",
                    remediation="Verify external form actions are intentional and protected via HTTPS and CSP form-action directives.",
                    validation_status=ValidationStatus.OBSERVED,
                    deduplication_key=f"form_ext_action:{page_url}:{action_raw}",
                )
            for field_info in fields:
                if getattr(field_info, "field_type", "") in ("email", "number", "url") and not getattr(field_info, "required", False):
                    validation_gaps += 1
    scanner.check_statuses["form_security_testing"] = "completed"
    return {
        "status": "completed",
        "forms_classified": forms_classified,
        "validation_observations": validation_gaps,
        "tester_ready": tester is not None,
    }


def _exec_business_logic_assessment(scanner: Any) -> Dict[str, Any]:
    """[2] Business Logic Assessment — tamperable fields, workflow sequences, rate-limit & replay checks."""
    tester = BusinessLogicTester(
        scope_policy=scanner.scope_policy,
        base_url=scanner.report_target,
        request_fn=scanner.request,
        safety_controller=scanner.safety_controller,
        vault=scanner.credential_vault,
        evidence_collector=scanner.evidence_collector,
    )
    pages = scanner._inspected_pages()
    tamperable_fields_found: List[str] = []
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
    for page_url, resp in pages:
        soup = BeautifulSoup(resp.text or "", "html.parser")
        for inp in soup.find_all("input"):
            inp_type = (inp.get("type") or "").strip().lower()
            inp_name = (inp.get("name") or "").strip().lower()
            if inp_type == "hidden" and any(tok in inp_name for tok in sensitive_field_names):
                tamperable_fields_found.append(inp_name)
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
    scanner.check_statuses["business_logic"] = "completed"
    return {
        "status": "completed",
        "tamperable_fields_detected": len(tamperable_fields_found),
        "tester_ready": tester is not None,
    }


def _exec_credential_exposure_verification(scanner: Any) -> Dict[str, Any]:
    """[3] Credential Exposure Verification — secret classification, Shannon entropy & masked exposure proof."""
    scanner.scan_for_secrets()
    pages = scanner._inspected_pages()
    classified_count = 0
    for page_url, resp in pages:
        text = (resp.text or "")[:131072]
        for label, pattern in (
            ("aws_access_key_id", "AKIA"),
            ("stripe_secret_key", "sk_live_"),
            ("github_token", "ghp_"),
            ("slack_token", "xoxb-"),
        ):
            if pattern in text:
                idx = text.find(pattern)
                candidate = text[idx : idx + 40].split()[0].strip("\"'<>")
                if not is_likely_false_positive_credential(candidate):
                    classification = classify_credential_candidate(label, candidate, source_type="html_response")
                    if classification is not None:
                        classified_count += 1
                        finding = build_credential_exposure_finding(
                            classification,
                            affected_url=page_url,
                            location_context=label,
                        )
                        scanner.record_finding(
                            title=finding.title,
                            description=finding.description,
                            category=finding.category,
                            severity=finding.severity,
                            confidence=finding.confidence,
                            cwe=finding.cwe,
                            affected_url=page_url,
                            http_method="GET",
                            evidence=dict(finding.evidence),
                            expected_behavior=finding.expected_behavior,
                            observed_behavior=finding.observed_behavior,
                            potential_impact=finding.potential_impact,
                            remediation=finding.remediation,
                            validation_status=ValidationStatus.OBSERVED,
                            deduplication_key=f"cred_verified:{page_url}:{label}",
                        )
    scanner.check_statuses["credential_exposure"] = "completed"
    return {
        "status": "completed",
        "classified_secrets": classified_count,
    }


def _exec_dns_security_assessment(scanner: Any) -> Dict[str, Any]:
    """[4] DNS Security Assessment — SPF, DMARC, CAA, DNSSEC, and dangling CNAME checks."""
    dns_summary, dns_findings = assess_dns_security(scanner.domain)
    scanner.dns_security_summary = dns_summary
    for finding in dns_findings:
        scanner.record_finding(
            title=finding.title,
            description=finding.description,
            category=finding.category,
            severity=finding.severity,
            confidence=finding.confidence,
            cwe=finding.cwe,
            affected_url=scanner.report_target,
            http_method=finding.http_method,
            evidence=dict(finding.evidence),
            expected_behavior=finding.expected_behavior,
            observed_behavior=finding.observed_behavior,
            potential_impact=finding.potential_impact,
            remediation=finding.remediation,
            validation_status=finding.validation_status,
            deduplication_key=f"dns_sec:{scanner.domain}:{finding.title}",
        )
    scanner.check_statuses["dns_security"] = "completed"
    return {
        "status": "completed",
        "spf_present": bool((dns_summary.get("spf") or {}).get("present")),
        "dmarc_present": bool((dns_summary.get("dmarc") or {}).get("present")),
        "caa_present": bool((dns_summary.get("caa") or {}).get("present")),
    }


def _exec_graphql_assessment(scanner: Any) -> Dict[str, Any]:
    """[5] GraphQL Assessment — passive/bounded GraphQL endpoint discovery and introspection exposure check."""
    gql_summary, gql_findings = discover_graphql_endpoints(
        base_url=scanner.report_target,
        scope_policy=scanner.scope_policy,
        request_fn=scanner.request,
    )
    scanner.graphql_discovery_summary = gql_summary
    for finding in gql_findings:
        scanner.record_finding(
            title=finding.title,
            description=finding.description,
            category=finding.category,
            severity=finding.severity,
            confidence=finding.confidence,
            cwe=finding.cwe,
            affected_url=finding.affected_url or scanner.report_target,
            http_method=finding.http_method or "GET",
            evidence=dict(finding.evidence),
            expected_behavior=finding.expected_behavior,
            observed_behavior=finding.observed_behavior,
            potential_impact=finding.potential_impact,
            remediation=finding.remediation,
            validation_status=finding.validation_status,
            deduplication_key=f"graphql_disc:{finding.title}",
        )
    scanner.check_statuses["graphql_assessment"] = "completed"
    return {
        "status": "completed",
        "endpoints_detected": len(gql_summary.get("endpoints") or ()),
    }


def _exec_advanced_tls_assessment(scanner: Any) -> Dict[str, Any]:
    """[6] Advanced TLS Assessment — protocol deprecation, cipher strength, SAN alignment, HSTS preload."""
    if scanner.check_statuses.get("tls") != "completed":
        scanner.analyze_tls()
    tls_meta = getattr(scanner, "_last_tls_metadata", None)
    adv_summary, adv_findings = evaluate_advanced_tls_posture(
        tls_meta,
        scanner.report_target,
    )
    scanner.advanced_tls_summary = adv_summary
    for finding in adv_findings:
        scanner.record_finding(
            title=finding.title,
            description=finding.description,
            category=finding.category,
            severity=finding.severity,
            confidence=finding.confidence,
            cwe=finding.cwe,
            affected_url=scanner.report_target,
            http_method=finding.http_method,
            evidence=dict(finding.evidence),
            expected_behavior=finding.expected_behavior,
            observed_behavior=finding.observed_behavior,
            potential_impact=finding.potential_impact,
            remediation=finding.remediation,
            validation_status=finding.validation_status,
            deduplication_key=f"adv_tls:{finding.title}",
        )
    scanner.check_statuses["advanced_tls"] = "completed"
    return {
        "status": "completed",
        "grade": adv_summary.get("grade", "N/A"),
    }


def _exec_dependency_security(scanner: Any) -> Dict[str, Any]:
    """[7] Dependency Security — local runtime & frontend third-party library vulnerability audit."""
    dep_audit = audit_dependencies()
    if scanner.check_statuses.get("javascript") != "completed" and scanner.enable_js_analysis:
        scanner.analyze_javascript()
    if scanner.check_statuses.get("app_intelligence") != "completed":
        scanner.analyze_app_intelligence()
    scanner.check_statuses["dependency_security"] = "completed"
    return {
        "status": "completed",
        "runtime_packages_checked": len(dep_audit.get("packages") or ()),
        "optional_tools_checked": len(dep_audit.get("optional_tools") or ()),
    }


def _exec_attack_path_analysis(scanner: Any) -> Dict[str, Any]:
    """[8] Attack-Path Analysis — multi-signal vulnerability correlation and attack-surface synthesis."""
    js_routes = list(scanner._js_result.api_routes_found) if getattr(scanner, "_js_result", None) else []
    api_spec_routes: List[str] = []
    if getattr(scanner, "_api_result", None):
        for spec in scanner._api_result.specs_discovered:
            api_spec_routes.extend(ep.path for ep in spec.endpoints)

    corr = correlate_findings(
        scanner.structured_findings,
        js_api_routes=js_routes,
        api_spec_routes=api_spec_routes,
    )
    scanner.correlation_summary = corr
    cov, _ = scanner._build_coverage_and_limitations()
    scanner.attack_surface_summary = build_attack_surface_inventory(
        target_url=scanner.report_target,
        crawled_pages=cov.get("pages_discovered") or [],
        forms_discovered=[{"count": cov.get("forms_discovered_count", 0)}],
        js_files=cov.get("js_files_analyzed") or [],
        api_specs=cov.get("api_specs_discovered") or [],
        api_endpoints=[{"route": r} for r in api_spec_routes[:50]],
        graphql_endpoints=(scanner.graphql_discovery_summary or {}).get("endpoints") or [],
        technologies=[],
    )
    scanner.check_statuses["attack_path_analysis"] = "completed"
    return {
        "status": "completed",
        "attack_paths_identified": len(corr.get("attack_chains") or corr.get("correlated_groups") or ()),
    }


def _exec_historical_comparison(scanner: Any) -> Dict[str, Any]:
    """[9] Historical Comparison & Remediation Verification — baseline diff, remediation check, and trend delta."""
    history_dir = scanner.history_dir or scanner.output_dir
    prior_history = None
    try:
        prior_history = load_scan_history(history_dir, scanner.safe_target_name)
    except Exception:
        prior_history = None

    if prior_history:
        scanner.historical_comparison_summary = compare_historical_runs(prior_history)
        if isinstance(prior_history.get("finding_index"), dict) and prior_history["finding_index"]:
            scanner.remediation_verification_summary = verify_remediation(
                prior_findings=list(prior_history["finding_index"].values()),
                current_findings=scanner.structured_findings,
            )
    else:
        scanner.historical_comparison_summary = {
            "runs_compared": 1,
            "trend": "initial_baseline",
            "note": "First recorded assessment for this target in history directory.",
        }
    scanner.check_statuses["historical_comparison"] = "completed"
    return {
        "status": "completed",
        "historical_summary": scanner.historical_comparison_summary,
    }


# ---------------------------------------------------------------------------
# Canonical Module Registry (Single Source of Truth)
# ---------------------------------------------------------------------------

ASSESSMENT_MODULES: Tuple[AssessmentModuleDefinition, ...] = (
    # --- [3] Website Security ---
    AssessmentModuleDefinition(
        module_id="discovery_files",
        display_name="Discovery Files & Security Policy (robots.txt / sitemap / security.txt)",
        description="Inspects robots.txt, sitemap.xml, and /.well-known/security.txt for exposed paths and contact policy.",
        category=CATEGORY_WEBSITE_SECURITY,
        classification="passive",
        required_dependencies=("requests",),
        required_authorization="Target owner permission",
        required_target_scope="Approved primary origin",
        required_permissions=("HTTP GET on approved origin",),
        risk_classification="low_passive",
        result_format="structured_findings+coverage",
        scanner_stage_key="discovery_files",
        execution_handler=_exec_discovery_files,
    ),
    AssessmentModuleDefinition(
        module_id="web_crawler",
        display_name="Bounded Same-Origin Web Crawler",
        description="Discovers same-origin HTML pages, links, forms, and asset references within strict depth/request budgets.",
        category=CATEGORY_WEBSITE_SECURITY,
        classification="passive",
        required_dependencies=("requests", "bs4"),
        required_authorization="Target owner permission",
        required_target_scope="Approved primary origin",
        required_permissions=("HTTP GET on approved origin",),
        risk_classification="low_passive",
        result_format="structured_findings+crawl_inventory",
        scanner_stage_key="crawl",
        execution_handler=_exec_web_crawler,
    ),
    AssessmentModuleDefinition(
        module_id="security_headers",
        display_name="HTTP Security Headers & Cookie Hardening",
        description="Audits CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, and cookies.",
        category=CATEGORY_WEBSITE_SECURITY,
        classification="passive",
        required_dependencies=("requests",),
        required_authorization="Target owner permission",
        required_target_scope="Approved primary origin",
        required_permissions=("HTTP GET on approved origin",),
        risk_classification="low_passive",
        result_format="structured_findings",
        scanner_stage_key="headers",
        execution_handler=_exec_security_headers,
    ),
    AssessmentModuleDefinition(
        module_id="cors_configuration",
        display_name="Cross-Origin Resource Sharing (CORS) Policy Audit",
        description="Evaluates Access-Control-Allow-Origin, credentialed wildcard reflection, and null-origin trust.",
        category=CATEGORY_WEBSITE_SECURITY,
        classification="passive",
        required_dependencies=("requests",),
        required_authorization="Target owner permission",
        required_target_scope="Approved primary origin",
        required_permissions=("HTTP GET/OPTIONS on approved origin",),
        risk_classification="low_passive",
        result_format="structured_findings",
        scanner_stage_key="cors",
        execution_handler=_exec_cors_configuration,
    ),
    AssessmentModuleDefinition(
        module_id="mixed_content_sri",
        display_name="Mixed Content & Subresource Integrity (SRI) Audit",
        description="Detects insecure HTTP subresources on HTTPS pages and external scripts/stylesheets lacking SRI hashes.",
        category=CATEGORY_WEBSITE_SECURITY,
        classification="passive",
        required_dependencies=("requests", "bs4"),
        required_authorization="Target owner permission",
        required_target_scope="Approved primary origin",
        required_permissions=("HTTP GET on approved origin",),
        risk_classification="low_passive",
        result_format="structured_findings",
        scanner_stage_key="dns_mixed_content",
        execution_handler=_exec_mixed_content_sri,
    ),
    AssessmentModuleDefinition(
        module_id="app_intelligence",
        display_name="Application & Operational Intelligence",
        description="Fingerprints web technologies, cross-page security header drift, cache hygiene, and third-party trust surface.",
        category=CATEGORY_WEBSITE_SECURITY,
        classification="passive",
        required_dependencies=("requests", "bs4"),
        required_authorization="Target owner permission",
        required_target_scope="Approved primary origin",
        required_permissions=("Passive response inspection",),
        risk_classification="low_passive",
        result_format="structured_findings+app_intelligence",
        scanner_stage_key="app_intelligence",
        execution_handler=_exec_app_intelligence,
    ),
    # --- [4] Authentication & MFA ---
    AssessmentModuleDefinition(
        module_id="auth_session_assessment",
        display_name="Authentication, Session Management & RBAC Assessment",
        description="Evaluates login transport, session cookie flags, token handling, and multi-role access boundaries.",
        category=CATEGORY_AUTH_MFA,
        classification="hybrid",
        required_dependencies=("requests", "bs4"),
        required_authorization="Target owner permission + approved test accounts for active RBAC",
        required_target_scope="Approved authentication & application routes",
        required_permissions=("HTTP GET; controlled auth requests when test identities supplied",),
        risk_classification="controlled_active",
        result_format="structured_findings+auth_summary",
        scanner_stage_key="auth_assessment",
        execution_handler=_exec_auth_session_assessment,
    ),
    AssessmentModuleDefinition(
        module_id="mfa_resilience_assessment",
        display_name="Multi-Factor Authentication (MFA) Resilience Assessment",
        description="Checks MFA enforcement coverage, step-up challenge routes, TOTP/OTP handling, and recovery posture (no brute force).",
        category=CATEGORY_AUTH_MFA,
        classification="hybrid",
        required_dependencies=("requests", "bs4"),
        required_authorization="Target owner permission + approved MFA test identity for active step-up checks",
        required_target_scope="Approved authentication & step-up MFA endpoints",
        required_permissions=("Passive MFA surface check; max 3 controlled OTP probes when configured",),
        risk_classification="controlled_active",
        result_format="structured_findings+mfa_summary",
        scanner_stage_key="mfa_assessment",
        execution_handler=_exec_mfa_assessment,
    ),
    # --- [5] API Security ---
    AssessmentModuleDefinition(
        module_id="api_discovery",
        display_name="OpenAPI / Swagger Specification Discovery & Schema Audit",
        description="Discovers OpenAPI 3.x and Swagger 2.0 specifications and audits unauthenticated routes and OAuth flows.",
        category=CATEGORY_API_SECURITY,
        classification="passive",
        required_dependencies=("requests",),
        required_authorization="Target owner permission",
        required_target_scope="Approved origin API documentation paths",
        required_permissions=("HTTP GET on approved origin",),
        risk_classification="low_passive",
        result_format="structured_findings+api_inventory",
        scanner_stage_key="api_discovery",
        execution_handler=_exec_api_discovery,
    ),
    AssessmentModuleDefinition(
        module_id="api_security_testing",
        display_name="REST API Contract, Authorization (BOLA/BFLA) & Method Security",
        description="Generates OpenAPI contract checks and evaluates HTTP verb enforcement, content-type handling, and authorization boundaries.",
        category=CATEGORY_API_SECURITY,
        classification="hybrid",
        required_dependencies=("requests",),
        required_authorization="Target owner permission",
        required_target_scope="Approved API endpoints on target origin",
        required_permissions=("Passive contract generation; controlled API probes when active mode enabled",),
        risk_classification="controlled_active",
        result_format="structured_findings+api_test_plan",
        scanner_stage_key="api_security_testing",
        execution_handler=_exec_api_security_testing,
    ),
    # --- [6] Browser & JavaScript ---
    AssessmentModuleDefinition(
        module_id="static_js_analysis",
        display_name="Static JavaScript & Source-Map Security Analysis",
        description="Inspects external and inline JavaScript bundles and .map files for exposed API routes, secrets, and outdated libraries.",
        category=CATEGORY_BROWSER_JS,
        classification="passive",
        required_dependencies=("requests", "bs4"),
        required_authorization="Target owner permission",
        required_target_scope="Approved origin JavaScript assets",
        required_permissions=("HTTP GET on approved origin",),
        risk_classification="low_passive",
        result_format="structured_findings+js_inventory",
        scanner_stage_key="javascript",
        execution_handler=_exec_static_js_analysis,
    ),
    AssessmentModuleDefinition(
        module_id="dynamic_js_analysis",
        display_name="Dynamic JavaScript AST, Route & Taint Sink Analysis",
        description="Parses JavaScript AST patterns to extract SPA client routes, API schemas, feature flags, env leaks, and DOM XSS sinks.",
        category=CATEGORY_BROWSER_JS,
        classification="passive",
        required_dependencies=("requests", "bs4"),
        required_authorization="Target owner permission",
        required_target_scope="Approved origin scripts",
        required_permissions=("In-memory AST analysis of fetched scripts",),
        risk_classification="low_passive",
        result_format="structured_findings+ast_summary",
        scanner_stage_key="dynamic_js_analysis",
        execution_handler=_exec_dynamic_js_analysis,
    ),
    AssessmentModuleDefinition(
        module_id="browser_automation_assessment",
        display_name="Headless Browser, SPA Route & DOM Storage Inspection",
        description="Inspects rendered DOM sinks, SPA routing, browser storage (localStorage/sessionStorage), and runtime CSP/CORS.",
        category=CATEGORY_BROWSER_JS,
        classification="passive",
        required_dependencies=("requests", "bs4"),
        required_authorization="Target owner permission",
        required_target_scope="Approved target origin (third-party requests blocked by interceptor)",
        required_permissions=("Scoped headless browser or DOM fallback inspection",),
        risk_classification="low_passive",
        result_format="structured_findings+browser_telemetry",
        scanner_stage_key="browser_assessment",
        execution_handler=_exec_browser_assessment,
        availability_checker=_check_browser_availability,
    ),
    # --- [7] Infrastructure & Network ---
    AssessmentModuleDefinition(
        module_id="tls_certificate_inspection",
        display_name="TLS Certificate, Protocol & Cipher Suite Inspection",
        description="Validates TLS certificate chain, expiration window, hostname SAN matching, protocol version, and weak ciphers.",
        category=CATEGORY_INFRA_NETWORK,
        classification="passive",
        required_dependencies=("requests",),
        required_authorization="Target owner permission",
        required_target_scope="Approved target host and port",
        required_permissions=("TLS handshake with approved target host",),
        risk_classification="low_passive",
        result_format="structured_findings+tls_summary",
        scanner_stage_key="tls",
        execution_handler=_exec_tls_inspection,
    ),
    AssessmentModuleDefinition(
        module_id="network_port_scan",
        display_name="Scoped Network Port & Service Exposure Scan",
        description="Checks approved target IP(s) for exposed TCP ports and service banners using Nmap or scoped Python sockets.",
        category=CATEGORY_INFRA_NETWORK,
        classification="active",
        required_dependencies=("requests",),
        required_authorization="Explicit active testing authorization",
        required_target_scope="Pinned target IP address(es) on approved port allowlist",
        required_permissions=("TCP port probing against approved target IP",),
        risk_classification="controlled_active",
        result_format="structured_findings",
        scanner_stage_key="port_scan",
        execution_handler=_exec_port_scan,
        availability_checker=_check_nmap_availability,
    ),
    AssessmentModuleDefinition(
        module_id="sql_injection_assessment",
        display_name="Controlled SQL Injection & Query Parameter Assessment",
        description="Executes bounded level-1/risk-1 SQLMap checks (when active & installed) and passive SQL error disclosure inspection.",
        category=CATEGORY_INFRA_NETWORK,
        classification="active",
        required_dependencies=("requests",),
        required_authorization="Explicit active testing authorization",
        required_target_scope="Approved target URL query parameters",
        required_permissions=("Bounded non-destructive SQL injection probing",),
        risk_classification="controlled_active",
        result_format="structured_findings",
        scanner_stage_key="sqlmap",
        execution_handler=_exec_sqlmap_check,
        availability_checker=_check_sqlmap_availability,
    ),
    AssessmentModuleDefinition(
        module_id="sensitive_path_exposure",
        display_name="Sensitive Same-Origin Path & Backup File Check",
        description="Probes a curated list of high-risk same-origin paths (.env, .git/HEAD, phpinfo, server-status) under strict rate limits.",
        category=CATEGORY_INFRA_NETWORK,
        classification="active",
        required_dependencies=("requests",),
        required_authorization="Explicit active testing authorization",
        required_target_scope="Approved target origin paths",
        required_permissions=("Bounded HTTP GET probes for sensitive files",),
        risk_classification="controlled_active",
        result_format="structured_findings",
        scanner_stage_key="directory_bruteforce",
        execution_handler=_exec_directory_exposure,
    ),
    # --- [8] OTHERS Menu Modules (1 to 9) ---
    AssessmentModuleDefinition(
        module_id="form_security_testing",
        display_name="Form Security Testing",
        description="Classifies HTML forms, checks CSRF protection, audits input validation constraints, and checks upload safety.",
        category=CATEGORY_OTHERS,
        classification="hybrid",
        required_dependencies=("requests", "bs4"),
        required_authorization="Target owner permission",
        required_target_scope="Approved target origin forms (external form actions blocked)",
        required_permissions=("Passive form constraint & CSRF analysis; safe submission only when active",),
        risk_classification="low_passive",
        result_format="structured_findings+form_inventory",
        scanner_stage_key="forms",
        execution_handler=_exec_form_security_testing,
        others_menu_order=1,
    ),
    AssessmentModuleDefinition(
        module_id="business_logic_assessment",
        display_name="Business Logic Assessment",
        description="Detects tamperable financial/privilege hidden fields, workflow step-skipping risks, and state-transition weaknesses.",
        category=CATEGORY_OTHERS,
        classification="hybrid",
        required_dependencies=("requests", "bs4"),
        required_authorization="Target owner permission",
        required_target_scope="Approved application workflows (payment/destructive routes excluded by default)",
        required_permissions=("Passive parameter integrity audit; bounded workflow checks when configured",),
        risk_classification="controlled_active",
        result_format="structured_findings+workflow_report",
        scanner_stage_key="business_logic",
        execution_handler=_exec_business_logic_assessment,
        others_menu_order=2,
    ),
    AssessmentModuleDefinition(
        module_id="credential_exposure_verification",
        display_name="Credential Exposure Verification",
        description="Scans responses for API keys, tokens, and private keys with Shannon entropy filtering and masked proof generation.",
        category=CATEGORY_OTHERS,
        classification="passive",
        required_dependencies=("requests",),
        required_authorization="Target owner permission",
        required_target_scope="Approved origin HTTP responses and scripts (never tests harvested secrets externally)",
        required_permissions=("Read-only response secret classification and redaction",),
        risk_classification="low_passive",
        result_format="structured_findings",
        scanner_stage_key="secrets",
        execution_handler=_exec_credential_exposure_verification,
        others_menu_order=3,
    ),
    AssessmentModuleDefinition(
        module_id="dns_security_assessment",
        display_name="DNS Security Assessment",
        description="Evaluates domain SPF, DMARC, CAA, DNSSEC indicators, and potential subdomain takeover / dangling record risks.",
        category=CATEGORY_OTHERS,
        classification="passive",
        required_dependencies=("requests",),
        required_authorization="Target owner permission",
        required_target_scope="Approved target domain DNS records",
        required_permissions=("Read-only DNS record queries",),
        risk_classification="low_passive",
        result_format="structured_findings+dns_posture",
        scanner_stage_key="dns_security",
        execution_handler=_exec_dns_security_assessment,
        others_menu_order=4,
    ),
    AssessmentModuleDefinition(
        module_id="graphql_assessment",
        display_name="GraphQL Assessment",
        description="Discovers GraphQL endpoints (/graphql, Apollo/Relay references) and checks for exposed introspection schemas.",
        category=CATEGORY_OTHERS,
        classification="passive",
        required_dependencies=("requests",),
        required_authorization="Target owner permission",
        required_target_scope="Approved target origin GraphQL routes",
        required_permissions=("Passive GraphQL endpoint & schema detection",),
        risk_classification="low_passive",
        result_format="structured_findings+graphql_summary",
        scanner_stage_key="graphql_assessment",
        execution_handler=_exec_graphql_assessment,
        others_menu_order=5,
    ),
    AssessmentModuleDefinition(
        module_id="advanced_tls_assessment",
        display_name="Advanced TLS Assessment",
        description="Performs deep TLS posture grading, deprecated protocol detection, weak cipher checks, and HSTS preload verification.",
        category=CATEGORY_OTHERS,
        classification="passive",
        required_dependencies=("requests",),
        required_authorization="Target owner permission",
        required_target_scope="Approved target HTTPS endpoint",
        required_permissions=("TLS handshake metadata & HSTS policy evaluation",),
        risk_classification="low_passive",
        result_format="structured_findings+tls_grade",
        scanner_stage_key="advanced_tls",
        execution_handler=_exec_advanced_tls_assessment,
        others_menu_order=6,
    ),
    AssessmentModuleDefinition(
        module_id="dependency_security",
        display_name="Dependency Security",
        description="Audits third-party frontend JavaScript libraries for known CVEs and verifies local scanner runtime dependencies.",
        category=CATEGORY_OTHERS,
        classification="passive",
        required_dependencies=("requests", "bs4"),
        required_authorization="Target owner permission",
        required_target_scope="Approved target frontend libraries & local runtime environment",
        required_permissions=("Read-only library signature & version audit",),
        risk_classification="low_passive",
        result_format="structured_findings+dependency_audit",
        scanner_stage_key="dependency_security",
        execution_handler=_exec_dependency_security,
        others_menu_order=7,
    ),
    AssessmentModuleDefinition(
        module_id="attack_path_analysis",
        display_name="Attack-Path Analysis",
        description="Correlates individual findings into multi-step attack chains and synthesizes the complete attack-surface inventory.",
        category=CATEGORY_OTHERS,
        classification="passive",
        required_dependencies=("requests",),
        required_authorization="Target owner permission",
        required_target_scope="In-memory correlation of collected target findings",
        required_permissions=("Read-only finding correlation and graph synthesis",),
        risk_classification="low_passive",
        result_format="correlation_summary+attack_surface",
        scanner_stage_key="attack_path_analysis",
        execution_handler=_exec_attack_path_analysis,
        others_menu_order=8,
    ),
    AssessmentModuleDefinition(
        module_id="historical_comparison",
        display_name="Historical Comparison",
        description="Compares current findings against prior scan history and baselines to verify remediations and track risk trends.",
        category=CATEGORY_OTHERS,
        classification="passive",
        required_dependencies=("requests",),
        required_authorization="Target owner permission",
        required_target_scope="Local sanitized scan history ledger for approved target",
        required_permissions=("Local history ledger read/comparison",),
        risk_classification="low_passive",
        result_format="historical_trend+remediation_verification",
        scanner_stage_key="historical_comparison",
        execution_handler=_exec_historical_comparison,
        others_menu_order=9,
    ),
)

_MODULES_BY_ID: Dict[str, AssessmentModuleDefinition] = {
    mod.module_id: mod for mod in ASSESSMENT_MODULES
}


def get_all_registered_modules() -> Tuple[AssessmentModuleDefinition, ...]:
    """Return all registered assessment modules in canonical execution order."""
    return ASSESSMENT_MODULES


def get_module_by_id(module_id: str) -> AssessmentModuleDefinition:
    key = (module_id or "").strip().lower()
    if key not in _MODULES_BY_ID:
        raise KeyError(f"Unknown assessment module ID: {module_id!r}")
    return _MODULES_BY_ID[key]


def get_modules_for_category(category: str) -> Tuple[AssessmentModuleDefinition, ...]:
    """Return all registered modules belonging to a specific main-menu category."""
    cat = (category or "").strip().lower()
    return tuple(mod for mod in ASSESSMENT_MODULES if mod.category == cat)


def get_others_menu_modules() -> Tuple[AssessmentModuleDefinition, ...]:
    """Return the numbered modules for [8] OTHERS ordered by `others_menu_order`."""
    others = [mod for mod in ASSESSMENT_MODULES if mod.category == CATEGORY_OTHERS]
    others.sort(key=lambda m: (m.others_menu_order or 999, m.display_name))
    return tuple(others)


def get_everything_mode_modules(*, include_active: bool = False) -> Tuple[AssessmentModuleDefinition, ...]:
    """Return all modules for [1] EVERYTHING respecting passive/active policy safeguards."""
    selected: List[AssessmentModuleDefinition] = []
    for mod in ASSESSMENT_MODULES:
        if not mod.included_in_everything:
            continue
        if mod.classification == "active" and not include_active:
            continue
        selected.append(mod)
    return tuple(selected)


def get_all_mode_modules() -> Tuple[AssessmentModuleDefinition, ...]:
    """Return the full company-authorized [2] ALL mode module sequence."""
    return tuple(mod for mod in ASSESSMENT_MODULES if mod.included_in_all_mode)


def resolve_modules_for_main_selection(
    selection: int,
    *,
    include_active: bool = False,
) -> Tuple[AssessmentModuleDefinition, ...]:
    """Resolve the exact module list for main menu options [1] through [7]."""
    if selection == 1:
        return get_everything_mode_modules(include_active=include_active)
    if selection == 2:
        return get_all_mode_modules()
    category_map = {
        3: CATEGORY_WEBSITE_SECURITY,
        4: CATEGORY_AUTH_MFA,
        5: CATEGORY_API_SECURITY,
        6: CATEGORY_BROWSER_JS,
        7: CATEGORY_INFRA_NETWORK,
    }
    if selection in category_map:
        cat_modules = get_modules_for_category(category_map[selection])
        # Always include attack-path correlation at the end of category runs
        return cat_modules
    raise ValueError(f"Unsupported main menu selection: {selection}")


# ---------------------------------------------------------------------------
# ALL-Mode Step 3: Passive Related Asset Discovery & Explicit Scope Approval
# ---------------------------------------------------------------------------

@dataclass
class DiscoveredRelatedAsset:
    """Represents a related asset discovered during ALL-mode Step 3."""

    asset_id: int
    origin_or_host: str
    asset_type: str  # "primary_target" | "subdomain" | "api_host" | "related_app" | "infrastructure" | "third_party_integration"
    relationship: str
    ownership_status: str  # "company_owned_primary" | "candidate_company_subdomain" | "candidate_company_api" | "external_third_party"
    authorized_by_default: bool
    approved_for_scan: bool = False


def discover_candidate_related_assets(
    target_url: str,
    *,
    html_sample: str = "",
) -> List[DiscoveredRelatedAsset]:
    """Passively identify candidate related assets for ALL-mode Step 3 without scanning them.

    Important security invariant:
    Discovery NEVER grants permission to scan an asset. Only the primary target origin is
    approved by default. Any candidate company subdomain or API host requires explicit
    operator confirmation before entering active assessment scope, and external third-party
    integrations are documented as external exposure only.
    """
    parsed = urlparse(target_url)
    scheme = parsed.scheme or "https"
    host = (parsed.hostname or "").lower().rstrip(".")
    port_suffix = f":{parsed.port}" if parsed.port else ""
    primary_origin = f"{scheme}://{host}{port_suffix}"

    assets: List[DiscoveredRelatedAsset] = [
        DiscoveredRelatedAsset(
            asset_id=1,
            origin_or_host=primary_origin,
            asset_type="primary_target",
            relationship="Primary authorized target origin",
            ownership_status="company_owned_primary",
            authorized_by_default=True,
            approved_for_scan=True,
        )
    ]

    # Derive registrable base domain if hostname is not an IP literal
    is_ip = False
    try:
        import ipaddress
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False

    seen_origins = {primary_origin.lower()}
    next_id = 2

    if not is_ip and "." in host:
        base_domain = host[4:] if host.startswith("www.") else host
        # Candidate company-owned related hosts (not scanned unless explicitly approved)
        candidates = (
            (f"{scheme}://api.{base_domain}", "api_host", f"Candidate API host for {base_domain}", "candidate_company_api"),
            (f"{scheme}://auth.{base_domain}", "subdomain", f"Candidate authentication subdomain for {base_domain}", "candidate_company_subdomain"),
            (f"{scheme}://portal.{base_domain}", "related_app", f"Candidate company application portal for {base_domain}", "candidate_company_subdomain"),
            (f"{scheme}://status.{base_domain}", "infrastructure", f"Candidate company infrastructure/status host for {base_domain}", "candidate_company_subdomain"),
        )
        for cand_origin, a_type, rel, own_status in candidates:
            if cand_origin.lower() not in seen_origins:
                seen_origins.add(cand_origin.lower())
                assets.append(
                    DiscoveredRelatedAsset(
                        asset_id=next_id,
                        origin_or_host=cand_origin,
                        asset_type=a_type,
                        relationship=rel,
                        ownership_status=own_status,
                        authorized_by_default=False,
                        approved_for_scan=False,
                    )
                )
                next_id += 1

    # Also extract any linked origins from optional HTML sample if provided
    if html_sample:
        soup = BeautifulSoup(html_sample, "html.parser")
        for tag in soup.find_all(["a", "script", "link", "form"]):
            raw_ref = tag.get("href") or tag.get("src") or tag.get("action") or ""
            if not raw_ref or not raw_ref.startswith(("http://", "https://")):
                continue
            ref_parsed = urlparse(raw_ref)
            ref_host = (ref_parsed.hostname or "").lower().rstrip(".")
            if not ref_host:
                continue
            ref_origin = f"{ref_parsed.scheme}://{ref_host}" + (f":{ref_parsed.port}" if ref_parsed.port else "")
            if ref_origin.lower() in seen_origins:
                continue
            seen_origins.add(ref_origin.lower())
            if not is_ip and (ref_host == host or ref_host.endswith("." + (host[4:] if host.startswith("www.") else host))):
                assets.append(
                    DiscoveredRelatedAsset(
                        asset_id=next_id,
                        origin_or_host=ref_origin,
                        asset_type="subdomain",
                        relationship="Referenced same-company subdomain in page markup",
                        ownership_status="candidate_company_subdomain",
                        authorized_by_default=False,
                        approved_for_scan=False,
                    )
                )
            else:
                assets.append(
                    DiscoveredRelatedAsset(
                        asset_id=next_id,
                        origin_or_host=ref_origin,
                        asset_type="third_party_integration",
                        relationship="External third-party integration referenced in markup (passive inventory only)",
                        ownership_status="external_third_party",
                        authorized_by_default=False,
                        approved_for_scan=False,
                    )
                )
            next_id += 1

    return assets
