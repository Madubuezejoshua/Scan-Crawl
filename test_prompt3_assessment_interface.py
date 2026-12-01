"""Comprehensive unit and integration tests for Prompt 3:
SCAN CRAWL EVERYTHING / ALL / CUSTOM (OTHERS) Assessment Interface.

Tests all required Prompt 3 Section 10 items:
1. Centralized module registry completeness and single-source-of-truth generation
2. Main menu rendering & every main menu option ([1] through [8])
3. [1] EVERYTHING mode execution & policy adherence
4. [2] ALL mode Step 1: Argon2id password verification, hidden input, failure backoff, and temporary lockout
5. [2] ALL mode Step 2: Company authorization acceptance ([1] YES) and rejection ([2] NO)
6. [2] ALL mode Step 3: Related asset discovery, explicit scope approval/rejection, and third-party blocking
7. [2] ALL mode Step 4: Full advanced assessment execution
8. [8] OTHERS menu rendering, single & multi-module selection, module details/permissions, back/main/exit navigation
9. Invalid input handling across all prompts without crashing
10. Missing dependency graceful fallback & status reporting
11. Interrupted scans (KeyboardInterrupt / Ctrl+C) preserving partial reports
12. Report generation (TXT, JSON, SARIF, Markdown, HTML) & confirmed vs. unverified counts
13. Narrow terminal width & NO_COLOR compatibility
"""

from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
import tempfile
import threading
import unittest
from unittest.mock import patch

from all_mode_auth import (
    AllModePasswordManager,
    hash_all_mode_password,
    validate_password_strength,
    verify_all_mode_password,
)
from findings import Confidence, FindingCategory, Severity, ValidationStatus, create_finding
import interactive_ui
from module_registry import (
    ASSESSMENT_MODULES,
    DiscoveredRelatedAsset,
    MAIN_MENU_CHOICES,
    discover_candidate_related_assets,
    get_all_mode_modules,
    get_all_registered_modules,
    get_everything_mode_modules,
    get_module_by_id,
    get_others_menu_modules,
    resolve_modules_for_main_selection,
)
from scanner import VulnScanner
from scope import ScopePolicy


def _make_finding(
    title: str = "Sample Finding",
    severity: Severity = Severity.HIGH,
    validation_status: ValidationStatus = ValidationStatus.CONFIRMED,
):
    return create_finding(
        title=title,
        description="Test finding description.",
        category=FindingCategory.CONFIGURATION,
        severity=severity,
        confidence=Confidence.HIGH,
        cwe="CWE-16",
        affected_url="https://company-example.com/",
        http_method="GET",
        evidence={"check": "test"},
        expected_behavior="Secure configuration.",
        observed_behavior="Insecure configuration observed.",
        potential_impact="Security exposure.",
        remediation="Apply hardening.",
        validation_status=validation_status,
    )


class RecordingMockScanner:
    """Mock scanner that records executed modules and simulates realistic findings and reports."""

    instances = []

    def __init__(self, target_url: str, **kwargs):
        self.target_url = target_url
        self.report_target = target_url
        self.url = target_url
        self.domain = "company-example.com"
        self.safe_target_name = "company_example_com_443"
        self.output_dir = kwargs["output_dir"]
        self.report_formats = kwargs.get("report_formats", ("txt", "json"))
        self.active = bool(kwargs.get("active", False))
        self.enable_js_analysis = bool(kwargs.get("enable_js_analysis", True))
        self.progress_callback = kwargs.get("progress_callback")
        self.scope_policy = ScopePolicy(
            target_url,
            authorized=True,
            allow_private=bool(kwargs.get("allow_private", False)),
            active=self.active,
        )
        self.http_request_count = 3
        self.structured_findings = [
            _make_finding("Confirmed Missing HSTS", Severity.HIGH, ValidationStatus.CONFIRMED),
            _make_finding("Observed CSP Advisory", Severity.LOW, ValidationStatus.OBSERVED),
        ]
        self.generated_report_paths = {}
        self.report_write_failures = {}
        self.last_summary = {
            "severity_counts": {
                "Critical": 0,
                "High": 1,
                "Medium": 0,
                "Low": 1,
                "Informational": 0,
            }
        }
        self.scan_status = "idle"
        self._aborted_reason = None
        self._crawl_result = None
        self.executed_module_ids = []
        self.full_scan_called = False
        RecordingMockScanner.instances.append(self)

    def execute_full_scan(self):
        self.full_scan_called = True
        self._emit_and_write_reports(["everything_full_scan"])

    def execute_selected_modules(self, selected_modules):
        self.executed_module_ids = [m.module_id for m in selected_modules]
        self._emit_and_write_reports(self.executed_module_ids)

    def _emit_and_write_reports(self, module_ids):
        stages = [
            {"key": m_id, "label": m_id, "enabled": True, "status": "completed"}
            for m_id in module_ids
        ]
        os.makedirs(self.output_dir, exist_ok=True)
        for fmt in self.report_formats:
            p = os.path.abspath(os.path.join(self.output_dir, f"report_test.{fmt}"))
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(f"Report ({fmt}) for {self.target_url}\n")
            self.generated_report_paths[fmt] = p
        self.scan_status = "completed"
        if self.progress_callback:
            self.progress_callback(
                {
                    "target": self.report_target,
                    "status": "completed",
                    "percent": 100,
                    "completed_stages": len(stages),
                    "total_stages": max(1, len(stages)),
                    "current_stage_key": module_ids[-1] if module_ids else "reports",
                    "current_stage_label": "Generating assessment reports",
                    "stages": stages,
                    "elapsed_seconds": 1.1,
                    "requests_completed": self.http_request_count,
                    "max_requests": 40,
                    "pages_discovered": 2,
                    "findings_count": len(self.structured_findings),
                    "aborted_reason": None,
                }
            )

    def close(self):
        pass


class Prompt3AssessmentInterfaceTests(unittest.TestCase):
    def setUp(self):
        RecordingMockScanner.instances.clear()

    def test_01_centralized_module_registry_completeness(self):
        """Verify all modules define required fields and generate the 9-option Main Menu & [9] OTHERS Menu."""
        all_mods = get_all_registered_modules()
        self.assertGreaterEqual(len(all_mods), 25)
        seen_ids = set()
        for mod in all_mods:
            self.assertNotIn(mod.module_id, seen_ids)
            seen_ids.add(mod.module_id)
            self.assertTrue(mod.display_name)
            self.assertTrue(mod.description)
            self.assertIn(mod.classification, ("passive", "active", "analysis", "hybrid"))
            self.assertTrue(mod.required_authorization)
            self.assertTrue(mod.required_target_scope)
            self.assertTrue(mod.required_permissions)
            self.assertIn(
                mod.risk_classification,
                ("low_passive", "controlled_active", "advanced_red_team"),
            )
            self.assertTrue(callable(mod.execution_handler))
            meta = mod.to_dict()
            self.assertEqual(meta["module_id"], mod.module_id)
            self.assertIn("availability_status", meta)
            self.assertEqual(get_module_by_id(mod.module_id).module_id, mod.module_id)

        # Verify 9 main menu choices (Section 2)
        self.assertEqual(len(MAIN_MENU_CHOICES), 9)
        self.assertEqual(MAIN_MENU_CHOICES[0][1], "EVERYTHING")
        self.assertEqual(MAIN_MENU_CHOICES[1][1], "ALL — ADVANCED AUTHORIZED RED-TEAM ASSESSMENT")
        self.assertEqual(MAIN_MENU_CHOICES[2][1], "Website Security")
        self.assertEqual(MAIN_MENU_CHOICES[3][1], "Authentication & MFA Security")
        self.assertEqual(MAIN_MENU_CHOICES[4][1], "API Security")
        self.assertEqual(MAIN_MENU_CHOICES[5][1], "Browser & JavaScript Security")
        self.assertEqual(MAIN_MENU_CHOICES[6][1], "Infrastructure & Network Security")
        self.assertEqual(MAIN_MENU_CHOICES[7][1], "Forms & Business Logic Security")
        self.assertEqual(MAIN_MENU_CHOICES[8][1], "OTHERS — INDIVIDUAL ASSESSMENT MODULES")

        # Verify [9] OTHERS menu has the 9 specialized individual assessments
        others = get_others_menu_modules()
        self.assertEqual(len(others), 9)
        expected_others_ids = [
            "credential_exposure_verification",
            "cross_origin_boundary_assessment",
            "dns_security_assessment",
            "graphql_security_assessment",
            "advanced_tls_assessment",
            "sql_injection_assessment",
            "dependency_security_audit",
            "attack_path_correlation",
            "historical_remediation_verification",
        ]
        self.assertEqual([m.module_id for m in others], expected_others_ids)

    def test_02_argon2id_password_hashing_rate_limiting_and_lockout(self):
        """Test RFC 9106 Argon2id hashing, verification, complexity policy, and lockout after 3 failures."""
        ok, _ = validate_password_strength("weak")
        self.assertFalse(ok)
        ok2, _ = validate_password_strength("StrongPass2026!")
        self.assertTrue(ok2)

        phc = hash_all_mode_password("RedTeamAuth2026!", time_cost=1, memory_kib=64)
        self.assertTrue(phc.startswith("$argon2id$v=19$m=64,t=1,p=1$"))
        self.assertNotIn("RedTeamAuth2026!", phc)
        self.assertTrue(verify_all_mode_password("RedTeamAuth2026!", phc))
        self.assertFalse(verify_all_mode_password("WrongPass2026!", phc))

        fake_clock = [100.0]
        sleeps = []
        with tempfile.TemporaryDirectory() as tmp:
            auth_file = os.path.join(tmp, ".scan_crawl_all_auth.json")
            mgr = AllModePasswordManager(
                auth_file_path=auth_file,
                max_failed_attempts=3,
                lockout_seconds=30.0,
                backoff_base_seconds=0.1,
                clock_fn=lambda: fake_clock[0],
                sleep_fn=lambda s: sleeps.append(s),
            )
            self.assertFalse(mgr.is_configured())
            mgr.configure_password("CompanyRedTeam99!", persist=True)
            self.assertTrue(mgr.is_configured())
            self.assertTrue(os.path.isfile(auth_file))

            # 1st wrong attempt
            ok, msg = mgr.verify_attempt("bad1")
            self.assertFalse(ok)
            self.assertIn("2 attempts remaining", msg)

            # 2nd wrong attempt
            ok, msg = mgr.verify_attempt("bad2")
            self.assertFalse(ok)
            self.assertIn("1 attempt remaining", msg)

            # 3rd wrong attempt triggers lockout
            ok, msg = mgr.verify_attempt("bad3")
            self.assertFalse(ok)
            self.assertIn("locked for 30 seconds", msg)
            self.assertTrue(mgr.is_locked_out())

            # Even the correct password fails while locked out
            ok, msg = mgr.verify_attempt("CompanyRedTeam99!")
            self.assertFalse(ok)
            self.assertIn("temporarily locked", msg)

            # Advance clock past lockout window
            fake_clock[0] += 31.0
            self.assertFalse(mgr.is_locked_out())
            ok, msg = mgr.verify_attempt("CompanyRedTeam99!")
            self.assertTrue(ok)

    def test_03_every_main_menu_option_1_and_3_through_8_and_invalid_input(self):
        """Test [1] EVERYTHING and all 6 quick-selection categories [3] through [8] plus invalid menu inputs."""
        with tempfile.TemporaryDirectory() as tmp:
            for menu_choice in (1, 3, 4, 5, 6, 7, 8):
                RecordingMockScanner.instances.clear()
                out = io.StringIO()
                # Enter URL -> confirm 'y' -> try invalid menu '99' -> select menu_choice -> exit '3'
                answers = iter([
                    "https://company-example.com",
                    "y",
                    "99",
                    "invalid_text",
                    str(menu_choice),
                    "3",
                ])
                app = interactive_ui.InteractiveScanCrawlApp(
                    base_reports_dir=os.path.join(tmp, f"choice_{menu_choice}"),
                    input_fn=lambda _p: next(answers),
                    output_stream=out,
                    scanner_factory=RecordingMockScanner,
                    settings={"no_banner": True},
                )
                rc = app.run()
                self.assertEqual(rc, 0)
                self.assertEqual(len(RecordingMockScanner.instances), 1)
                scanner_inst = RecordingMockScanner.instances[0]
                rendered = out.getvalue()
                self.assertIn("SELECT YOUR SECURITY ASSESSMENT:", rendered)
                self.assertIn("[1] EVERYTHING", rendered)
                self.assertIn("[2] ALL — ADVANCED AUTHORIZED RED-TEAM ASSESSMENT", rendered)
                self.assertIn("[3] Website Security", rendered)
                self.assertIn("[4] Authentication & MFA Security", rendered)
                self.assertIn("[5] API Security", rendered)
                self.assertIn("[6] Browser & JavaScript Security", rendered)
                self.assertIn("[7] Infrastructure & Network Security", rendered)
                self.assertIn("[8] Forms & Business Logic Security", rendered)
                self.assertIn("[9] OTHERS — INDIVIDUAL ASSESSMENT MODULES", rendered)
                self.assertIn("Invalid selection. Please enter a number from 1 to 9", rendered)
                self.assertIn("Verification:  Confirmed=1 | Unverified/Observed=1", rendered)

                if menu_choice == 1:
                    expected_mods = get_everything_mode_modules(include_active=True)
                    self.assertEqual(
                        scanner_inst.executed_module_ids,
                        [m.module_id for m in expected_mods],
                    )
                else:
                    expected_mods = resolve_modules_for_main_selection(menu_choice, include_active=True)
                    self.assertEqual(
                        scanner_inst.executed_module_ids,
                        [m.module_id for m in expected_mods],
                    )

    def test_04_all_mode_full_workflow_password_auth_scope_intensity_and_execution(self):
        """Test [2] ALL mode: password success/failure, company auth rejection/acceptance, scope approval & third-party rejection, intensity acceptance."""
        with tempfile.TemporaryDirectory() as tmp:
            auth_file = os.path.join(tmp, ".scan_crawl_all_auth.json")
            mgr = AllModePasswordManager(
                auth_file_path=auth_file,
                backoff_base_seconds=0.0,
            )
            mgr.configure_password("AuthorizedRedTeam1!", persist=True)

            def fake_asset_discovery(target_url: str):
                return [
                    DiscoveredRelatedAsset(
                        asset_id=1,
                        origin_or_host="https://company-example.com",
                        asset_type="primary_target",
                        relationship="Primary authorized target origin",
                        ownership_status="company_owned_primary",
                        authorized_by_default=True,
                        approved_for_scan=True,
                    ),
                    DiscoveredRelatedAsset(
                        asset_id=2,
                        origin_or_host="https://api.company-example.com",
                        asset_type="api_host",
                        relationship="Candidate API host",
                        ownership_status="candidate_company_api",
                        authorized_by_default=False,
                    ),
                    DiscoveredRelatedAsset(
                        asset_id=3,
                        origin_or_host="https://analytics-thirdparty.example.net",
                        asset_type="third_party_integration",
                        relationship="External analytics script",
                        ownership_status="external_third_party",
                        authorized_by_default=False,
                    ),
                ]

            out = io.StringIO()
            # Sequence:
            # 1. Enter URL https://company-example.com -> confirm 'y'
            # 2. Choose [2] ALL -> enter wrong password -> enter right password -> Step 2 choose [2] NO (cancels ALL mode back to menu)
            # 3. Choose [2] ALL again -> enter right password -> Step 2 choose [1] YES -> Step 3 try to approve "2,3" (asset 2 approved, external asset 3 rejected!) -> Step 4 accept intensity [1] -> runs Step 4
            # 4. Post-scan choose [3] Exit
            inputs = iter([
                "https://company-example.com",
                "y",
                "2",      # Select [2] ALL (attempt 1: decline company auth)
                "2",      # Step 2: [2] NO — CANCEL
                "2",      # Select [2] ALL (attempt 2: full approval)
                "1",      # Step 2: [1] YES — I CONFIRM AUTHORIZATION
                "2,3",    # Step 3: Approve company API [2] and attempt external [3]
                "1",      # Step 4: [1] YES — I ACCEPT ASSESSMENT INTENSITY AND PROCEED
                "3",      # Post-scan: [3] Exit
            ])
            passwords = iter([
                "WrongPassword123!",
                "AuthorizedRedTeam1!",
                "AuthorizedRedTeam1!",
            ])

            app = interactive_ui.InteractiveScanCrawlApp(
                base_reports_dir=tmp,
                input_fn=lambda _p: next(inputs),
                password_input_fn=lambda _p: next(passwords),
                output_stream=out,
                scanner_factory=RecordingMockScanner,
                password_manager=mgr,
                asset_discovery_fn=fake_asset_discovery,
                settings={"no_banner": True},
            )
            rc = app.run()
            self.assertEqual(rc, 0)
            rendered = out.getvalue()

            # Verify password never echoed in terminal output
            self.assertNotIn("AuthorizedRedTeam1!", rendered)
            self.assertNotIn("WrongPassword123!", rendered)

            # Verify ALL-mode steps and security messages
            self.assertIn("STEP 1 — PASSWORD VERIFICATION", rendered)
            self.assertIn("Invalid ALL-mode password", rendered)
            self.assertIn("ALL-mode password verified.", rendered)
            self.assertIn("STEP 2 — COMPANY AUTHORIZATION", rendered)
            self.assertIn("Company authorization was not confirmed. Cancelling ALL mode.", rendered)
            self.assertIn("Company authorization explicitly confirmed.", rendered)
            self.assertIn("STEP 3 — TARGET AND ASSET SCOPE", rendered)
            self.assertIn("DISCOVERED — NOT AUTHORIZED", rendered)
            self.assertIn("Approved company asset [2] https://api.company-example.com", rendered)
            self.assertIn("Rejected external third-party asset [3] https://analytics-thirdparty.example.net", rendered)
            self.assertIn("STEP 4 — ADVANCED ASSESSMENT", rendered)
            self.assertIn("[1] YES — I ACCEPT ASSESSMENT INTENSITY AND PROCEED", rendered)

            # Verify scanner executed all ALL-mode modules with active=True
            self.assertEqual(len(RecordingMockScanner.instances), 1)
            inst = RecordingMockScanner.instances[0]
            self.assertTrue(inst.active)
            self.assertEqual(
                inst.executed_module_ids,
                [m.module_id for m in get_all_mode_modules()],
            )

    def test_05_others_menu_single_and_multiple_module_selection_and_navigation(self):
        """Test [9] OTHERS menu: single selection, multi-selection (e.g. 1,3,8), invalid input, and back/main/exit."""
        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            # Flow:
            # 1. URL -> 'y' -> Main menu [9] OTHERS
            # 2. Try invalid input '99' -> select single module '3' (DNS Security Assessment) -> confirm 'y'
            # 3. After run, choose '1' (Return to OTHERS menu)
            # 4. Select multiple modules '1, 2, 8' (Credential Exposure, Cross-Origin Boundary, Attack-Path Correlation) -> confirm 'y'
            # 5. After run, choose '3' (Finish & View Post-Scan Options) -> Post-scan [3] Exit
            inputs = iter([
                "https://company-example.com",
                "y",
                "9",        # Main menu: [9] OTHERS
                "99",       # Invalid OTHERS selection
                "3",        # Single selection: [3] DNS Security & Zone Posture Assessment
                "y",        # Confirm execution
                "1",        # Return to OTHERS menu
                "1,2,8",    # Multi-selection: [1] Credential Exposure, [2] Cross-Origin Boundary, [8] Attack-Path Correlation
                "y",        # Confirm execution
                "3",        # Finish OTHERS menu
                "3",        # Post-scan: [3] Exit
            ])
            app = interactive_ui.InteractiveScanCrawlApp(
                base_reports_dir=tmp,
                input_fn=lambda _p: next(inputs),
                output_stream=out,
                scanner_factory=RecordingMockScanner,
                settings={"no_banner": True},
            )
            rc = app.run()
            self.assertEqual(rc, 0)
            rendered = out.getvalue()

            self.assertIn("ADDITIONAL ASSESSMENTS (OTHERS)", rendered)
            self.assertIn("[1] Credential & Secret Exposure Verification", rendered)
            self.assertIn("[2] Cross-Origin, Cross-Domain & Connected Asset Boundary Assessment", rendered)
            self.assertIn("[3] DNS Security & Zone Posture Assessment (SPF, DMARC, CAA, DNSSEC)", rendered)
            self.assertIn("[4] GraphQL Endpoint Discovery & Schema Introspection Assessment", rendered)
            self.assertIn("[5] Advanced TLS Cipher Grading, Forward Secrecy & AEAD Posture", rendered)
            self.assertIn("[6] SQL Injection Verification (SQLMap Integration)", rendered)
            self.assertIn("[7] Dependency & Third-Party Library Security Audit", rendered)
            self.assertIn("[8] Attack-Path Correlation & Root-Cause Clustering", rendered)
            self.assertIn("[9] Historical Comparison & Remediation Verification", rendered)
            self.assertIn("[ SELECTED MODULE DETAILS ]", rendered)
            self.assertIn("Required Permissions:", rendered)

            self.assertEqual(len(RecordingMockScanner.instances), 2)
            self.assertEqual(
                RecordingMockScanner.instances[0].executed_module_ids,
                ["dns_security_assessment"],
            )
            self.assertEqual(
                RecordingMockScanner.instances[1].executed_module_ids,
                [
                    "credential_exposure_verification",
                    "cross_origin_boundary_assessment",
                    "attack_path_correlation",
                ],
            )

    def test_06_real_scanner_execution_with_forms_business_logic_category_and_others(self):
        """Run the real VulnScanner against a local HTTP fixture using [8] Forms & Business Logic Security."""
        class FixtureHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = (
                    b"<html><head><title>Company Portal</title></head>"
                    b"<body>"
                    b"<form action='/login' method='POST'>"
                    b"<input type='text' name='user'>"
                    b"<input type='password' name='pass'>"
                    b"<input type='hidden' name='price' value='100'>"
                    b"</form>"
                    b"<script>const env = process.env.NEXT_PUBLIC_STAGE; element.innerHTML = location.hash;</script>"
                    b"</body></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Set-Cookie", "session_id=abc123xyz; Path=/")
                self.end_headers()
                self.wfile.write(body)

            def do_OPTIONS(self):
                self.send_response(204)
                self.end_headers()

            def log_message(self, *_args):
                pass

        server = HTTPServer(("127.0.0.1", 0), FixtureHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            out = io.StringIO()
            with tempfile.TemporaryDirectory() as tmp:
                target_url = f"http://example.test:{server.server_port}/"
                # Choose [8] Forms & Business Logic Security -> runs form_security_testing, business_logic_assessment, bounded_web_crawler -> exit [3]
                inputs = iter([
                    target_url,
                    "y",
                    "8",
                    "3",
                ])
                app = interactive_ui.InteractiveScanCrawlApp(
                    base_reports_dir=tmp,
                    input_fn=lambda _p: next(inputs),
                    output_stream=out,
                    settings={
                        "no_banner": True,
                        "profile": "quick",
                        "max_requests": 20,
                    },
                )
                with patch.object(
                    VulnScanner, "resolve_target", return_value={"127.0.0.1"}
                ), patch.object(ScopePolicy, "_validate_single_ip", return_value=None):
                    rc = app.run()

                self.assertEqual(rc, 0)
                rendered = out.getvalue()
                self.assertIn("SCAN COMPLETED", rendered)
                self.assertIn("Tamperable hidden business-logic field observed (price)", rendered)
                # Verify HTML, JSON, TXT, SARIF, and Markdown reports were generated
                scan_dirs = [
                    os.path.join(tmp, d)
                    for d in os.listdir(tmp)
                    if d.startswith("scan_")
                ]
                self.assertEqual(len(scan_dirs), 1)
                for ext in ("txt", "json", "sarif", "md", "html"):
                    path = os.path.join(scan_dirs[0], f"report_example_test_{server.server_port}.{ext}")
                    self.assertTrue(os.path.isfile(path), f"Expected report file {path}")
        finally:
            server.shutdown()
            server.server_close()

    def test_07_missing_dependencies_interrupted_scans_and_narrow_terminal_compatibility(self):
        """Test missing dependencies fallback, Ctrl+C interrupted module scan, and narrow terminal + NO_COLOR."""
        # 1. Missing optional external tools (playwright, nmap, sqlmap) should report degraded fallback availability without crashing
        with patch("module_registry.shutil.which", return_value=None), patch(
            "module_registry.find_optional_tool", return_value=None
        ), patch("module_registry.is_playwright_available", return_value=False):
            browser_mod = get_module_by_id("browser_automation_assessment")
            browser_avail = browser_mod.get_availability()
            self.assertTrue(browser_avail.available)
            self.assertTrue(browser_avail.degraded_mode)
            self.assertIn("DOM/JS Fallback Mode", browser_avail.status_label)

            nmap_mod = get_module_by_id("network_port_scan")
            nmap_avail = nmap_mod.get_availability()
            self.assertTrue(nmap_avail.available)
            self.assertTrue(nmap_avail.degraded_mode)
            self.assertIn("Python Scoped Socket Fallback", nmap_avail.status_label)

            # Narrow terminal (44 cols) + NO_COLOR rendering for Main Menu & OTHERS Menu
            old_no_color = os.environ.get("NO_COLOR")
            os.environ["NO_COLOR"] = "1"
            try:
                narrow_out = io.StringIO()
                narrow_app = interactive_ui.InteractiveScanCrawlApp(
                    output_stream=narrow_out,
                    status_fn=lambda **_kw: {
                        "terminal_columns": 44,
                        "supports_ansi_color": False,
                        "supports_unicode": False,
                        "platform_display_name": "Android Termux",
                        "python_version": "3.11.0",
                        "execution_mode": "venv",
                        "ca_bundle_path": "/etc/ssl/cert.pem",
                    },
                    settings={"no_banner": True},
                )
                narrow_app.render_main_assessment_menu("https://company-example.com")
                narrow_app.render_others_menu()
                narrow_rendered = narrow_out.getvalue()
                self.assertNotIn("\033[", narrow_rendered)
                self.assertIn("[1] EVERYTHING", narrow_rendered)
                self.assertIn("[2] ALL — ADVANCED AUTHORIZED RED-TEAM ASSESSMENT", narrow_rendered)
                self.assertIn("[8] Forms & Business Logic Security", narrow_rendered)
                self.assertIn("[9] OTHERS — INDIVIDUAL ASSESSMENT MODULES", narrow_rendered)
                self.assertIn("[1] Credential & Secret Exposure Verification", narrow_rendered)
                self.assertIn("[9] Historical Comparison & Remediation Verification", narrow_rendered)
            finally:
                if old_no_color is None:
                    os.environ.pop("NO_COLOR", None)
                else:
                    os.environ["NO_COLOR"] = old_no_color

        # 2. Interrupted scan (KeyboardInterrupt / Ctrl+C) during selected module execution preserves partial reports
        class InterruptingSelectedScanner(RecordingMockScanner):
            def execute_selected_modules(self, selected_modules):
                self.executed_module_ids = [m.module_id for m in selected_modules]
                os.makedirs(self.output_dir, exist_ok=True)
                for fmt in self.report_formats:
                    p = os.path.abspath(os.path.join(self.output_dir, f"partial_{fmt}.{fmt}"))
                    with open(p, "w", encoding="utf-8") as fh:
                        fh.write("Partial interrupted report\n")
                    self.generated_report_paths[fmt] = p
                self.scan_status = "aborted"
                self._aborted_reason = "Assessment interrupted by user"
                raise KeyboardInterrupt()

        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            inputs = iter([
                "https://company-example.com",
                "y",
                "3",   # Select [3] Website Security -> triggers KeyboardInterrupt
                "3",   # Post-scan: [3] Exit
            ])
            app = interactive_ui.InteractiveScanCrawlApp(
                base_reports_dir=tmp,
                input_fn=lambda _p: next(inputs),
                output_stream=out,
                scanner_factory=InterruptingSelectedScanner,
                settings={"no_banner": True},
            )
            rc = app.run()
            self.assertEqual(rc, 0)
            rendered = out.getvalue()
            self.assertIn("SCAN INTERRUPTED (PARTIAL)", rendered)
            self.assertIn("[!] Scan Interrupted: The scan was interrupted by the user. Partial findings were preserved where available.", rendered)
            self.assertIn("PARTIAL REPORTS GENERATED", rendered)

    def test_08_section4_mfa_and_auth_weakness_assessments(self):
        """Test Section 4 MFA, OTP rate limiting, remember-device, session invalidation, fixation, downgrade, password reset, and auth bypass checks."""
        from types import SimpleNamespace
        from network_containment import ActiveSafetyController
        from mfa_assessment import MFAAssessmentEngine, MFAWorkflowConfig
        from auth_assessment import ApprovedTestAccount, AuthSessionManager

        scope = ScopePolicy("https://company-example.com", authorized=True, active=True, allow_controlled_write_methods=True)
        safety = ActiveSafetyController(
            scope_policy=scope,
            active_approved=True,
            enabled_modules={"mfa_testing", "auth_testing"},
        )

        # 1. MFA enforcement across routes + OTP rate limiting + remember-device + MFA change session invalidation
        def mfa_request_fn(method, url, **kwargs):
            if "/admin/billing" in url:
                return SimpleNamespace(status_code=200, text='{"billing": "accessible_without_mfa"}', headers={})
            if "/mfa/verify" in url:
                return SimpleNamespace(
                    status_code=200,
                    text='{"error": "invalid code"}',
                    headers={"Set-Cookie": "remember_device=abc123; Max-Age=31536000; Path=/"},
                )
            if "/account/dashboard" in url:
                return SimpleNamespace(status_code=200, text='{"user": "still_active"}', headers={})
            return SimpleNamespace(status_code=200, text="OK", headers={})

        mfa_engine = MFAAssessmentEngine(
            scope_policy=scope,
            base_url="https://company-example.com",
            request_fn=mfa_request_fn,
            safety_controller=safety,
        )
        cfg = MFAWorkflowConfig(
            account_label="customer_mfa",
            mfa_verify_path="/mfa/verify",
            protected_post_mfa_path="/account/dashboard",
            pre_mfa_cookies={"pre_mfa_session": "1"},
        )
        route_res = mfa_engine.assess_mfa_enforcement_across_routes(
            cfg,
            ["/admin/billing"],
        )
        self.assertTrue(route_res["tested"])
        self.assertEqual(route_res["bypasses_found"], 1)
        self.assertEqual(route_res["control_records"][0]["control_status"], "failed")

        # Missing prerequisite branch when no pre_mfa_cookies or pre_mfa_headers supplied
        cfg_missing = MFAWorkflowConfig(
            account_label="no_session_account",
            mfa_verify_path="/mfa/verify",
            protected_post_mfa_path="/account/dashboard",
        )
        missing_res = mfa_engine.assess_mfa_enforcement_across_routes(
            cfg_missing,
            ["/admin/billing"],
        )
        self.assertFalse(missing_res["tested"])
        self.assertEqual(missing_res["status"], "prerequisite_missing")
        self.assertEqual(missing_res["control_records"][0]["control_status"], "prerequisite_missing")

        rate_res = mfa_engine.assess_otp_rate_limiting(
            cfg,
            probe_count=4,
        )
        self.assertFalse(rate_res["throttled_or_locked"])
        self.assertEqual(rate_res["control_record"]["control_status"], "failed")

        mfa_resp = SimpleNamespace(
            status_code=200,
            headers={"Set-Cookie": "remember_device=abc123; Max-Age=31536000; Path=/"},
            text="OK",
        )
        rem_res = mfa_engine.assess_remember_device_security(
            mfa_resp,
            endpoint_path="/mfa/verify",
        )
        self.assertEqual(rem_res["control_record"]["control_status"], "failed")
        self.assertGreaterEqual(len(rem_res["weaknesses"]), 1)

        inv_res = mfa_engine.assess_session_invalidation_after_mfa_change(
            pre_change_headers={"Cookie": "old_session=1"},
            protected_verify_path="/account/dashboard",
        )
        self.assertTrue(inv_res["tested"])
        self.assertFalse(inv_res["session_invalidated"])
        self.assertEqual(inv_res["control_record"]["control_status"], "failed")

        # 2. Auth session fixation, downgrade, password reset host-header, password-change session invalidation, proxy bypass, web-vs-api consistency
        def auth_request_fn(method, url, **kwargs):
            headers = kwargs.get("headers") or {}
            if "/login" in url:
                return SimpleNamespace(
                    status_code=200,
                    text='{"authenticated": true}',
                    headers={"Set-Cookie": "sessionid=FIXED_PREAUTH_TOKEN_123; Path=/; HttpOnly; Secure"},
                )
            if "/account/profile" in url:
                return SimpleNamespace(
                    status_code=200,
                    text='{"legacy_auth": "enabled", "user": "alice"}',
                    headers={"WWW-Authenticate": 'Basic realm="Legacy"'},
                )
            if "/password/reset" in url:
                return SimpleNamespace(
                    status_code=200,
                    text="Reset link sent: https://reset-poison-check.invalid/reset?token=12345",
                    headers={},
                )
            if "/admin/users" in url:
                if any(k in headers for k in ("X-Forwarded-For", "X-Original-URL", "X-Rewrite-URL")):
                    return SimpleNamespace(status_code=200, text='{"users": ["admin"]}', headers={})
                return SimpleNamespace(status_code=403, text="Forbidden", headers={})
            if "/web/orders" in url:
                return SimpleNamespace(status_code=401, text="Unauthorized", headers={})
            if "/api/v1/orders" in url:
                return SimpleNamespace(status_code=200, text='{"orders": [{"id": 1}]}', headers={})
            return SimpleNamespace(status_code=200, text='{"ok": true}', headers={})

        auth_mgr = AuthSessionManager(
            scope_policy=scope,
            base_url="https://company-example.com",
            request_fn=auth_request_fn,
            safety_controller=safety,
        )
        auth_mgr.register_account(
            ApprovedTestAccount(
                role="customer",
                username="alice",
                password="ApprovedPassword123!",
                login_path="/login",
            )
        )
        fix_res = auth_mgr.assess_session_fixation_and_reuse(
            "customer",
            pre_login_cookies={"sessionid": "FIXED_PREAUTH_TOKEN_123"},
        )
        self.assertTrue(fix_res["fixation_detected"])
        self.assertEqual(fix_res["control_record"]["control_status"], "failed")

        down_res = auth_mgr.assess_authentication_downgrade_paths(
            protected_path="/account/profile",
            login_path="/login",
        )
        self.assertEqual(down_res["control_record"]["control_status"], "failed")

        rst_res = auth_mgr.assess_password_reset_and_recovery_workflow(
            reset_path="/password/reset",
            test_account_identifier="alice@company-example.com",
        )
        self.assertEqual(rst_res["control_record"]["control_status"], "failed")

        pw_inv = auth_mgr.assess_session_invalidation_after_password_change(
            "customer",
            password_change_path="/account/password",
            protected_verify_path="/account/profile",
            trigger_change_payload={"new_password": "UpdatedApprovedPassword123!"},
        )
        self.assertFalse(pw_inv["session_invalidated"])
        self.assertEqual(pw_inv["control_record"]["control_status"], "failed")

        byp_res = auth_mgr.assess_authentication_bypass_indicators("/admin/users")
        self.assertTrue(byp_res["bypass_detected"])
        self.assertEqual(byp_res["control_record"]["control_status"], "failed")

        cons_res = auth_mgr.assess_web_vs_api_auth_consistency(
            web_protected_path="/web/orders",
            api_equivalent_path="/api/v1/orders",
        )
        self.assertTrue(cons_res["inconsistency_detected"])
        self.assertEqual(cons_res["control_record"]["control_status"], "failed")

    def test_09_section5_6_7_asset_boundary_proof_classification_and_crypto(self):
        """Test Section 5 ConnectedAssetBoundaryManager, Section 6 proof classifications, and Section 7 Argon2id + AES-256-GCM."""
        from types import SimpleNamespace
        from asset_discovery import (
            ASSET_STATUS_AUTHORIZED_BY_OPERATOR,
            ASSET_STATUS_DISCOVERED_NOT_AUTHORIZED,
            ASSET_STATUS_EXTERNAL_THIRD_PARTY,
            ConnectedAssetBoundaryManager,
            assess_cross_origin_and_asset_boundaries,
        )
        from findings import (
            Confidence,
            FindingCategory,
            Severity,
            ValidationStatus,
            classify_proof_of_weakness,
            create_finding,
        )
        from all_mode_auth import _argon2id_raw_python
        from argon2.low_level import Type, hash_secret_raw
        from evidence import CredentialVault

        # Section 5: 7-step connected asset boundary workflow & DISCOVERED — NOT AUTHORIZED
        scope = ScopePolicy("https://app.company-example.com", authorized=True)
        mgr = ConnectedAssetBoundaryManager(
            scope_policy=scope,
            target_url="https://app.company-example.com",
        )
        rec_ext = mgr.register_discovered_url("https://unapproved.partner.example/sdk.js", source_context="script_src")
        self.assertEqual(rec_ext.authorization_status, ASSET_STATUS_EXTERNAL_THIRD_PARTY)
        self.assertFalse(rec_ext.authorized_for_active_testing)

        rec_sub = mgr.register_discovered_url("https://api.company-example.com/v1/status", source_context="fetch")
        self.assertEqual(rec_sub.authorization_status, ASSET_STATUS_DISCOVERED_NOT_AUTHORIZED)
        self.assertFalse(rec_sub.authorized_for_active_testing)

        rec_appr = mgr.authorize_asset("https://api.company-example.com")
        self.assertEqual(rec_appr.authorization_status, ASSET_STATUS_AUTHORIZED_BY_OPERATOR)
        self.assertTrue(rec_appr.authorized_for_active_testing)

        primary_resp = SimpleNamespace(
            status_code=200,
            headers={
                "Access-Control-Allow-Origin": "https://untrusted-sub.app.company-example.com",
                "Access-Control-Allow-Credentials": "true",
                "Set-Cookie": "sso_token=xyz; Domain=.company-example.com; Secure; HttpOnly",
                "Strict-Transport-Security": "max-age=31536000",
                "Content-Security-Policy": "default-src 'self'",
            },
            text="",
        )
        summary, findings = assess_cross_origin_and_asset_boundaries(
            primary_url="https://app.company-example.com",
            scope_policy=scope,
            request_fn=lambda _m, u, headers=None: (
                primary_resp
                if "app.company-example.com" in u
                else SimpleNamespace(status_code=200, headers={"Access-Control-Allow-Origin": "*"}, text="")
            ),
            asset_manager=mgr,
            primary_response=primary_resp,
        )
        self.assertEqual(len(summary["discovered_unauthorized_assets"]), 1)
        self.assertGreaterEqual(len(findings), 3)

        # Section 6: 6-tier proof-of-weakness classification
        f_conf = create_finding(
            title="Confirmed Issue",
            description="Desc",
            category=FindingCategory.AUTHENTICATION,
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            cwe="CWE-287",
            affected_url="https://app.company-example.com",
            http_method="GET",
            evidence={"status": "200"},
            expected_behavior="403",
            observed_behavior="200",
            potential_impact="Impact",
            remediation="Fix",
            validation_status=ValidationStatus.CONFIRMED,
        )
        self.assertEqual(classify_proof_of_weakness(f_conf), "Confirmed vulnerability")

        f_repro = create_finding(
            title="Reproducible Weakness",
            description="Desc",
            category=FindingCategory.CONFIGURATION,
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            cwe="CWE-693",
            affected_url="https://app.company-example.com",
            http_method="GET",
            evidence={"header": "missing"},
            expected_behavior="present",
            observed_behavior="missing",
            potential_impact="Impact",
            remediation="Fix",
            validation_status=ValidationStatus.REPRODUCIBLE_WEAKNESS,
        )
        self.assertEqual(classify_proof_of_weakness(f_repro), "Reproducible weakness")

        f_inconc = create_finding(
            title="Inconclusive",
            description="Desc",
            category=FindingCategory.API,
            severity=Severity.LOW,
            confidence=Confidence.LOW,
            cwe="CWE-200",
            affected_url="https://app.company-example.com",
            http_method="GET",
            evidence={"note": "inconclusive response"},
            expected_behavior="E",
            observed_behavior="O",
            potential_impact="I",
            remediation="R",
            validation_status=ValidationStatus.INCONCLUSIVE,
        )
        self.assertEqual(classify_proof_of_weakness(f_inconc), "Inconclusive test")

        f_nottest = create_finding(
            title="Not Tested",
            description="Desc",
            category=FindingCategory.AUTHENTICATION,
            severity=Severity.INFORMATIONAL,
            confidence=Confidence.LOW,
            cwe="CWE-287",
            affected_url="https://app.company-example.com",
            http_method="GET",
            evidence={"reason": "prerequisite missing"},
            expected_behavior="E",
            observed_behavior="O",
            potential_impact="I",
            remediation="R",
            validation_status=ValidationStatus.NOT_TESTED,
        )
        self.assertEqual(classify_proof_of_weakness(f_nottest), "Not tested")

        # Section 7: Bit-for-bit RFC 9106 Argon2id match against argon2-cffi and AES-256-GCM CredentialVault
        pw = b"ScanCrawlTestSecret!2026"
        salt = b"0123456789abcdef"
        tag_py = _argon2id_raw_python(pw, salt, time_cost=2, memory_kib=64, parallelism=1, tag_len=32)
        tag_cffi = hash_secret_raw(pw, salt, time_cost=2, memory_cost=64, parallelism=1, hash_len=32, type=Type.ID)
        self.assertEqual(tag_py, tag_cffi)

        vault = CredentialVault()
        token = vault.store_secret("api_token", "super-secret-value-999")
        self.assertTrue(token.startswith("gcm$"))
        self.assertEqual(vault.retrieve_secret("api_token"), "super-secret-value-999")

    def test_10_phase2_authenticated_crawl_js_api_tls_and_business_logic_integration(self) -> None:
        """
        Phase 2 & Phase 3 Verification:
        1. Phase 2.1: AuthSessionManager.crawl_authenticated_and_compare handles missing prerequisites,
           authenticated session crawling, mid-crawl session expiration + re-authentication,
           authenticated-only route identification, and differential unauthenticated access detection (CWE-306).
        2. Phase 2.3: OpenAPI missing_input_constraints, excessive_data_exposure_indicators,
           compare_documented_vs_discovered_routes, and GraphQL query_depth_indicator.
        3. Phase 2.4: enumerate_tls_protocols_and_ciphers multi-protocol & weak-cipher detection
           with certificate verification preserved.
        4. Phase 2.5: generate_structured_manual_workflow_guide covers all 15 business-logic domains.
        """
        from typing import Any, Dict, Optional, Tuple
        from api_discovery import compare_documented_vs_discovered_routes, safe_parse_api_spec, _extract_spec_summary
        from asset_discovery import discover_graphql_endpoints, enumerate_tls_protocols_and_ciphers
        from auth_assessment import ApprovedTestAccount, AuthSessionManager
        from business_logic import generate_structured_manual_workflow_guide
        from evidence import CredentialVault, EvidenceCollector
        from scope import ScopePolicy

        policy = ScopePolicy("https://app.company-example.com", authorized=True, allow_private=True)
        vault = CredentialVault()

        # 1. Phase 2.1 — Missing prerequisite transparency when no test account is registered
        call_counts: Dict[str, int] = {}

        class _DummyResp:
            def __init__(self, status_code: int, text: str = "", headers: Optional[Dict[str, str]] = None, cookies: Optional[Dict[str, str]] = None) -> None:
                self.status_code = status_code
                self.text = text
                self.headers = headers or {}
                self.cookies = cookies or {}

        def _mock_auth_http(method: str, url: str, headers: Optional[Dict[str, str]] = None, data: Optional[Dict[str, Any]] = None) -> Any:
            hdrs = headers or {}
            has_cookie = "sid=valid-session-123" in str(hdrs.get("Cookie") or "")
            if url.endswith("/login") and method == "POST":
                call_counts["login"] = call_counts.get("login", 0) + 1
                return _DummyResp(200, "Logged in", headers={"Set-Cookie": "sid=valid-session-123; Path=/; HttpOnly; Secure"})
            if url.endswith("/"):
                return _DummyResp(
                    200,
                    '<html><a href="/dashboard">Dashboard</a><a href="/account/leaked">Leaked</a><a href="/admin/only">Admin</a></html>',
                )
            if url.endswith("/dashboard"):
                if not has_cookie:
                    return _DummyResp(302, "", headers={"Location": "/login"})
                # Simulate session expiration on the first authenticated request to /dashboard
                call_counts["dashboard_auth"] = call_counts.get("dashboard_auth", 0) + 1
                if call_counts["dashboard_auth"] == 1:
                    return _DummyResp(401, "Session expired")
                return _DummyResp(200, "<html>Private customer dashboard</html>")
            if url.endswith("/account/leaked"):
                # Broken auth: returns identical 200 content even without session cookie!
                return _DummyResp(200, "<html>Account profile secret settings data</html>")
            if url.endswith("/admin/only"):
                return _DummyResp(403, "Forbidden")
            return _DummyResp(404, "Not Found")

        mgr = AuthSessionManager(
            base_url="https://app.company-example.com",
            scope_policy=policy,
            request_fn=_mock_auth_http,
            vault=vault,
        )
        missing_res = mgr.crawl_authenticated_and_compare("customer")
        self.assertFalse(missing_res["tested"])
        self.assertEqual(missing_res["status"], "prerequisite_missing")

        mgr.register_account(
            ApprovedTestAccount(
                role="customer",
                username="alice@company-example.com",
                password="CorrectHorseBatteryStaple!1",
                login_path="/login",
            )
        )
        crawl_res = mgr.crawl_authenticated_and_compare(
            "customer",
            seed_paths=("/",),
            unauthenticated_pages=("https://app.company-example.com/",),
            max_pages=10,
            max_depth=2,
        )
        self.assertTrue(crawl_res["tested"])
        self.assertGreaterEqual(crawl_res["session_expirations_detected"], 1)
        self.assertTrue(crawl_res["reauthentication_succeeded"])
        self.assertIn("https://app.company-example.com/dashboard", crawl_res["authenticated_only_routes"])
        self.assertEqual(len(crawl_res["inaccessible_workflows"]), 1)
        self.assertIn("https://app.company-example.com/account/leaked", crawl_res["exposed_without_auth_routes"])
        self.assertTrue(any(f.cwe == "CWE-306" for f in mgr.findings))

        # 2. Phase 2.3 — OpenAPI schema constraint & excessive data exposure + shadow route comparison + GraphQL depth
        raw_spec = json.dumps(
            {
                "openapi": "3.0.3",
                "info": {"title": "Company API", "version": "1.0.0"},
                "paths": {
                    "/api/v1/users/{id}": {
                        "get": {
                            "parameters": [{"name": "filter", "in": "query", "schema": {"type": "string"}}],
                            "responses": {
                                "200": {
                                    "description": "User",
                                    "content": {
                                        "application/json": {
                                            "schema": {
                                                "type": "object",
                                                "properties": {
                                                    "id": {"type": "string", "maxLength": 36},
                                                    "password_hash": {"type": "string"},
                                                    "mfa_secret": {"type": "string"},
                                                },
                                            }
                                        }
                                    },
                                }
                            },
                        }
                    }
                },
            }
        )
        parsed_doc, fmt = safe_parse_api_spec(raw_spec, content_type="application/json", url="https://app.company-example.com/openapi.json")
        self.assertIsNotNone(parsed_doc)
        spec_summary = _extract_spec_summary("https://app.company-example.com/openapi.json", fmt, parsed_doc or {})
        self.assertIsNotNone(spec_summary)
        assert spec_summary is not None
        self.assertTrue(len(spec_summary.missing_input_constraints) >= 1)
        self.assertTrue(len(spec_summary.excessive_data_exposure_indicators) >= 2)

        route_cmp = compare_documented_vs_discovered_routes(
            [spec_summary],
            ["/api/v1/users/42", "/api/v1/internal/shadow-export"],
        )
        self.assertEqual(route_cmp["matched_route_count"], 1)
        self.assertIn("/api/v1/internal/shadow-export", route_cmp["undocumented_shadow_routes"])

        def _mock_gql_req(url: str, method: str = "GET") -> Any:
            if "__typename" in url:
                return _DummyResp(200, '{"data":{"__typename":"Query"}}')
            if "__schema" in url:
                return _DummyResp(200, '{"data":{"__schema":{"queryType":{"name":"Query"}}}}')
            return _DummyResp(404, "")

        gql_summary, gql_findings = discover_graphql_endpoints(
            "https://app.company-example.com",
            policy,
            _mock_gql_req,
        )
        self.assertGreaterEqual(gql_summary["endpoints_discovered"], 1)
        self.assertTrue(gql_summary["endpoints"][0]["query_depth_indicator_checked"])
        self.assertEqual(gql_summary["endpoints"][0]["query_depth_indicator"], "nested_introspection_permitted")
        self.assertTrue(len(gql_findings) >= 1)

        # 3. Phase 2.4 — Multi-protocol & cipher enumeration with deprecated TLSv1.1 and weak 3DES cipher detection
        def _mock_tls_probe(proto: str, cipher_filter: Optional[str]) -> Optional[Tuple[str, str, int]]:
            if proto == "TLSv1.3":
                return ("TLSv1.3", "TLS_AES_256_GCM_SHA384", 256)
            if proto == "TLSv1.2":
                if cipher_filter == "3DES:RC4":
                    return ("TLSv1.2", "DES-CBC3-SHA", 112)
                return ("TLSv1.2", "ECDHE-RSA-AES128-GCM-SHA256", 128)
            if proto == "TLSv1.1":
                return ("TLSv1.1", "ECDHE-RSA-AES128-SHA", 128)
            return None

        tls_enum, tls_findings = enumerate_tls_protocols_and_ciphers(
            "app.company-example.com",
            443,
            handshake_probe_fn=_mock_tls_probe,
        )
        self.assertTrue(tls_enum["certificate_verification_enforced"])
        self.assertIn("TLSv1.1", tls_enum["deprecated_protocols_accepted"])
        self.assertIn("DES-CBC3-SHA", tls_enum["weak_ciphers_accepted"])
        self.assertTrue(any(f.cwe == "CWE-326" for f in tls_findings))
        self.assertTrue(any(f.cwe == "CWE-327" for f in tls_findings))

        # 4. Phase 2.5 — 15-domain structured manual business-logic assessment guide
        guide = generate_structured_manual_workflow_guide(
            target_url="https://app.company-example.com",
            discovered_forms=[{"action": "https://app.company-example.com/checkout"}],
            api_endpoints=["/api/v1/orders"],
        )
        self.assertEqual(guide["domains_count"], 15)
        domain_ids = {d["domain_id"] for d in guide["domains"]}
        self.assertIn("duplicate_transaction_protection", domain_ids)
        self.assertIn("idempotency_behavior", domain_ids)
        self.assertIn("privilege_boundaries", domain_ids)

    def test_11_all_profile_multipage_crawl_integration_and_failure_tracking(self):
        """Verify AppIntelligenceReport.third_party_inventory, assess_dns_security, ALL multi-page crawl, and failure tracking."""
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading
        from app_intelligence import AppIntelligenceReport
        from asset_discovery import assess_dns_security
        from module_registry import AssessmentModuleDefinition, _finalize_module_status
        from scanner import VulnScanner

        # 1. Direct unit verification of the two fixed interfaces
        intel = AppIntelligenceReport(
            third_party_origins=[{"origin": "https://cdn.example.net", "count": 1}],
            sri_total_external_assets=1,
            sri_protected_assets=0,
            sri_coverage_percent=0.0,
        )
        self.assertEqual(intel.third_party_inventory["external_origin_count"], 1)
        self.assertEqual(intel.third_party_inventory["origins"][0]["origin"], "https://cdn.example.net")

        dns_summary, _dns_findings = assess_dns_security(
            hostname="127.0.0.1",
            target_url="https://127.0.0.1",
            resolved_addresses=["127.0.0.1"],
        )
        self.assertEqual(dns_summary["status"], "skipped")
        self.assertEqual(dns_summary["target_url"], "https://127.0.0.1")

        # 2. Multi-page local HTTP server with nested links, pagination, sitemap, forms, JS, and external links
        class MultiPageHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                routes = {
                    "/": (
                        200,
                        "text/html",
                        '<html><head><script src="/app.js"></script>'
                        '<script src="https://cdn.thirdparty.example/lib.js"></script></head>'
                        '<body><a href="/about">About</a> <a href="/about">About Dup</a> '
                        '<a href="/products?page=1">Products</a> '
                        '<a href="https://external.example/escape">External</a></body></html>',
                    ),
                    "/about": (
                        200,
                        "text/html",
                        '<html><body><a href="team/lead">Team Lead</a></body></html>',
                    ),
                    "/team/lead": (
                        200,
                        "text/html",
                        '<html><body><form method="POST" action="/contact">'
                        '<input type="text" name="email"></form></body></html>',
                    ),
                    "/products?page=1": (
                        200,
                        "text/html",
                        '<html><head><link rel="next" href="/products?page=2"></head>'
                        '<body>Page 1</body></html>',
                    ),
                    "/products?page=2": (
                        200,
                        "text/html",
                        "<html><body>Page 2</body></html>",
                    ),
                    "/from-sitemap": (
                        200,
                        "text/html",
                        "<html><body>Sitemap Page</body></html>",
                    ),
                    "/app.js": (
                        200,
                        "application/javascript",
                        "console.log('app loaded');",
                    ),
                    "/sitemap.xml": (
                        200,
                        "application/xml",
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        "<urlset>"
                        f"<url><loc>http://example.test:{port}/from-sitemap</loc></url>"
                        "<url><loc>https://outofscope.example/secret</loc></url>"
                        "</urlset>",
                    ),
                }
                if self.path in routes:
                    code, ctype, body = routes[self.path]
                else:
                    code, ctype, body = 404, "text/html", "<html><body>Not Found</body></html>"
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.end_headers()
                self.wfile.write(body.encode("utf-8"))

        server = ThreadingHTTPServer(("127.0.0.1", 0), MultiPageHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                with patch.object(
                    VulnScanner,
                    "resolve_target",
                    return_value={"127.0.0.1"},
                ), patch.object(ScopePolicy, "_validate_single_ip", return_value=None):
                    scanner = VulnScanner(
                        f"http://example.test:{port}/",
                        authorized=True,
                        allow_private=True,
                        active=False,
                        output_dir=tmpdir,
                        report_formats=("txt", "json", "md", "html"),
                        max_requests=40,
                        crawl_max_depth=3,
                        crawl_max_pages=10,
                        quiet_console=True,
                    )
                    scanner.selected_scan_mode = "ALL — ADVANCED AUTHORIZED RED-TEAM ASSESSMENT"
                    scanner.execute_selected_modules(get_all_mode_modules())

                self.assertEqual(
                    scanner.check_statuses.get("cross_origin_boundary_assessment"),
                    "completed",
                    scanner.errors,
                )
                self.assertEqual(
                    scanner.check_statuses.get("dns_security_assessment"),
                    "completed",
                    scanner.errors,
                )
                self.assertFalse(
                    any("third_party_inventory" in e or "target_url" in e for e in scanner.errors),
                    scanner.errors,
                )
                cov = (scanner.last_summary or {}).get("coverage") or {}
                self.assertGreaterEqual(cov.get("pages_discovered_count", 0), 5)
                self.assertGreaterEqual(cov.get("pages_inspected_count", 0), 4)
                self.assertGreaterEqual(cov.get("forms_discovered_count", 0), 1)
                self.assertGreaterEqual(cov.get("pages_rejected_by_scope_count", 0), 2)
                self.assertGreaterEqual(cov.get("js_files_analyzed_count", 0), 1)
                self.assertIn("tests_failed", scanner.last_summary)
                self.assertEqual(scanner.last_summary["tests_failed"], [])

                with open(scanner.md_report_file if hasattr(scanner, "md_report_file") else scanner.markdown_report_file, encoding="utf-8") as mf:
                    md_text = mf.read()
                self.assertIn("Pages skipped", md_text)
                self.assertIn("Pages rejected by scope", md_text)
                self.assertIn("Pages failed to load", md_text)
                self.assertIn("Modules failed", md_text)

                # 3. Verify failed module is recorded in tests_failed and NOT marked completed
                def _failing_handler(sc):
                    sc.check_statuses["failing_stage"] = "error"
                    sc.add_error("Simulated module failure")

                failing_mod = AssessmentModuleDefinition(
                    module_id="simulated_failing_module",
                    display_name="Simulated Failing Module",
                    category="others",
                    short_description="Test module failure tracking.",
                    execution_handler=lambda sc: (_failing_handler(sc), _finalize_module_status(sc, "failing_stage"))[0],
                    scanner_stage_key="failing_stage",
                    classification="passive",
                )
                with patch.object(
                    VulnScanner, "resolve_target", return_value={"127.0.0.1"}
                ), patch.object(ScopePolicy, "_validate_single_ip", return_value=None):
                    fail_scanner = VulnScanner(
                        f"http://example.test:{port}/",
                        authorized=True,
                        allow_private=True,
                        active=False,
                        output_dir=tmpdir,
                        report_formats=("json",),
                        quiet_console=True,
                    )
                    fail_scanner.execute_selected_modules([failing_mod])
                self.assertEqual(fail_scanner.check_statuses.get("failing_stage"), "error")
                self.assertNotIn("simulated_failing_module", fail_scanner.tests_executed_list)
                self.assertEqual(len(fail_scanner.tests_failed_list), 1)
                self.assertEqual(fail_scanner.tests_failed_list[0]["module_id"], "simulated_failing_module")
                self.assertEqual(
                    fail_scanner.last_summary["module_outcomes"][0]["outcome"],
                    "Failed with an actionable error",
                )
        finally:
            server.shutdown()
            server.server_close()

    def test_12_spa_route_discovery_and_all_mode_profile_and_outcomes(self):
        """Verify JS SPA route discovery, ALL-mode profile='all' propagation, robots.txt Sitemap, and 6-tier module outcomes."""
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading
        from interactive_ui import InteractiveScanCrawlApp
        from scanner import VulnScanner

        class SPAHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def do_GET(self):
                routes = {
                    "/": (
                        200,
                        "text/html",
                        '<html><head><script type="module" src="/assets/app.js"></script></head>'
                        '<body><div id="root"></div></body></html>',
                    ),
                    "/assets/app.js": (
                        200,
                        "application/javascript",
                        'const routes = [{ path: "/dashboard" }, { path: "/settings" }];\n'
                        'function go() { navigate("/checkout"); }\n'
                        'fetch("/api/v1/orders");\n',
                    ),
                    "/robots.txt": (
                        200,
                        "text/plain",
                        f"User-agent: *\nDisallow: /admin\nSitemap: http://example.test:{port}/extra-sitemap.xml\n",
                    ),
                    "/extra-sitemap.xml": (
                        200,
                        "application/xml",
                        "<urlset><url><loc>http://example.test:{port}/help</loc></url></urlset>".replace("{port}", str(port)),
                    ),
                    "/help": (
                        200,
                        "text/html",
                        "<html><body>Help Center</body></html>",
                    ),
                    "/dup1": (
                        200,
                        "text/html",
                        "<html><body>Help Center</body></html>",
                    ),
                }
                if self.path in routes:
                    code, ctype, body = routes[self.path]
                else:
                    code, ctype, body = 404, "text/html", "<html><body>Not Found</body></html>"
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.end_headers()
                self.wfile.write(body.encode("utf-8"))

        server = ThreadingHTTPServer(("127.0.0.1", 0), SPAHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                # 1. Verify ALL-mode profile propagation in InteractiveScanCrawlApp
                app = InteractiveScanCrawlApp(
                    base_reports_dir=tmpdir,
                    settings={"no_banner": True},
                )
                built = app._build_scanner(
                    f"http://example.test:{port}/",
                    tmpdir,
                    active_override=True,
                    profile_override="all",
                )
                self.assertEqual(built.profile, "all")
                self.assertEqual(built.max_requests, 90)
                self.assertEqual(built.crawl_max_depth, 4)
                self.assertEqual(built.crawl_max_pages, 20)
                built.close()

                # 2. Verify SPA classification when crawl is restricted to landing page (max_depth=0)
                with patch.object(
                    VulnScanner, "resolve_target", return_value={"127.0.0.1"}
                ), patch.object(ScopePolicy, "_validate_single_ip", return_value=None):
                    spa_scanner = VulnScanner(
                        f"http://example.test:{port}/",
                        authorized=True,
                        allow_private=True,
                        active=False,
                        profile="all",
                        output_dir=tmpdir,
                        report_formats=("json", "md"),
                        crawl_max_depth=0,
                        crawl_max_pages=1,
                        quiet_console=True,
                    )
                    spa_scanner.selected_scan_mode = "ALL — ADVANCED AUTHORIZED RED-TEAM ASSESSMENT"
                    spa_scanner.execute_selected_modules(get_all_mode_modules())

                cov = (spa_scanner.last_summary or {}).get("coverage") or {}
                self.assertEqual(spa_scanner.last_summary["profile"], "all")
                self.assertEqual(cov.get("application_type"), "single_page_application")
                self.assertGreaterEqual(cov.get("spa_routes_discovered_count", 0), 3)
                self.assertIn("/dashboard", cov.get("spa_routes_discovered", []))
                self.assertIn("/settings", cov.get("spa_routes_discovered", []))
                self.assertIn("/checkout", cov.get("spa_routes_discovered", []))
                self.assertEqual(cov.get("inspection_mode"), "static_and_http_get")

                outcomes = spa_scanner.last_summary.get("module_outcomes") or []
                allowed_outcomes = {
                    "Completed with observations",
                    "Completed with no findings",
                    "Not applicable",
                    "Skipped because prerequisites are missing",
                    "Failed with an actionable error",
                    "Partially completed",
                }
                self.assertTrue(len(outcomes) >= 20)
                self.assertTrue(all(o["outcome"] in allowed_outcomes for o in outcomes))
                auth_outcome = next((o for o in outcomes if o["module_id"] == "auth_session_management"), None)
                self.assertIsNotNone(auth_outcome)
                self.assertEqual(auth_outcome["outcome"], "Skipped because prerequisites are missing")

                with open(spa_scanner.markdown_report_file, encoding="utf-8") as mf:
                    md_text = mf.read()
                self.assertIn("- **Scan Profile:** `all`", md_text)
                self.assertIn("## Module Execution Outcomes", md_text)
                self.assertIn("single_page_application", md_text)

                # 3. Verify robots.txt Sitemap: seeding discovers /help
                with patch.object(
                    VulnScanner, "resolve_target", return_value={"127.0.0.1"}
                ), patch.object(ScopePolicy, "_validate_single_ip", return_value=None):
                    sm_scanner = VulnScanner(
                        f"http://example.test:{port}/",
                        authorized=True,
                        allow_private=True,
                        active=False,
                        output_dir=tmpdir,
                        report_formats=("json",),
                        crawl_max_depth=2,
                        crawl_max_pages=5,
                        quiet_console=True,
                    )
                    sm_scanner.execute_full_scan()
                sm_cov = (sm_scanner.last_summary or {}).get("coverage") or {}
                self.assertGreaterEqual(sm_cov.get("pages_inspected_count", 0), 2)
                self.assertTrue(any("/help" in p for p in sm_cov.get("pages_inspected", [])))
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
