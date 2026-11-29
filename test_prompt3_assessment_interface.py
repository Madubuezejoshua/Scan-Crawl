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
        """Verify all modules define required fields and generate Main Menu & OTHERS Menu."""
        all_mods = get_all_registered_modules()
        self.assertGreaterEqual(len(all_mods), 25)
        seen_ids = set()
        for mod in all_mods:
            self.assertNotIn(mod.module_id, seen_ids)
            seen_ids.add(mod.module_id)
            self.assertTrue(mod.display_name)
            self.assertTrue(mod.description)
            self.assertIn(mod.classification, ("passive", "active", "hybrid"))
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

        # Verify 8 main menu choices
        self.assertEqual(len(MAIN_MENU_CHOICES), 8)
        self.assertEqual(MAIN_MENU_CHOICES[0][1], "EVERYTHING")
        self.assertEqual(MAIN_MENU_CHOICES[1][1], "ALL")
        self.assertEqual(MAIN_MENU_CHOICES[2][1], "Website Security")
        self.assertEqual(MAIN_MENU_CHOICES[3][1], "Authentication & MFA")
        self.assertEqual(MAIN_MENU_CHOICES[4][1], "API Security")
        self.assertEqual(MAIN_MENU_CHOICES[5][1], "Browser & JavaScript")
        self.assertEqual(MAIN_MENU_CHOICES[6][1], "Infrastructure & Network")
        self.assertEqual(MAIN_MENU_CHOICES[7][1], "OTHERS")

        # Verify OTHERS menu has the 9 specialized assessments
        others = get_others_menu_modules()
        self.assertEqual(len(others), 9)
        expected_others_names = [
            "Form Security Testing",
            "Business Logic Assessment",
            "Credential Exposure Verification",
            "DNS Security Assessment",
            "GraphQL Assessment",
            "Advanced TLS Assessment",
            "Dependency Security",
            "Attack-Path Analysis",
            "Historical Comparison",
        ]
        self.assertEqual([m.display_name for m in others], expected_others_names)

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

    def test_03_every_main_menu_option_1_through_7_and_invalid_input(self):
        """Test [1] EVERYTHING and quick-selection categories [3] through [7] plus invalid menu inputs."""
        with tempfile.TemporaryDirectory() as tmp:
            for menu_choice in (1, 3, 4, 5, 6, 7):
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
                self.assertIn("[2] ALL", rendered)
                self.assertIn("[3] Website Security", rendered)
                self.assertIn("[4] Authentication & MFA", rendered)
                self.assertIn("[5] API Security", rendered)
                self.assertIn("[6] Browser & JavaScript", rendered)
                self.assertIn("[7] Infrastructure & Network", rendered)
                self.assertIn("[8] OTHERS", rendered)
                self.assertIn("Invalid selection. Please enter a number from 1 to 8", rendered)
                self.assertIn("Verification:  Confirmed=1 | Unverified/Observed=1", rendered)

                if menu_choice == 1:
                    self.assertTrue(scanner_inst.full_scan_called)
                else:
                    expected_mods = resolve_modules_for_main_selection(menu_choice, include_active=False)
                    self.assertEqual(
                        scanner_inst.executed_module_ids,
                        [m.module_id for m in expected_mods],
                    )

    def test_04_all_mode_full_workflow_password_auth_scope_and_execution(self):
        """Test [2] ALL mode: password success/failure, company auth rejection/acceptance, scope approval & third-party rejection."""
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
            # 3. Choose [2] ALL again -> enter right password -> Step 2 choose [1] YES -> Step 3 try to approve "2,3" (asset 2 approved, external asset 3 rejected!) -> runs Step 4
            # 4. Post-scan choose [3] Exit
            inputs = iter([
                "https://company-example.com",
                "y",
                "2",      # Select [2] ALL (attempt 1: decline company auth)
                "2",      # Step 2: [2] NO — CANCEL
                "2",      # Select [2] ALL (attempt 2: full approval)
                "1",      # Step 2: [1] YES — I CONFIRM AUTHORIZATION
                "2,3",    # Step 3: Approve company API [2] and attempt external [3]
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
            self.assertIn("Approved company asset [2] https://api.company-example.com", rendered)
            self.assertIn("Rejected external third-party asset [3] https://analytics-thirdparty.example.net", rendered)
            self.assertIn("STEP 4 — ADVANCED ASSESSMENT", rendered)

            # Verify scanner executed all ALL-mode modules with active=True
            self.assertEqual(len(RecordingMockScanner.instances), 1)
            inst = RecordingMockScanner.instances[0]
            self.assertTrue(inst.active)
            self.assertEqual(
                inst.executed_module_ids,
                [m.module_id for m in get_all_mode_modules()],
            )

    def test_05_others_menu_single_and_multiple_module_selection_and_navigation(self):
        """Test [8] OTHERS menu: single selection, multi-selection (e.g. 1,4,8), invalid input, and back/main/exit."""
        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            # Flow:
            # 1. URL -> 'y' -> Main menu [8] OTHERS
            # 2. Try invalid input '99' -> select single module '4' (DNS Security Assessment) -> confirm 'y'
            # 3. After run, choose '1' (Return to OTHERS menu)
            # 4. Select multiple modules '1, 2, 8' (Form Security, Business Logic, Attack-Path) -> confirm 'y'
            # 5. After run, choose '3' (Finish & View Post-Scan Options) -> Post-scan [3] Exit
            inputs = iter([
                "https://company-example.com",
                "y",
                "8",        # Main menu: [8] OTHERS
                "99",       # Invalid OTHERS selection
                "4",        # Single selection: [4] DNS Security Assessment
                "y",        # Confirm execution
                "1",        # Return to OTHERS menu
                "1,2,8",    # Multi-selection: [1] Form, [2] Business Logic, [8] Attack-Path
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

            self.assertIn("ADDITIONAL ASSESSMENTS", rendered)
            self.assertIn("[1] Form Security Testing", rendered)
            self.assertIn("[2] Business Logic Assessment", rendered)
            self.assertIn("[3] Credential Exposure Verification", rendered)
            self.assertIn("[4] DNS Security Assessment", rendered)
            self.assertIn("[5] GraphQL Assessment", rendered)
            self.assertIn("[6] Advanced TLS Assessment", rendered)
            self.assertIn("[7] Dependency Security", rendered)
            self.assertIn("[8] Attack-Path Analysis", rendered)
            self.assertIn("[9] Historical Comparison", rendered)
            self.assertIn("[ SELECTED MODULE DETAILS ]", rendered)
            self.assertIn("Required Permissions:", rendered)

            self.assertEqual(len(RecordingMockScanner.instances), 2)
            self.assertEqual(
                RecordingMockScanner.instances[0].executed_module_ids,
                ["dns_security_assessment"],
            )
            self.assertEqual(
                RecordingMockScanner.instances[1].executed_module_ids,
                ["form_security_testing", "business_logic_assessment", "attack_path_analysis"],
            )

    def test_06_real_scanner_execution_with_selected_modules_and_missing_dependencies(self):
        """Run the real VulnScanner against a local HTTP fixture using OTHERS and Category selections."""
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
                # Choose [8] OTHERS -> select [1,2,7,8,9] (Forms, Business Logic, Dependency, Attack-Path, Historical) -> confirm -> finish -> exit
                inputs = iter([
                    target_url,
                    "y",
                    "8",
                    "1,2,7,8,9",
                    "y",
                    "3",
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
                self.assertIn("[2] ALL", narrow_rendered)
                self.assertIn("[8] OTHERS", narrow_rendered)
                self.assertIn("[1] Form Security Testing", narrow_rendered)
                self.assertIn("[9] Historical Comparison", narrow_rendered)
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


if __name__ == "__main__":
    unittest.main()
