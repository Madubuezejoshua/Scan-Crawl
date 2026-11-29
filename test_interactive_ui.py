"""Automated tests for SCAN CRAWL Task 4 interactive terminal experience.

Covers:
- One-command startup (no URL argument opens interactive app)
- Main interface rendering, status indicators, ANSI/NO_COLOR & narrow Termux widths
- Strict URL validation (no silent target alteration) & retry loop
- Authorization confirmation gate (decline cancels; y/yes starts scan automatically)
- Real progress callbacks, accurate percentages (never 100% on partial/interrupted)
- Scanner exceptions (DNS, TLS, Connection, Timeout, unexpected with redaction)
- Keyboard interruption & partial scan report preservation
- Report generation success (exact absolute paths) & failure / permission errors
- Post-scan menu ([1] View report location, [2] Run another scan, [3] Exit)
- Consecutive scans preserving prior report directories without overwriting
- End-to-end integration against a local HTTP fixture with the real VulnScanner
"""

from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
import socket
import ssl
import tempfile
import threading
import unittest
from unittest.mock import patch

import requests

from findings import Confidence, FindingCategory, Severity, create_finding
import interactive_ui
from scanner import VulnScanner
from scope import ScopePolicy, ScopeViolation
import start


class FakeTTY(io.StringIO):
    def __init__(self, encoding: str = "utf-8"):
        super().__init__()
        self._encoding = encoding

    @property
    def encoding(self) -> str:
        return self._encoding

    def isatty(self) -> bool:
        return True


def _sample_finding(severity: Severity = Severity.HIGH, title: str = "Missing HSTS"):
    return create_finding(
        title=title,
        description="Synthetic finding for UI test.",
        category=FindingCategory.CONFIGURATION,
        severity=severity,
        confidence=Confidence.HIGH,
        cwe="CWE-319",
        affected_url="https://example.test/",
        http_method="GET",
        evidence={"header": "Strict-Transport-Security"},
        expected_behavior="HSTS header present.",
        observed_behavior="Header missing.",
        potential_impact="Downgrade exposure.",
        remediation="Add Strict-Transport-Security.",
    )


class InteractiveUrlValidationAndPathsTests(unittest.TestCase):
    def test_strict_url_validation_rejects_invalid_inputs_without_silent_mutation(self):
        invalid_cases = [
            "",
            "   ",
            "example.com",
            "not a url",
            "https://exa mple.com",
            "ftp://example.com",
            "javascript:alert(1)",
            "https://",
            "https://user:pass@example.com",
            "https://example.com:99999",
            "https://example..com",
            "https://bad_host!.example.com",
            "http://127.0.0.1/",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/",
        ]
        for raw in invalid_cases:
            with self.subTest(raw=raw):
                with self.assertRaises((ValueError, ScopeViolation)):
                    interactive_ui.validate_interactive_url(raw)

        # Valid URLs pass unchanged
        self.assertEqual(
            interactive_ui.validate_interactive_url("https://example.com"),
            "https://example.com",
        )
        self.assertEqual(
            interactive_ui.validate_interactive_url("http://93.184.216.34:8080/app"),
            "http://93.184.216.34:8080/app",
        )
        # Private RFC1918 allowed only when allow_private=True
        self.assertEqual(
            interactive_ui.validate_interactive_url("http://10.0.0.5/", allow_private=True),
            "http://10.0.0.5/",
        )
        # Loopback still strictly rejected even with allow_private=True
        with self.assertRaises(ScopeViolation):
            interactive_ui.validate_interactive_url("http://127.0.0.1/", allow_private=True)

    def test_allocate_scan_report_dir_creates_unique_non_overwriting_directories(self):
        with tempfile.TemporaryDirectory() as tmp:
            spaced_base = os.path.join(tmp, "Scan Crawl Reports Dir")
            fixed_now = datetime(2026, 11, 29, 12, 0, 0)
            dir1 = interactive_ui.allocate_scan_report_dir(spaced_base, now=fixed_now)
            dir2 = interactive_ui.allocate_scan_report_dir(spaced_base, now=fixed_now)
            dir3 = interactive_ui.allocate_scan_report_dir(spaced_base, now=fixed_now)

            self.assertNotEqual(dir1, dir2)
            self.assertNotEqual(dir2, dir3)
            self.assertTrue(os.path.isabs(dir1))
            self.assertTrue(os.path.isdir(dir1))
            self.assertTrue(dir1.endswith(os.path.join("Scan Crawl Reports Dir", "scan_2026-11-29_001")))
            self.assertTrue(dir2.endswith("scan_2026-11-29_002"))
            self.assertTrue(dir3.endswith("scan_2026-11-29_003"))


class InteractiveWorkflowMockedScannerTests(unittest.TestCase):
    def test_startup_without_url_opens_interactive_interface_and_exits_cleanly(self):
        out = io.StringIO()
        inputs = iter(["exit"])
        with patch.object(start.sys, "stdout", out), patch(
            "builtins.input", side_effect=lambda prompt="": next(inputs)
        ), patch("start.shutil.which", return_value=None):
            rc = start.main(["--no-banner"])
        self.assertEqual(rc, 0)
        rendered = out.getvalue()
        self.assertIn("SCAN CRAWL", rendered)
        self.assertIn("[ SYSTEM STATUS ]", rendered)
        self.assertIn("ENTER TARGET URL", rendered)

    def test_main_interface_adapts_to_narrow_termux_width_and_no_color(self):
        out = FakeTTY(encoding="ascii")
        app = interactive_ui.InteractiveScanCrawlApp(
            input_fn=lambda _p: "exit",
            output_stream=out,
            settings={"no_banner": True},
        )
        with patch("interactive_ui.get_terminal_columns", return_value=44), patch.dict(
            os.environ, {"NO_COLOR": "1"}, clear=False
        ):
            rc = app.run()
        self.assertEqual(rc, 0)
        rendered = out.getvalue()
        self.assertNotIn("\033[", rendered)
        self.assertIn("SCAN CRAWL", rendered)
        self.assertIn("[ SYSTEM STATUS ]", rendered)
        # No horizontal rule line should exceed 42 chars on a 44-column screen
        for line in rendered.splitlines():
            if line and set(line) <= {"=", "-"}:
                self.assertLessEqual(len(line), 42)

    def test_invalid_url_retry_and_declined_authorization_prevent_scanning(self):
        out = io.StringIO()
        scan_calls = []

        class ShouldNotRunScanner:
            def __init__(self, target_url, **kwargs):
                scan_calls.append(target_url)

            def execute_full_scan(self):
                raise AssertionError("Scanner must not execute when authorization is declined")

        # 1) invalid URL without scheme -> 2) blocked loopback -> 3) valid URL -> 4) decline auth -> 5) exit
        answers = iter(["example.com", "http://127.0.0.1", "https://example.test", "n", "exit"])
        app = interactive_ui.InteractiveScanCrawlApp(
            input_fn=lambda _p: next(answers),
            output_stream=out,
            scanner_factory=ShouldNotRunScanner,
            settings={"no_banner": True},
        )
        rc = app.run()
        self.assertEqual(rc, 0)
        self.assertEqual(scan_calls, [])
        rendered = out.getvalue()
        self.assertIn("include http:// or https://", rendered)
        self.assertIn("Authorization not confirmed", rendered)

    def test_automatic_scan_progress_completion_paths_and_consecutive_scans_preserve_reports(self):
        out = FakeTTY()
        captured_progress = []
        created_scanners = []

        class MockCompletedScanner:
            def __init__(self, target_url, **kwargs):
                self.target_url = target_url
                self.report_target = target_url
                self.output_dir = kwargs["output_dir"]
                self.report_formats = kwargs["report_formats"]
                self.progress_callback = kwargs.get("progress_callback")
                self.http_request_count = 0
                self.structured_findings = []
                self.generated_report_paths = {}
                self.report_write_failures = {}
                self.last_summary = None
                self.scan_status = "idle"
                self._aborted_reason = None
                self._crawl_result = None
                created_scanners.append(self)

            def execute_full_scan(self):
                stages = [
                    {"key": "validate_target", "label": "Validating target scope and DNS", "enabled": True, "status": "completed"},
                    {"key": "headers", "label": "Checking HTTP security headers and cookies", "enabled": True, "status": "running"},
                    {"key": "reports", "label": "Generating assessment reports", "enabled": True, "status": "pending"},
                ]
                self.http_request_count = 3
                snap1 = {
                    "target": self.report_target,
                    "status": "scanning",
                    "percent": 33,
                    "completed_stages": 1,
                    "total_stages": 3,
                    "current_stage_key": "headers",
                    "current_stage_label": "Checking HTTP security headers and cookies",
                    "stages": stages,
                    "elapsed_seconds": 1.2,
                    "requests_completed": 3,
                    "max_requests": 40,
                    "pages_discovered": 2,
                    "findings_count": 1,
                    "aborted_reason": None,
                }
                captured_progress.append(snap1)
                if self.progress_callback:
                    self.progress_callback(snap1)

                self.structured_findings = [
                    _sample_finding(Severity.HIGH, "Missing HSTS"),
                    _sample_finding(Severity.MEDIUM, "Missing CSP"),
                ]
                os.makedirs(self.output_dir, exist_ok=True)
                for fmt in self.report_formats:
                    path = os.path.abspath(os.path.join(self.output_dir, f"report_test.{fmt}"))
                    with open(path, "w", encoding="utf-8") as fh:
                        fh.write(f"report for {self.target_url} ({fmt})\n")
                    self.generated_report_paths[fmt] = path

                self.last_summary = {
                    "severity_counts": {
                        "Critical": 0,
                        "High": 1,
                        "Medium": 1,
                        "Low": 0,
                        "Informational": 0,
                    }
                }
                self.scan_status = "completed"
                done_stages = [dict(s, status="completed") for s in stages]
                snap2 = {
                    "target": self.report_target,
                    "status": "completed",
                    "percent": 100,
                    "completed_stages": 3,
                    "total_stages": 3,
                    "current_stage_key": "reports",
                    "current_stage_label": "Generating assessment reports",
                    "stages": done_stages,
                    "elapsed_seconds": 2.5,
                    "requests_completed": 5,
                    "max_requests": 40,
                    "pages_discovered": 2,
                    "findings_count": 2,
                    "aborted_reason": None,
                }
                captured_progress.append(snap2)
                if self.progress_callback:
                    self.progress_callback(snap2)

        opened_dirs = []
        with tempfile.TemporaryDirectory() as tmp:
            # Scan 1 -> menu [1] -> view location [1] -> decline auto-open (n) -> run another [2] -> Scan 2 -> menu [1] -> exit [3]
            answers = iter([
                "https://first.example",
                "y",
                "1",
                "1",
                "n",
                "2",
                "https://second.example",
                "y",
                "1",
                "3",
            ])
            app = interactive_ui.InteractiveScanCrawlApp(
                base_reports_dir=os.path.join(tmp, "My Reports"),
                input_fn=lambda _p: next(answers),
                output_stream=out,
                scanner_factory=MockCompletedScanner,
                open_dir_fn=lambda d: (opened_dirs.append(d) or (True, f"Opened {d}")),
                settings={"no_banner": True},
            )
            with patch("interactive_ui.can_open_directory_interactively", return_value=True):
                rc = app.run()

            self.assertEqual(rc, 0)
            self.assertEqual(len(created_scanners), 2)
            self.assertEqual(opened_dirs, [])  # Never auto-opens when user answers 'n'

            dir1 = created_scanners[0].output_dir
            dir2 = created_scanners[1].output_dir
            self.assertNotEqual(dir1, dir2)
            self.assertTrue(os.path.isabs(dir1))
            self.assertTrue(os.path.isabs(dir2))
            # Earlier scan reports remain completely intact
            with open(os.path.join(dir1, "report_test.txt"), "r", encoding="utf-8") as fh:
                self.assertIn("https://first.example", fh.read())
            with open(os.path.join(dir2, "report_test.txt"), "r", encoding="utf-8") as fh:
                self.assertIn("https://second.example", fh.read())

            rendered = out.getvalue()
            self.assertIn("SCAN COMPLETED", rendered)
            self.assertIn("Progress: 100%", rendered)
            self.assertIn("All reports have been saved successfully.", rendered)
            self.assertIn(dir1, rendered)
            self.assertIn(dir2, rendered)
            self.assertIn(os.path.join(dir1, "report_test.sarif"), rendered)
            self.assertIn(os.path.join(dir2, "report_test.md"), rendered)

    def test_keyboard_interrupt_never_reports_100_and_preserves_partial_reports(self):
        out = io.StringIO()

        class InterruptingScanner:
            def __init__(self, target_url, **kwargs):
                self.report_target = target_url
                self.output_dir = kwargs["output_dir"]
                self.progress_callback = kwargs.get("progress_callback")
                self.http_request_count = 4
                self.structured_findings = [_sample_finding(Severity.MEDIUM, "Partial Finding")]
                self.generated_report_paths = {}
                self.report_write_failures = {}
                self.last_summary = None
                self.scan_status = "interrupted"
                self._aborted_reason = "Scan interrupted by user (KeyboardInterrupt)."
                self._crawl_result = None

            def execute_full_scan(self):
                if self.progress_callback:
                    self.progress_callback(
                        {
                            "target": self.report_target,
                            "status": "interrupted",
                            "percent": 42,
                            "completed_stages": 5,
                            "total_stages": 12,
                            "current_stage_key": "headers",
                            "current_stage_label": "Checking HTTP security headers and cookies",
                            "stages": [],
                            "elapsed_seconds": 4.0,
                            "requests_completed": 4,
                            "max_requests": 40,
                            "pages_discovered": 1,
                            "findings_count": 1,
                            "aborted_reason": self._aborted_reason,
                        }
                    )
                partial_path = os.path.abspath(os.path.join(self.output_dir, "report_partial.json"))
                with open(partial_path, "w", encoding="utf-8") as fh:
                    fh.write('{"partial": true}\n')
                self.generated_report_paths["json"] = partial_path
                raise KeyboardInterrupt()

        with tempfile.TemporaryDirectory() as tmp:
            answers = iter(["https://example.test", "y", "1", "3"])
            app = interactive_ui.InteractiveScanCrawlApp(
                base_reports_dir=tmp,
                input_fn=lambda _p: next(answers),
                output_stream=out,
                scanner_factory=InterruptingScanner,
                settings={"no_banner": True},
            )
            rc = app.run()

            self.assertEqual(rc, 0)
            rendered = out.getvalue()
            self.assertIn("SCAN INTERRUPTED (PARTIAL)", rendered)
            self.assertIn("Progress: 42%", rendered)
            self.assertNotIn("Progress: 100%", rendered)
            self.assertNotIn("SCAN COMPLETED", rendered)
            self.assertIn("PARTIAL REPORTS GENERATED", rendered)
            self.assertIn("report_partial.json", rendered)

    def test_report_generation_failure_and_permission_error_surface_cleanly(self):
        out = io.StringIO()

        class FailingReportScanner:
            def __init__(self, target_url, **kwargs):
                self.report_target = target_url
                self.output_dir = kwargs["output_dir"]
                self.progress_callback = kwargs.get("progress_callback")
                self.http_request_count = 2
                self.structured_findings = [_sample_finding(Severity.LOW, "Minor Header")]
                self.generated_report_paths = {}
                self.report_write_failures = {
                    "sarif": "Permission denied writing SARIF",
                    "md": "Read-only filesystem",
                }
                self.last_summary = None
                self.scan_status = "partial"
                self._aborted_reason = None
                self._crawl_result = None

            def execute_full_scan(self):
                txt_path = os.path.abspath(os.path.join(self.output_dir, "report_ok.txt"))
                with open(txt_path, "w", encoding="utf-8") as fh:
                    fh.write("ok\n")
                self.generated_report_paths["txt"] = txt_path
                if self.progress_callback:
                    self.progress_callback(
                        {
                            "target": self.report_target,
                            "status": "partial",
                            "percent": 91,
                            "completed_stages": 11,
                            "total_stages": 12,
                            "current_stage_key": "reports",
                            "current_stage_label": "Generating assessment reports",
                            "stages": [],
                            "elapsed_seconds": 1.0,
                            "requests_completed": 2,
                            "max_requests": 40,
                            "pages_discovered": 1,
                            "findings_count": 1,
                            "aborted_reason": None,
                        }
                    )
                raise PermissionError("Permission denied writing SARIF")

        with tempfile.TemporaryDirectory() as tmp:
            answers = iter(["https://example.test", "y", "1", "3"])
            app = interactive_ui.InteractiveScanCrawlApp(
                base_reports_dir=tmp,
                input_fn=lambda _p: next(answers),
                output_stream=out,
                scanner_factory=FailingReportScanner,
                settings={"no_banner": True},
            )
            rc = app.run()

            self.assertEqual(rc, 0)
            rendered = out.getvalue()
            self.assertNotIn("SCAN COMPLETED", rendered)
            self.assertNotIn("Progress: 100%", rendered)
            self.assertIn("report_ok.txt", rendered)
            self.assertIn("REPORT GENERATION FAILURES", rendered)
            self.assertIn("SARIF", rendered)
            self.assertIn("Markdown", rendered)
            # Formats that failed must NOT have fabricated paths
            self.assertNotIn("report_ok.sarif", rendered)

    def test_error_classification_redacts_secrets_across_dns_tls_network_timeout(self):
        cases = [
            (socket.gaierror(-2, "Name or service not known"), "DNS Resolution Failed"),
            (ssl.SSLError("CERTIFICATE_VERIFY_FAILED"), "TLS Verification Failed"),
            (requests.exceptions.SSLError("TLS failed"), "TLS Verification Failed"),
            (requests.exceptions.ConnectionError("Connection refused"), "Target Unavailable"),
            (requests.exceptions.ReadTimeout("timed out"), "Connection Timed Out"),
            (TimeoutError("Maximum scan execution time exceeded."), "Scan Timed Out"),
            (PermissionError("denied"), "Insufficient Filesystem Permissions"),
        ]
        for exc, expected_title in cases:
            with self.subTest(exc=type(exc).__name__):
                title, _msg = interactive_ui.describe_scan_error(exc)
                self.assertIn(expected_title, title)

        # Ensure sensitive tokens in unexpected errors are redacted before display
        _title, msg = interactive_ui.describe_scan_error(
            RuntimeError(
                "Failed fetching https://admin:topsecret@example.test/api?key=leak123 "
                "with Authorization: Bearer super_secret_tok"
            )
        )
        self.assertNotIn("topsecret", msg)
        self.assertNotIn("leak123", msg)
        self.assertNotIn("super_secret_tok", msg)


class InteractiveRealScannerIntegrationTests(unittest.TestCase):
    def test_end_to_end_real_vulnscanner_progress_and_exact_reports(self):
        class LocalFixtureHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/":
                    body = (
                        b"<html><head><title>Fixture</title></head>"
                        b"<body><a href='/about'>About</a><h1>Interactive Fixture</h1></body></html>"
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/about":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html><body><p>About page</p></body></html>")
                else:
                    self.send_response(404)
                    self.end_headers()

            def do_OPTIONS(self):
                self.send_response(204)
                self.send_header("Allow", "GET, OPTIONS")
                self.end_headers()

            def log_message(self, *_args):
                pass

        server = HTTPServer(("127.0.0.1", 0), LocalFixtureHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            progress_events = []
            out = io.StringIO()
            with tempfile.TemporaryDirectory() as tmp:
                base_reports = os.path.join(tmp, "Interactive Reports Space")
                target_url = f"http://example.test:{server.server_port}/"
                answers = iter([target_url, "yes", "1", "3"])

                app = interactive_ui.InteractiveScanCrawlApp(
                    base_reports_dir=base_reports,
                    input_fn=lambda _p: next(answers),
                    output_stream=out,
                    settings={
                        "no_banner": True,
                        "profile": "quick",
                        "max_depth": 1,
                        "max_pages": 3,
                        "max_requests": 20,
                        "enable_js_analysis": False,
                        "enable_api_discovery": False,
                    },
                )
                original_render = app.render_live_progress

                def spy_progress(snapshot, *, force=False):
                    progress_events.append(dict(snapshot))
                    original_render(snapshot, force=force)

                app.render_live_progress = spy_progress  # type: ignore[method-assign]

                with patch.object(
                    VulnScanner, "resolve_target", return_value={"127.0.0.1"}
                ), patch.object(ScopePolicy, "_validate_single_ip", return_value=None):
                    rc = app.run()

                self.assertEqual(rc, 0)
                # Real progress callbacks fired with monotonically non-decreasing percentages ending at 100%
                self.assertGreaterEqual(len(progress_events), 5)
                percentages = [ev["percent"] for ev in progress_events]
                self.assertEqual(percentages, sorted(percentages))
                self.assertEqual(progress_events[-1]["status"], "completed")
                self.assertEqual(progress_events[-1]["percent"], 100)
                self.assertGreater(progress_events[-1]["requests_completed"], 0)
                self.assertGreaterEqual(progress_events[-1]["pages_discovered"], 1)

                # Verify exact generated files exist on disk inside scan_YYYY-MM-DD_001
                scan_subdirs = [
                    os.path.join(base_reports, name)
                    for name in os.listdir(base_reports)
                    if name.startswith("scan_")
                ]
                self.assertEqual(len(scan_subdirs), 1)
                scan_dir = os.path.abspath(scan_subdirs[0])
                rendered = out.getvalue()
                self.assertIn("SCAN COMPLETED", rendered)
                self.assertIn("Progress: 100%", rendered)
                self.assertIn(scan_dir, rendered)

                for ext in ("txt", "json", "sarif", "md"):
                    expected_file = os.path.join(
                        scan_dir, f"report_example_test_{server.server_port}.{ext}"
                    )
                    self.assertTrue(os.path.isfile(expected_file), f"Missing {expected_file}")
                    self.assertIn(expected_file, rendered)

                with open(
                    os.path.join(scan_dir, f"report_example_test_{server.server_port}.json"),
                    "r",
                    encoding="utf-8",
                ) as fh:
                    report_data = json.load(fh)
                self.assertEqual(report_data["target"], target_url)
        finally:
            server.shutdown()
            server.server_close()

    def test_unreachable_target_never_reports_completed_and_surfaces_network_error(self):
        probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe_sock.bind(("127.0.0.1", 0))
        closed_port = probe_sock.getsockname()[1]
        probe_sock.close()

        out = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            target_url = f"http://example.test:{closed_port}/"
            answers = iter([target_url, "y", "1", "3"])
            app = interactive_ui.InteractiveScanCrawlApp(
                base_reports_dir=tmp,
                input_fn=lambda _p: next(answers),
                output_stream=out,
                settings={
                    "no_banner": True,
                    "profile": "quick",
                    "max_requests": 10,
                    "enable_js_analysis": False,
                    "enable_api_discovery": False,
                },
            )
            with patch.object(
                VulnScanner, "resolve_target", return_value={"127.0.0.1"}
            ), patch.object(ScopePolicy, "_validate_single_ip", return_value=None):
                rc = app.run()

            self.assertEqual(rc, 0)
            rendered = out.getvalue()
            self.assertIn("SCAN FAILED", rendered)
            self.assertIn("Target Unavailable / Network Error", rendered)
            self.assertNotIn("SCAN COMPLETED", rendered)
            self.assertNotIn("Progress: 100%", rendered)

    def test_large_banner_renders_before_url_input_and_persists_across_tty_screens(self):
        import subprocess

        # 1) With toilet + lolcat installed: renders colourful gradient banner before URL prompt and caches it
        out = FakeTTY()
        results = [
            subprocess.CompletedProcess(
                ["toilet", "-f", "big", "SCAN CRAWL"],
                0,
                stdout="BIG TOILET SCAN CRAWL\n",
                stderr="",
            ),
            subprocess.CompletedProcess(
                ["lolcat", "-f"],
                0,
                stdout="\033[38;5;196mBIG TOILET SCAN CRAWL\033[0m\n",
                stderr="",
            ),
        ]
        app = interactive_ui.InteractiveScanCrawlApp(
            input_fn=lambda _p: "exit",
            output_stream=out,
            settings={},
        )
        with patch(
            "start.shutil.which",
            side_effect=lambda cmd: cmd if cmd in ("toilet", "lolcat") else None,
        ), patch("start.subprocess.run", side_effect=results) as run_mock, patch(
            "interactive_ui.get_terminal_columns", return_value=80
        ), patch("start.get_terminal_columns", return_value=80), patch(
            "interactive_ui.supports_ansi_color", return_value=True
        ), patch("start.supports_ansi_color", return_value=True):
            app.render_home_screen()
            # Live TTY progress and completion screens reuse the cached large banner
            app.render_live_progress(
                {
                    "target": "https://example.test/",
                    "status": "scanning",
                    "percent": 40,
                    "completed_stages": 2,
                    "total_stages": 5,
                    "current_stage_key": "headers",
                    "current_stage_label": "Checking HTTP security headers and cookies",
                    "stages": [
                        {"key": "headers", "label": "Checking HTTP security headers and cookies", "enabled": True, "status": "running"}
                    ],
                    "elapsed_seconds": 1.0,
                    "requests_completed": 2,
                    "max_requests": 40,
                    "pages_discovered": 1,
                    "findings_count": 0,
                },
                force=True,
            )
            app.render_completion_screen(
                {
                    "target": "https://example.test/",
                    "status": "completed",
                    "percent": 100,
                    "severity_counts": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0},
                    "generated_reports": {},
                    "report_failures": {},
                    "report_dir": None,
                    "requests_completed": 2,
                    "pages_discovered": 1,
                    "elapsed_seconds": 1.0,
                }
            )

        rendered = out.getvalue()
        # Banner must appear BEFORE ENTER TARGET URL and across progress & completion screens
        self.assertIn("\033[38;5;196mBIG TOILET SCAN CRAWL\033[0m", rendered)
        self.assertLess(rendered.index("BIG TOILET SCAN CRAWL"), rendered.index("ENTER TARGET URL"))
        self.assertEqual(rendered.count("BIG TOILET SCAN CRAWL"), 3)
        # Cached: toilet + lolcat only executed once across all 3 screens
        self.assertEqual(run_mock.call_count, 2)

        # 2) Without external utilities on a 44-col Termux screen: renders large stacked Python ASCII banner
        mobile_out = FakeTTY()
        mobile_app = interactive_ui.InteractiveScanCrawlApp(
            input_fn=lambda _p: "exit",
            output_stream=mobile_out,
            settings={},
        )
        with patch("start.shutil.which", return_value=None), patch(
            "interactive_ui.get_terminal_columns", return_value=44
        ), patch("start.get_terminal_columns", return_value=44), patch.dict(
            os.environ, {"NO_COLOR": "1"}, clear=False
        ):
            rc = mobile_app.run()
        self.assertEqual(rc, 0)
        mobile_rendered = mobile_out.getvalue()
        self.assertIn("#####", mobile_rendered)
        self.assertLess(mobile_rendered.index("#####"), mobile_rendered.index("ENTER TARGET URL"))
        self.assertNotIn("=== SCAN CRAWL ===", mobile_rendered)

    def test_interactive_commands_findings_viewer_and_scanner_close(self):
        out = io.StringIO()
        captured_kwargs = []
        close_calls = []

        class InspectableScanner:
            def __init__(self, target_url, **kwargs):
                captured_kwargs.append((target_url, dict(kwargs)))
                self.report_target = target_url
                self.output_dir = kwargs["output_dir"]
                self.http_request_count = 2
                self.structured_findings = [
                    _sample_finding(Severity.HIGH, "Missing HSTS"),
                    _sample_finding(Severity.MEDIUM, "Missing CSP"),
                ]
                self.generated_report_paths = {}
                self.report_write_failures = {}
                self.last_summary = {
                    "severity_counts": {
                        "Critical": 0,
                        "High": 1,
                        "Medium": 1,
                        "Low": 0,
                        "Informational": 0,
                    }
                }
                self.scan_status = "completed"
                self._aborted_reason = None
                self._crawl_result = None

            def execute_full_scan(self):
                os.makedirs(self.output_dir, exist_ok=True)
                txt_path = os.path.abspath(os.path.join(self.output_dir, "report.txt"))
                with open(txt_path, "w", encoding="utf-8") as fh:
                    fh.write("ok\n")
                self.generated_report_paths["txt"] = txt_path

            def close(self):
                close_calls.append(True)

        with tempfile.TemporaryDirectory() as tmp:
            answers = iter(
                [
                    "help",
                    "env",
                    "reports",
                    "profile unknown_mode",
                    "profile quick",
                    "https://example.test/",
                    "y",
                    "1",  # [1] EVERYTHING mode
                    "4",  # [4] View findings details
                    "3",  # [3] Exit
                ]
            )
            app = interactive_ui.InteractiveScanCrawlApp(
                base_reports_dir=tmp,
                input_fn=lambda _p: next(answers),
                output_stream=out,
                scanner_factory=InspectableScanner,
                settings={"no_banner": True},
            )
            rc = app.run()

        self.assertEqual(rc, 0)
        self.assertEqual(len(captured_kwargs), 1)
        self.assertEqual(captured_kwargs[0][1]["profile"], "quick")
        self.assertEqual(len(close_calls), 1)
        rendered = out.getvalue()
        self.assertIn("[ INTERACTIVE COMMANDS ]", rendered)
        self.assertIn("SCAN CRAWL — Environment Readiness Check", rendered)
        self.assertIn("[ RECENT SCAN REPORTS ]", rendered)
        self.assertIn("Unknown profile 'unknown_mode'", rendered)
        self.assertIn("Active scan profile switched to 'quick'", rendered)
        self.assertIn("Top Findings Preview:", rendered)
        self.assertIn("[ FINDINGS SUMMARY ]", rendered)
        self.assertIn("[HIGH] Missing HSTS (CWE-319)", rendered)
        self.assertIn("Fix: Add Strict-Transport-Security.", rendered)


if __name__ == "__main__":
    unittest.main()
