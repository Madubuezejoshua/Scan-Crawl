import io
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from findings import Confidence, FindingCategory, Severity, create_finding
import start


class TerminalBuffer(io.StringIO):
    def isatty(self):
        return True


class StartupBannerTests(unittest.TestCase):
    def test_missing_optional_commands_uses_red_ascii_fallback(self):
        output = TerminalBuffer()
        with patch("start.shutil.which", return_value=None), patch.object(
            start.sys,
            "stdout",
            output,
        ):
            start.display_startup_banner()

        rendered = output.getvalue()
        self.assertIn("\033[31m", rendered)
        self.assertIn("\033[39m", rendered)
        self.assertIn("Authorized Website Security Scanner", rendered)
        self.assertIn("=", rendered)
        self.assertNotIn("\033[41m", rendered)

    def test_available_commands_render_big_banner_through_lolcat(self):
        output = TerminalBuffer()
        results = [
            subprocess.CompletedProcess(
                ["toilet", "-f", "big", "SCAN CRAWL"],
                0,
                stdout="TOILET ART\n",
                stderr="",
            ),
            subprocess.CompletedProcess(
                ["lolcat"],
                0,
                stdout="\033[38;5;160mTOILET ART\033[0m\n",
                stderr="",
            ),
        ]
        with patch(
            "start.shutil.which",
            side_effect=lambda command: command,
        ), patch("start.subprocess.run", side_effect=results) as run, patch.object(
            start.sys,
            "stdout",
            output,
        ):
            start.display_startup_banner()

        self.assertEqual(run.call_args_list[0].args[0], ["toilet", "-f", "big", "SCAN CRAWL"])
        self.assertEqual(run.call_args_list[1].args[0], ["lolcat"])
        self.assertEqual(run.call_args_list[1].kwargs["input"], "TOILET ART\n")
        rendered = output.getvalue()
        self.assertIn("\033[31mTOILET ART\033[39m", rendered)
        self.assertNotIn("\033[38;5;160m", rendered)

    def test_banner_is_printed_once_before_the_url_prompt(self):
        output = TerminalBuffer()
        error_output = io.StringIO()
        prompt_output = []

        def capture_prompt(prompt):
            prompt_output.append((prompt, output.getvalue()))
            return "example.test"

        with patch.object(start.sys, "argv", ["start.py"]), patch.object(
            start.sys,
            "stdout",
            output,
        ), patch.object(start.sys, "stderr", error_output), patch(
            "start.shutil.which",
            return_value=None,
        ), patch("builtins.input", side_effect=capture_prompt):
            with self.assertRaises(SystemExit):
                start.main()

        self.assertIn("Enter the URL to scan", prompt_output[0][0])
        self.assertIn("Authorized Website Security Scanner", prompt_output[0][1])
        self.assertEqual(output.getvalue().count("Authorized Website Security Scanner"), 1)

    def test_normalize_url_rejects_empty_userinfo_and_unsupported_schemes(self):
        for bad_url in ("https://@example.test", "ftp://example.test", "   "):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(ValueError):
                    start.normalize_url(bad_url)

    def test_parse_report_formats_and_ci_fail_on_exit_codes(self):
        self.assertEqual(start.parse_report_formats("all"), ("txt", "json", "sarif", "md"))
        self.assertEqual(start.parse_report_formats("json, sarif, json"), ("json", "sarif"))
        with self.assertRaises(ValueError):
            start.parse_report_formats("xml")

        low_finding = create_finding(
            title="Synthetic low",
            description="Low test finding.",
            category=FindingCategory.CONFIGURATION,
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            cwe=None,
            affected_url="https://example.test/",
            http_method="GET",
            evidence={"item": "val"},
            expected_behavior="Expected.",
            observed_behavior="Observed.",
            potential_impact="Low.",
            remediation="Fix.",
        )

        class FakeScanner:
            def __init__(self, *_args, **kwargs):
                self.kwargs = kwargs
                self.structured_findings = [low_finding]

            def execute_full_scan(self):
                pass

        with tempfile.TemporaryDirectory() as out_dir, patch(
            "scanner.VulnScanner", FakeScanner
        ), patch.object(start.sys, "stdout", io.StringIO()), patch.object(
            start.sys, "stderr", io.StringIO()
        ):
            exit_pass = start.main(
                [
                    "https://example.test",
                    "--authorized",
                    "--no-banner",
                    "--output-dir",
                    out_dir,
                    "--format",
                    "sarif,md",
                    "--fail-on",
                    "medium",
                ]
            )
            exit_fail = start.main(
                [
                    "https://example.test",
                    "--authorized",
                    "--no-banner",
                    "--fail-on",
                    "low",
                ]
            )
            exit_bad_url = start.main(
                [
                    "ftp://example.test",
                    "--authorized",
                    "--no-banner",
                ]
            )

        self.assertEqual(exit_pass, 0)
        self.assertEqual(exit_fail, 2)
        self.assertEqual(exit_bad_url, 1)

    def test_task2_cli_flags_forward_crawl_js_and_api_options(self):
        captured = []

        class FakeScanner:
            def __init__(self, target_url, **kwargs):
                captured.append((target_url, kwargs))
                self.structured_findings = []

            def execute_full_scan(self):
                pass

        with patch("scanner.VulnScanner", FakeScanner), patch.object(
            start.sys, "stdout", io.StringIO()
        ), patch.object(start.sys, "stderr", io.StringIO()):
            rc = start.main(
                [
                    "https://example.test",
                    "--authorized",
                    "--no-banner",
                    "--max-requests",
                    "80",
                    "--max-depth",
                    "3",
                    "--max-pages",
                    "12",
                    "--no-js-analysis",
                    "--no-api-discovery",
                ]
            )
            rc_no_crawl = start.main(
                [
                    "https://example.test",
                    "--authorized",
                    "--no-banner",
                    "--no-crawl",
                ]
            )
            rc_invalid = start.main(
                [
                    "https://example.test",
                    "--authorized",
                    "--no-banner",
                    "--max-depth",
                    "99",
                ]
            )

        self.assertEqual(rc, 0)
        self.assertEqual(rc_no_crawl, 0)
        self.assertEqual(rc_invalid, 1)
        self.assertEqual(len(captured), 2)
        first_kwargs = captured[0][1]
        self.assertTrue(first_kwargs["enable_crawl"])
        self.assertEqual(first_kwargs["max_requests"], 80)
        self.assertEqual(first_kwargs["crawl_max_depth"], 3)
        self.assertEqual(first_kwargs["crawl_max_pages"], 12)
        self.assertFalse(first_kwargs["enable_js_analysis"])
        self.assertFalse(first_kwargs["enable_api_discovery"])
        self.assertFalse(captured[1][1]["enable_crawl"])

    def test_invalid_port_keyboard_interrupt_and_report_write_failure_exit_one(self):
        class InterruptScanner:
            def __init__(self, *_args, **_kwargs):
                self.structured_findings = []

            def execute_full_scan(self):
                raise KeyboardInterrupt()

        class PermissionFailScanner:
            def __init__(self, *_args, **_kwargs):
                self.structured_findings = []

            def execute_full_scan(self):
                raise PermissionError("read-only output directory")

        with patch.object(start.sys, "stdout", io.StringIO()), patch.object(
            start.sys, "stderr", io.StringIO()
        ):
            bad_port_rc = start.main(
                ["https://example.test:99999", "--authorized", "--no-banner"]
            )
            with patch("scanner.VulnScanner", InterruptScanner):
                interrupt_rc = start.main(
                    ["https://example.test", "--authorized", "--no-banner"]
                )
            with patch("scanner.VulnScanner", PermissionFailScanner):
                perm_rc = start.main(
                    ["https://example.test", "--authorized", "--no-banner"]
                )

        self.assertEqual(bad_port_rc, 1)
        self.assertEqual(interrupt_rc, 1)
        self.assertEqual(perm_rc, 1)


if __name__ == "__main__":
    unittest.main()
