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
    def test_missing_optional_commands_uses_bold_gradient_ascii_fallback(self):
        output = TerminalBuffer()
        with patch.dict(
            "os.environ",
            {"NO_COLOR": "", "TERM": "xterm-256color"},
        ), patch("start.shutil.which", return_value=None), patch(
            "start.get_terminal_columns", return_value=80
        ), patch.object(
            start.sys,
            "stdout",
            output,
        ):
            start.display_startup_banner()

        rendered = output.getvalue()
        self.assertIn("\033[1;31m", rendered)
        self.assertIn("\033[0m", rendered)
        self.assertIn("#####", rendered)
        self.assertIn("Authorized Website Security Scanner", rendered)
        self.assertIn("=", rendered)
        self.assertNotIn("\033[41m", rendered)

    def test_available_commands_render_big_banner_through_lolcat_preserving_gradient(self):
        output = TerminalBuffer()
        results = [
            subprocess.CompletedProcess(
                ["toilet", "-f", "big", "SCAN CRAWL"],
                0,
                stdout="##### TOILET ART #####\n",
                stderr="",
            ),
            subprocess.CompletedProcess(
                ["lolcat", "-f"],
                0,
                stdout="\033[38;5;160m##### TOILET ART #####\033[0m\n",
                stderr="",
            ),
        ]
        with patch.dict(
            "os.environ",
            {"NO_COLOR": "", "TERM": "xterm-256color"},
        ), patch(
            "start.shutil.which",
            side_effect=lambda command: command if command in ("toilet", "lolcat") else None,
        ), patch("start.get_terminal_columns", return_value=80), patch(
            "start.subprocess.run", side_effect=results
        ) as run, patch.object(
            start.sys,
            "stdout",
            output,
        ):
            start.display_startup_banner()

        self.assertEqual(run.call_args_list[0].args[0], ["toilet", "-f", "big", "SCAN CRAWL"])
        self.assertEqual(run.call_args_list[1].args[0], ["lolcat", "-f"])
        self.assertEqual(run.call_args_list[1].kwargs["input"], "##### TOILET ART #####\n")
        rendered = output.getvalue()
        self.assertIn("\033[38;5;160m##### TOILET ART #####\033[0m", rendered)

    def test_figlet_fallback_with_lolcat_and_toilet_without_lolcat(self):
        output = TerminalBuffer()
        figlet_results = [
            subprocess.CompletedProcess(
                ["figlet", "-f", "big", "-w", "80", "SCAN CRAWL"],
                0,
                stdout="FIGLET SCAN CRAWL\n",
                stderr="",
            ),
            subprocess.CompletedProcess(
                ["lolcat", "-f"],
                0,
                stdout="\033[38;5;208mFIGLET SCAN CRAWL\033[0m\n",
                stderr="",
            ),
        ]
        with patch.dict(
            "os.environ",
            {"NO_COLOR": "", "TERM": "xterm-256color"},
        ), patch(
            "start.shutil.which",
            side_effect=lambda command: command if command in ("figlet", "lolcat") else None,
        ), patch("start.get_terminal_columns", return_value=80), patch(
            "start.subprocess.run", side_effect=figlet_results
        ), patch.object(start.sys, "stdout", output):
            start.display_startup_banner()

        self.assertIn("\033[38;5;208mFIGLET SCAN CRAWL\033[0m", output.getvalue())

        # toilet without lolcat still uses toilet art + Python bold ANSI gradient
        output2 = TerminalBuffer()
        toilet_only = [
            subprocess.CompletedProcess(
                ["toilet", "-f", "big", "SCAN CRAWL"],
                0,
                stdout="TOILET ONLY ART\n",
                stderr="",
            ),
        ]
        with patch.dict(
            "os.environ",
            {"NO_COLOR": "", "TERM": "xterm-256color"},
        ), patch(
            "start.shutil.which",
            side_effect=lambda command: command if command == "toilet" else None,
        ), patch("start.get_terminal_columns", return_value=80), patch(
            "start.subprocess.run", side_effect=toilet_only
        ), patch.object(start.sys, "stdout", output2):
            start.display_startup_banner()

        rendered2 = output2.getvalue()
        self.assertIn("TOILET ONLY ART", rendered2)
        self.assertIn("\033[1;31m", rendered2)

    def test_banner_is_printed_once_before_the_url_prompt(self):
        output = TerminalBuffer()
        error_output = io.StringIO()
        prompt_output = []

        def capture_prompt(prompt):
            prompt_output.append((prompt, output.getvalue()))
            return "exit"

        with patch.object(start.sys, "argv", ["start.py"]), patch.object(
            start.sys,
            "stdout",
            output,
        ), patch.object(start.sys, "stderr", error_output), patch(
            "start.shutil.which",
            return_value=None,
        ), patch("builtins.input", side_effect=capture_prompt):
            rc = start.main()

        self.assertEqual(rc, 0)
        self.assertIn("Target URL:", prompt_output[0][0])
        self.assertIn("Authorized Website Security Scanner", prompt_output[0][1])
        self.assertEqual(output.getvalue().count("Authorized Website Security Scanner"), 1)

        # Non-interactive CLI mode still requires --authorized explicitly
        non_int_out = io.StringIO()
        non_int_err = io.StringIO()
        with patch.object(start.sys, "stdout", non_int_out), patch.object(
            start.sys, "stderr", non_int_err
        ), patch("builtins.input", return_value="example.test"):
            with self.assertRaises(SystemExit):
                start.main(["--non-interactive", "--no-banner"])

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


class CrossPlatformLiveShellTests(unittest.TestCase):
    """Executes real platform installers and launchers on the active CI/host OS."""

    @staticmethod
    def _copy_project_for_shell_test(dest_dir: str) -> None:
        import os
        import shutil

        repo_root = os.path.dirname(os.path.abspath(__file__))
        os.makedirs(dest_dir, exist_ok=True)
        for entry in os.listdir(repo_root):
            if entry.startswith(".") or entry == "__pycache__" or entry.startswith("test_"):
                continue
            src = os.path.join(repo_root, entry)
            if os.path.isfile(src) and entry.endswith((".py", ".txt", ".sh", ".bat", ".ps1")):
                shutil.copy2(src, os.path.join(dest_dir, entry))

    def test_check_env_cli_exits_zero_when_dependencies_ready(self):
        out = io.StringIO()
        with patch.object(start.sys, "stdout", out):
            rc = start.main(["--check-env"])
        self.assertEqual(rc, 0)
        self.assertIn("Core Scanner Ready: YES", out.getvalue())

    def test_live_posix_install_and_launcher_in_directory_with_spaces(self):
        import os
        import shutil

        if os.name != "posix" or shutil.which("bash") is None:
            self.skipTest("POSIX bash host required")

        ensurepip_probe = subprocess.run(
            ["python3", "-c", "import ensurepip"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        has_ensurepip = ensurepip_probe.returncode == 0

        with tempfile.TemporaryDirectory() as tmp:
            spaced_dir = os.path.join(tmp, "Scan Crawl Space Dir")
            self._copy_project_for_shell_test(spaced_dir)

            install_res = subprocess.run(
                ["bash", os.path.join(spaced_dir, "install.sh")],
                cwd=tmp,
                capture_output=True,
                text=True,
                timeout=180,
            )
            if not has_ensurepip:
                # Minimal Debian/Ubuntu container without python3-venv must fail cleanly
                # with clear apt guidance and leave zero partial .venv behind.
                self.assertEqual(install_res.returncode, 1)
                self.assertIn("python3-venv", install_res.stderr)
                self.assertFalse(os.path.exists(os.path.join(spaced_dir, ".venv")))
                # Verify scan-crawl.sh still launches properly with the active Python in PATH
                env = dict(os.environ)
                env["PATH"] = f"{os.path.dirname(start.sys.executable)}:{env.get('PATH', '')}"
                env_res = subprocess.run(
                    ["bash", os.path.join(spaced_dir, "scan-crawl.sh"), "--check-env"],
                    cwd=tmp,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(env_res.returncode, 0, env_res.stderr)
                self.assertIn("Core Scanner Ready: YES", env_res.stdout)
                return

            self.assertEqual(
                install_res.returncode,
                0,
                f"install.sh failed:\nSTDOUT:\n{install_res.stdout}\nSTDERR:\n{install_res.stderr}",
            )
            self.assertTrue(os.path.isfile(os.path.join(spaced_dir, ".venv", "bin", "python")))

            env_res = subprocess.run(
                ["bash", os.path.join(spaced_dir, "scan-crawl.sh"), "--check-env"],
                cwd=tmp,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(env_res.returncode, 0, env_res.stderr)
            self.assertIn("Core Scanner Ready: YES", env_res.stdout)

            err_res = subprocess.run(
                [
                    "bash",
                    os.path.join(spaced_dir, "scan-crawl.sh"),
                    "ftp://invalid.example",
                    "--authorized",
                    "--no-banner",
                ],
                cwd=tmp,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(err_res.returncode, 1)

            # One-command interactive startup (no URL arg) validates invalid URL and exits cleanly
            int_res = subprocess.run(
                ["bash", os.path.join(spaced_dir, "scan-crawl.sh")],
                cwd=tmp,
                input="not a url\nexit\n",
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(int_res.returncode, 0, int_res.stderr)
            self.assertIn("[ SYSTEM STATUS ]", int_res.stdout)
            self.assertIn("ENTER TARGET URL", int_res.stdout)
            self.assertIn("spaces or whitespace are not allowed", int_res.stdout)

    def test_live_windows_cmd_and_powershell_install_and_launchers_with_spaces(self):
        import os
        import shutil

        if os.name != "nt":
            self.skipTest("Windows host required for live CMD and PowerShell verification")

        comspec = os.environ.get("COMSPEC", "cmd.exe")
        pwsh = shutil.which("powershell.exe") or shutil.which("pwsh")
        self.assertIsNotNone(pwsh, "PowerShell executable not found on Windows host")

        with tempfile.TemporaryDirectory() as tmp:
            # 1. Real Windows CMD workflow in a directory containing spaces
            cmd_dir = os.path.join(tmp, "Scan Crawl CMD Space")
            self._copy_project_for_shell_test(cmd_dir)
            cmd_install = subprocess.run(
                [comspec, "/c", "install.bat"],
                cwd=cmd_dir,
                capture_output=True,
                text=True,
                timeout=240,
            )
            self.assertEqual(
                cmd_install.returncode,
                0,
                f"install.bat failed:\nSTDOUT:\n{cmd_install.stdout}\nSTDERR:\n{cmd_install.stderr}",
            )
            self.assertTrue(
                os.path.isfile(os.path.join(cmd_dir, ".venv", "Scripts", "python.exe"))
            )

            cmd_check = subprocess.run(
                [comspec, "/c", "scan-crawl.bat", "--check-env"],
                cwd=cmd_dir,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(cmd_check.returncode, 0, cmd_check.stderr)
            self.assertIn("Core Scanner Ready: YES", cmd_check.stdout)

            cmd_bad = subprocess.run(
                [
                    comspec,
                    "/c",
                    "scan-crawl.bat",
                    "ftp://invalid.example",
                    "--authorized",
                    "--no-banner",
                ],
                cwd=cmd_dir,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(cmd_bad.returncode, 1)

            cmd_int = subprocess.run(
                [comspec, "/c", "scan-crawl.bat"],
                cwd=cmd_dir,
                input="not a url\nexit\n",
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(cmd_int.returncode, 0, cmd_int.stderr)
            self.assertIn("[ SYSTEM STATUS ]", cmd_int.stdout)
            self.assertIn("ENTER TARGET URL", cmd_int.stdout)

            # 2. Real Windows PowerShell workflow in a directory containing spaces
            ps_dir = os.path.join(tmp, "Scan Crawl PS Space")
            self._copy_project_for_shell_test(ps_dir)
            ps_install = subprocess.run(
                [
                    pwsh,
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    os.path.join(ps_dir, "install.ps1"),
                ],
                cwd=tmp,
                capture_output=True,
                text=True,
                timeout=240,
            )
            self.assertEqual(
                ps_install.returncode,
                0,
                f"install.ps1 failed:\nSTDOUT:\n{ps_install.stdout}\nSTDERR:\n{ps_install.stderr}",
            )
            self.assertTrue(
                os.path.isfile(os.path.join(ps_dir, ".venv", "Scripts", "python.exe"))
            )

            ps_check = subprocess.run(
                [
                    pwsh,
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    os.path.join(ps_dir, "scan-crawl.ps1"),
                    "--check-env",
                ],
                cwd=tmp,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(ps_check.returncode, 0, ps_check.stderr)
            self.assertIn("Core Scanner Ready: YES", ps_check.stdout)

            ps_bad = subprocess.run(
                [
                    pwsh,
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    os.path.join(ps_dir, "scan-crawl.ps1"),
                    "ftp://invalid.example",
                    "--authorized",
                    "--no-banner",
                ],
                cwd=tmp,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(ps_bad.returncode, 1)

            ps_int = subprocess.run(
                [
                    pwsh,
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    os.path.join(ps_dir, "scan-crawl.ps1"),
                ],
                cwd=tmp,
                input="not a url\nexit\n",
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(ps_int.returncode, 0, ps_int.stderr)
            self.assertIn("[ SYSTEM STATUS ]", ps_int.stdout)
            self.assertIn("ENTER TARGET URL", ps_int.stdout)


def load_tests(loader, standard_tests, pattern):
    """Include extended Neon test suites automatically under explicit CI module runs.

    When unittest runs via ``python -m unittest test_start ...`` (as in CI),
    ``pattern`` is None, so this hook appends the extended Neon test modules
    without duplicating tests when running ``unittest discover -p 'test_*.py'``.
    """
    suite = unittest.TestSuite()
    suite.addTests(standard_tests)
    if pattern is None:
        for mod_name in (
            "test_neon_security_and_features",
            "test_neon_task2_upgrades",
            "test_cross_platform",
            "test_interactive_ui",
            "test_prompt2_122_upgrades",
            "test_prompt3_assessment_interface",
        ):
            suite.addTests(loader.loadTestsFromName(mod_name))
    return suite


if __name__ == "__main__":
    unittest.main()

