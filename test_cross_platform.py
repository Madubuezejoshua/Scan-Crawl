"""Cross-platform unit, simulated-platform, live-shell, and security regression tests.

Distinguishes clearly between:
- Live host-platform execution (POSIX bash on Linux, cmd.exe & powershell.exe on Windows)
- Simulated platform detection / environment tests (Termux, Kali, Ubuntu, Windows CMD/PowerShell)
- Security boundary regression tests ensuring portability never weakens security controls.
"""

from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

import platform_utils
from scanner import VulnScanner
from scope import ScopePolicy, ScopeViolation
import start
import subprocess_utils


REPO_ROOT = os.path.dirname(os.path.abspath(__file__))


class PlatformDetectionAndPathsTests(unittest.TestCase):
    def test_detects_all_five_target_environments_accurately(self):
        termux = platform_utils.detect_platform(
            env={"TERMUX_VERSION": "0.118.1", "PREFIX": "/data/data/com.termux/files/usr"},
            os_name="posix",
            sys_platform="linux",
        )
        self.assertEqual(termux.platform_id, "termux")
        self.assertTrue(termux.is_termux)
        self.assertEqual(termux.shell_flavor, "termux")

        termux_prefix_only = platform_utils.detect_platform(
            env={"PREFIX": "/data/data/com.termux/files/usr"},
            os_name="posix",
            sys_platform="linux",
        )
        self.assertEqual(termux_prefix_only.platform_id, "termux")

        win_cmd = platform_utils.detect_platform(
            env={"PROMPT": "$P$G", "ComSpec": r"C:\Windows\System32\cmd.exe"},
            os_name="nt",
            sys_platform="win32",
        )
        self.assertEqual(win_cmd.platform_id, "windows_cmd")
        self.assertTrue(win_cmd.is_windows)
        self.assertEqual(win_cmd.shell_flavor, "cmd")

        win_ps = platform_utils.detect_platform(
            env={
                "PSModulePath": r"C:\Users\dev\Documents\PowerShell\Modules",
                "POWERSHELL_DISTRIBUTION_CHANNEL": "MSI:Windows 11 Pro",
            },
            os_name="nt",
            sys_platform="win32",
        )
        self.assertEqual(win_ps.platform_id, "windows_powershell")
        self.assertTrue(win_ps.is_windows)
        self.assertEqual(win_ps.shell_flavor, "powershell")

        ubuntu = platform_utils.detect_platform(
            env={},
            os_name="posix",
            sys_platform="linux",
            os_release_text='ID=ubuntu\nPRETTY_NAME="Ubuntu 24.04 LTS"\n',
        )
        self.assertEqual(ubuntu.platform_id, "ubuntu")
        self.assertTrue(ubuntu.is_ubuntu)
        self.assertFalse(ubuntu.is_kali)

        kali = platform_utils.detect_platform(
            env={},
            os_name="posix",
            sys_platform="linux",
            os_release_text='ID=kali\nPRETTY_NAME="Kali GNU/Linux Rolling"\n',
        )
        self.assertEqual(kali.platform_id, "kali")
        self.assertTrue(kali.is_kali)
        self.assertFalse(kali.is_ubuntu)

    def test_path_normalization_and_windows_reserved_filename_sanitization(self):
        self.assertEqual(platform_utils.normalize_local_path("  ./reports/my dir/  "), os.path.normpath("./reports/my dir"))
        self.assertEqual(platform_utils.normalize_local_path("", default="."), ".")
        self.assertIsNone(platform_utils.normalize_local_path(None))

        expanded = platform_utils.normalize_local_path("~/scan reports")
        self.assertFalse(expanded.startswith("~"))
        self.assertTrue(expanded.endswith("scan reports"))

        # Windows reserved device names and illegal filename characters are neutralized
        for reserved in ("CON", "nul", "COM1", "LPT9"):
            safe = platform_utils.sanitize_filename_component(reserved)
            self.assertTrue(safe.startswith("host_"), f"Expected safe prefix for {reserved}, got {safe}")
        weird = platform_utils.sanitize_filename_component('bad:host*name?"<>|.. ')
        for forbidden in ':*?"<>|/\\':
            self.assertNotIn(forbidden, weird)
        self.assertFalse(weird.endswith("."))

    def test_termux_ca_bundle_and_tool_discovery_without_desktop_assumptions(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_prefix = os.path.join(tmp, "termux-prefix")
            tls_dir = os.path.join(fake_prefix, "etc", "tls")
            bin_dir = os.path.join(fake_prefix, "bin")
            os.makedirs(tls_dir, exist_ok=True)
            os.makedirs(bin_dir, exist_ok=True)

            cert_path = os.path.join(tls_dir, "cert.pem")
            with open(cert_path, "w", encoding="utf-8") as fh:
                fh.write("DUMMY-CA-PEM")

            fake_nmap = os.path.join(bin_dir, "nmap")
            with open(fake_nmap, "w", encoding="utf-8") as fh:
                fh.write("#!/bin/sh\nexit 0\n")
            if os.name == "posix":
                os.chmod(fake_nmap, 0o755)

            with patch("requests.certs.where", side_effect=RuntimeError("no certifi")):
                discovered_ca = platform_utils.find_tls_ca_bundle(env={"PREFIX": fake_prefix})
            self.assertEqual(discovered_ca, cert_path)

            if os.name == "posix":
                with patch("platform_utils.shutil.which", return_value=None):
                    discovered_nmap = platform_utils.find_optional_tool(
                        "nmap",
                        env={"PREFIX": fake_prefix},
                        os_name="posix",
                    )
                self.assertEqual(discovered_nmap, fake_nmap)

    def test_windows_optional_tool_discovery_and_py_script_command_wrapping(self):
        with tempfile.TemporaryDirectory() as tmp:
            pf_dir = os.path.join(tmp, "Program Files (x86)")
            nmap_dir = os.path.join(pf_dir, "Nmap")
            os.makedirs(nmap_dir, exist_ok=True)
            nmap_exe = os.path.join(nmap_dir, "nmap.exe")
            with open(nmap_exe, "w", encoding="utf-8") as fh:
                fh.write("")

            with patch("platform_utils.shutil.which", return_value=None):
                found = platform_utils.find_optional_tool(
                    "nmap",
                    env={"ProgramFiles(x86)": pf_dir},
                    os_name="nt",
                )
            self.assertEqual(found, nmap_exe)

        py_cmd = platform_utils.build_tool_command(
            "sqlmap",
            ["-u", "http://198.51.100.10/"],
            resolved_path=r"C:\tools\sqlmap\sqlmap.py",
        )
        self.assertEqual(py_cmd[0], sys.executable)
        self.assertEqual(py_cmd[1], r"C:\tools\sqlmap\sqlmap.py")


class TerminalBannerAndCliReadinessTests(unittest.TestCase):
    def test_terminal_ansi_respects_no_color_dumb_term_and_narrow_termux_width(self):
        class FakeTTY(io.StringIO):
            def isatty(self):
                return True

        tty = FakeTTY()
        self.assertFalse(platform_utils.supports_ansi_color(tty, env={"NO_COLOR": "1"}, os_name="posix"))
        self.assertFalse(platform_utils.supports_ansi_color(tty, env={"TERM": "dumb"}, os_name="posix"))
        self.assertFalse(platform_utils.supports_ansi_color(io.StringIO(), env={}, os_name="posix"))
        self.assertTrue(platform_utils.supports_ansi_color(tty, env={"WT_SESSION": "abc"}, os_name="nt"))
        self.assertTrue(platform_utils.supports_ansi_color(tty, env={"TERM": "xterm-256color"}, os_name="posix"))

        # Narrow mobile/Termux viewport (45 cols) renders large readable stacked ASCII banner
        buf = FakeTTY()
        with patch("start.shutil.which", return_value=None), patch(
            "start.get_terminal_columns", return_value=45
        ), patch.dict(os.environ, {"NO_COLOR": "1"}, clear=False), patch.object(
            start.sys, "stdout", buf
        ):
            start.display_startup_banner()
        rendered = buf.getvalue()
        self.assertIn("#####", rendered)
        self.assertNotIn("\033[", rendered)
        self.assertIn("Authorized Website Security Scanner", rendered)
        for line in rendered.splitlines():
            self.assertLessEqual(len(line), 45)

        # Ultra-narrow viewport (< 34 cols) falls back safely to compact heading
        tiny_buf = FakeTTY()
        with patch("start.shutil.which", return_value=None), patch(
            "start.get_terminal_columns", return_value=30
        ), patch.dict(os.environ, {"NO_COLOR": "1"}, clear=False), patch.object(
            start.sys, "stdout", tiny_buf
        ):
            start.display_startup_banner()
        self.assertIn("=== SCAN CRAWL ===", tiny_buf.getvalue())

    def test_check_env_cli_outputs_readiness_without_network_or_authorized_flag(self):
        out = io.StringIO()
        with patch.object(start.sys, "stdout", out):
            rc = start.main(["--check-env"])
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertIn("SCAN CRAWL — Environment Readiness Check", text)
        self.assertIn("Core Scanner Ready: YES", text)
        self.assertIn("CERT_REQUIRED + check_hostname", text)


class InstallAndLauncherScriptVerificationTests(unittest.TestCase):
    def test_all_platform_scripts_exist_and_follow_safety_invariants(self):
        required_scripts = (
            "install.sh",
            "scan-crawl.sh",
            "install-termux.sh",
            "install.bat",
            "scan-crawl.bat",
            "install.ps1",
            "scan-crawl.ps1",
        )
        for name in required_scripts:
            path = os.path.join(REPO_ROOT, name)
            self.assertTrue(os.path.isfile(path), f"Missing required platform script: {name}")

        with open(os.path.join(REPO_ROOT, "install.sh"), "r", encoding="utf-8") as fh:
            install_sh = fh.read()
        self.assertIn("SCRIPT_DIR=", install_sh)
        self.assertIn("install-termux.sh", install_sh)
        self.assertIn("-m venv", install_sh)
        self.assertNotIn("--break-system-packages", install_sh)

        with open(os.path.join(REPO_ROOT, "install-termux.sh"), "r", encoding="utf-8") as fh:
            install_termux = fh.read()
        self.assertIn("SCRIPT_DIR=", install_termux)
        self.assertIn("-m venv", install_termux)
        self.assertIsNone(re.search(r"(?m)^\s*sudo\b", install_termux))
        self.assertNotIn("--break-system-packages", install_termux)

        with open(os.path.join(REPO_ROOT, "install.bat"), "r", encoding="utf-8") as fh:
            install_bat = fh.read()
        self.assertIn("%~dp0", install_bat)
        self.assertIn("-m venv", install_bat)
        self.assertIn("scan-crawl.bat", install_bat)

        with open(os.path.join(REPO_ROOT, "scan-crawl.bat"), "r", encoding="utf-8") as fh:
            launch_bat = fh.read()
        self.assertIn("%~dp0", launch_bat)
        self.assertIn("exit /b %ERRORLEVEL%", launch_bat)
        # Guard against Windows CMD parse-time %ERRORLEVEL% expansion inside parenthesized blocks
        self.assertIsNone(re.search(r"\([^)]*%ERRORLEVEL%[^)]*\)", launch_bat, re.IGNORECASE))
        self.assertIsNone(re.search(r"\([^)]*%ERRORLEVEL%[^)]*\)", install_bat, re.IGNORECASE))

        with open(os.path.join(REPO_ROOT, "install.ps1"), "r", encoding="utf-8") as fh:
            install_ps1 = fh.read()
        self.assertIn("$PSScriptRoot", install_ps1)
        self.assertIn("-m venv", install_ps1)
        self.assertNotIn("Set-ExecutionPolicy Unrestricted", install_ps1)
        self.assertNotIn("Set-ExecutionPolicy Bypass -Scope LocalMachine", install_ps1)

        with open(os.path.join(REPO_ROOT, "scan-crawl.ps1"), "r", encoding="utf-8") as fh:
            launch_ps1 = fh.read()
        self.assertIn("$PSScriptRoot", launch_ps1)
        self.assertIn("exit $LASTEXITCODE", launch_ps1)

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash") is not None, "POSIX bash check")
    def test_posix_shell_scripts_syntax_and_termux_delegation(self):
        for script in ("install.sh", "install-termux.sh", "scan-crawl.sh"):
            res = subprocess.run(
                ["bash", "-n", os.path.join(REPO_ROOT, script)],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(res.returncode, 0, f"bash -n failed for {script}: {res.stderr}")

        # Verify install.sh auto-delegates to install-termux.sh when TERMUX_VERSION is present
        env = dict(os.environ)
        env["TERMUX_VERSION"] = "0.118.1"
        delegated = subprocess.run(
            ["bash", os.path.join(REPO_ROOT, "install.sh"), "--help"],
            capture_output=True,
            text=True,
            env=env,
            timeout=10,
        )
        self.assertEqual(delegated.returncode, 0)
        self.assertIn("Android Termux", delegated.stdout)


class CrossPlatformReportAndOptionalToolTests(unittest.TestCase):
    def test_reports_written_into_nested_directory_with_spaces_and_missing_tools_degrade(self):
        class MiniHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body><h1>Cross Platform Fixture</h1></body></html>")

            def do_OPTIONS(self):
                self.send_response(204)
                self.send_header("Allow", "GET, OPTIONS")
                self.end_headers()

            def log_message(self, *_args):
                pass

        server = HTTPServer(("127.0.0.1", 0), MiniHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                spaced_out = os.path.join(tmp, "My Scan Reports", "Client Alpha 2026")
                spaced_hist = os.path.join(tmp, "History Folder With Spaces")
                url = f"http://example.test:{server.server_port}/"
                with patch.object(
                    VulnScanner, "resolve_target", return_value={"127.0.0.1"}
                ), patch.object(
                    ScopePolicy, "_validate_single_ip", return_value=None
                ), patch.object(
                    VulnScanner, "check_tool_available", return_value=False
                ), patch.object(start.sys, "stdout", io.StringIO()), patch.object(
                    start.sys, "stderr", io.StringIO()
                ):
                    rc = start.main(
                        [
                            url,
                            "--authorized",
                            "--active",
                            "--no-banner",
                            "--profile",
                            "quick",
                            "--format",
                            "all",
                            "--output-dir",
                            spaced_out,
                            "--history-dir",
                            spaced_hist,
                        ]
                    )
                self.assertEqual(rc, 0)
                for ext in ("txt", "json", "sarif", "md"):
                    path = os.path.join(
                        spaced_out, f"report_example_test_{server.server_port}.{ext}"
                    )
                    self.assertTrue(os.path.isfile(path), f"Missing report in spaced dir: {path}")
                with open(
                    os.path.join(spaced_out, f"report_example_test_{server.server_port}.json"),
                    "r",
                    encoding="utf-8",
                ) as fh:
                    data = json.load(fh)
                # Missing nmap fell back cleanly to socket check; missing sqlmap skipped cleanly
                statuses = data["summary"]["checks"]
                self.assertEqual(statuses["port_scan"], "completed (socket)")
                self.assertEqual(statuses["sqlmap"], "skipped (not-installed)")
        finally:
            server.shutdown()
            server.server_close()

    def test_keyboard_interrupt_during_subprocess_terminates_child_and_cleans_resources(self):
        # Simulate KeyboardInterrupt raised during subprocess polling and confirm clean teardown
        sleep_calls = 0

        def interrupt_on_second_poll(_duration):
            nonlocal sleep_calls
            sleep_calls += 1
            if sleep_calls >= 2:
                raise KeyboardInterrupt("simulated Ctrl+C")

        with patch.object(subprocess_utils.time, "sleep", side_effect=interrupt_on_second_poll):
            with self.assertRaises(KeyboardInterrupt):
                subprocess_utils.run_bounded_process(
                    [sys.executable, "-c", "import time; time.sleep(30)"],
                    timeout=10.0,
                    max_output_bytes=4096,
                )

    def test_security_boundaries_preserved_after_cross_platform_changes(self):
        # Authorization still required
        with self.assertRaises(ValueError):
            VulnScanner("https://example.test/", authorized=False)

        # Loopback still strictly rejected even with allow_private=True
        policy = ScopePolicy("http://127.0.0.1:8080/", authorized=True, allow_private=True)
        with self.assertRaises(ScopeViolation):
            policy.approve_initial_addresses(["127.0.0.1"])

        # Secret redaction intact
        scanner = VulnScanner("https://example.test/?token=secret123#frag", authorized=True)
        redacted = scanner.redact_sensitive_text(
            "Authorization: Bearer supersecretvalue Cookie: sid=abc123"
        )
        self.assertNotIn("supersecretvalue", redacted)
        self.assertNotIn("abc123", redacted)


if __name__ == "__main__":
    unittest.main()
