import json
import os
import ssl
import subprocess
import sys
import threading
import unittest
import tempfile
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest.mock import patch

import requests

from findings import Confidence
from findings import FindingCategory
from findings import Severity
from findings import ValidationStatus
from scanner import MAX_HTTP_RESPONSE_BYTES, MAX_STRUCTURED_FINDINGS
from scanner import VulnScanner
from scope import ScopeViolation
from subprocess_utils import OutputLimitExceeded, ProcessResult


def make_response(url, status=200, headers=None, body=b""):
    response = requests.Response()
    response.status_code = status
    response.url = url
    response.headers["Content-Type"] = "text/html; charset=utf-8"
    response.headers.update(headers or {})
    response._content = body
    response._content_consumed = True
    response.request = requests.Request("GET", url).prepare()
    return response


class ScannerSafetyTests(unittest.TestCase):
    def setUp(self):
        self.scanner = VulnScanner("https://example.test", authorized=True)
        self.scanner.resolved_addresses = {"93.184.216.34"}
        self.scanner.scope_policy.approve_initial_addresses(
            self.scanner.resolved_addresses
        )
        self.temp_dir = tempfile.TemporaryDirectory()
        self.scanner.report_file = os.path.join(self.temp_dir.name, "report.txt")
        self.scanner.json_report_file = os.path.join(self.temp_dir.name, "report.json")

    def tearDown(self):
        self.scanner.session.close()
        self.temp_dir.cleanup()

    def request_with_validated_dns(self, method, url, **kwargs):
        with patch.object(
            self.scanner,
            "validate_dns_scope",
            return_value=self.scanner.resolved_addresses,
        ):
            return self.scanner.request(method, url, **kwargs)

    def test_authorization_is_required(self):
        with self.assertRaises(ValueError):
            VulnScanner("https://example.test")

    def test_active_checks_are_off_by_default(self):
        self.assertFalse(self.scanner.active)

    def test_external_origin_request_is_blocked(self):
        with self.assertRaises(ValueError):
            self.scanner.request("GET", "https://other.example/")

    def test_only_read_only_http_methods_and_bodyless_requests_are_allowed(self):
        with self.assertRaisesRegex(ValueError, "read-only assessment policy"):
            self.scanner.request("POST", self.scanner.url)
        with self.assertRaisesRegex(ValueError, "Request bodies"):
            self.scanner.request("GET", self.scanner.url, data={"key": "value"})

    def test_http_request_verifies_tls_and_blocks_external_redirects(self):
        response = make_response(self.scanner.url, body=b"ok")
        with patch.object(self.scanner.session, "request", return_value=response) as send:
            self.request_with_validated_dns("GET", self.scanner.url)
        self.assertTrue(send.call_args.kwargs["verify"])
        self.assertFalse(send.call_args.kwargs["allow_redirects"])
        self.assertTrue(send.call_args.kwargs["stream"])
        self.assertEqual(self.scanner.pinned_adapter.pinned_address, "93.184.216.34")
        self.assertEqual(send.call_args.kwargs["headers"]["Host"], "example.test")

    def test_https_connection_uses_pinned_ip_and_preserves_tls_hostname(self):
        adapter = self.scanner.pinned_adapter
        adapter.set_pinned_address("93.184.216.34")
        prepared = requests.Request("GET", self.scanner.url).prepare()

        with patch.object(
            adapter.poolmanager,
            "connection_from_host",
            return_value=object(),
        ) as get_pool:
            adapter.get_connection_with_tls_context(
                prepared,
                verify=True,
                proxies={},
                cert=None,
            )

        pool_args = get_pool.call_args.kwargs
        self.assertEqual(pool_args["host"], "93.184.216.34")
        self.assertEqual(pool_args["pool_kwargs"]["assert_hostname"], "example.test")
        self.assertEqual(pool_args["pool_kwargs"]["server_hostname"], "example.test")

    def test_http_request_reaches_local_server_through_pinned_ip(self):
        class HostHeaderHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(self.headers["Host"].encode("ascii"))

            def log_message(self, _format_string, *_args):
                _ = (_format_string, _args)

        server = ThreadingHTTPServer(("127.0.0.1", 0), HostHeaderHandler)
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        scanner = VulnScanner(
            f"http://example.test:{server.server_port}/",
            authorized=True,
        )
        scanner.resolved_addresses = {"127.0.0.1"}

        try:
            with patch.object(
                scanner,
                "validate_dns_scope",
                return_value={"127.0.0.1"},
            ), patch.object(
                scanner.scope_policy,
                "choose_approved_address",
                return_value="127.0.0.1",
            ):
                response = scanner.request("GET", scanner.url)

            self.assertEqual(
                response.text,
                f"example.test:{server.server_port}",
            )
        finally:
            scanner.session.close()
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=2)

    def test_same_origin_redirect_is_followed_but_external_redirect_is_not(self):
        redirect = make_response(
            self.scanner.url,
            status=302,
            headers={"Location": "/login"},
        )
        final = make_response("https://example.test/login", body=b"ok")
        with patch.object(
            self.scanner.session, "request", side_effect=[redirect, final]
        ) as send:
            response = self.request_with_validated_dns("GET", self.scanner.url)
        self.assertEqual(send.call_count, 2)
        self.assertEqual(response.url, "https://example.test/login")
        self.assertEqual(len(response.history), 1)

        external = make_response(
            self.scanner.url,
            status=302,
            headers={"Location": "https://outside.example/"},
        )
        with patch.object(self.scanner.session, "request", return_value=external) as send:
            response = self.request_with_validated_dns("GET", self.scanner.url)
        self.assertEqual(send.call_count, 1)
        self.assertEqual(response.status_code, 302)

    def test_oversized_http_response_is_rejected(self):
        response = make_response(
            self.scanner.url,
            headers={"Content-Length": str(MAX_HTTP_RESPONSE_BYTES + 1)},
        )
        with self.assertRaisesRegex(ValueError, "2 MiB size limit"):
            self.scanner._read_limited_response(response)

    def test_oversized_stream_without_content_length_is_rejected_and_closed(self):
        response = make_response(
            self.scanner.url,
            body=b"x" * (MAX_HTTP_RESPONSE_BYTES + 1),
        )
        with patch.object(response, "close", wraps=response.close) as close:
            with self.assertRaisesRegex(ValueError, "2 MiB size limit"):
                self.scanner._read_limited_response(response)
        close.assert_called_once_with()

    def test_http_request_budget_is_enforced(self):
        self.scanner.http_request_count = 40
        with self.assertRaisesRegex(RuntimeError, "request budget"):
            self.scanner.request("GET", self.scanner.url)

    def test_external_sqlmap_and_dirb_are_blocked_for_dns_targets(self):
        self.scanner.active = True
        with patch.object(self.scanner, "check_tool_available", return_value=True), patch(
            "scanner.run_bounded_process"
        ) as run, patch.object(
            self.scanner,
            "request",
            return_value=make_response(self.scanner.url, status=404),
        ) as request:
            self.scanner.run_sqlmap()
            self.scanner.run_directory_bruteforce()

        run.assert_not_called()
        self.assertEqual(request.call_count, 9)
        self.assertTrue(any("sqlmap was skipped" in error for error in self.scanner.errors))
        self.assertTrue(any("Dirb was not launched" in error for error in self.scanner.errors))

    def test_missing_external_tool_is_detected_without_running_it(self):
        with patch("scanner.shutil.which", return_value=None), patch(
            "scanner.run_bounded_process"
        ) as run:
            self.assertFalse(self.scanner.check_tool_available("not-installed"))
        run.assert_not_called()

    def test_nmap_nonzero_exit_is_reported_without_findings(self):
        self.scanner.active = True
        with patch.object(self.scanner, "check_tool_available", return_value=True), patch.object(
            self.scanner,
            "validate_dns_scope",
            return_value=self.scanner.resolved_addresses,
        ), patch(
            "scanner.run_bounded_process",
            return_value=ProcessResult(7, "synthetic failure"),
        ):
            self.scanner.run_port_scan()

        self.assertEqual(self.scanner.structured_findings, [])
        self.assertTrue(any("Nmap exited with status 7" in error for error in self.scanner.errors))

    def test_dirb_is_skipped_and_builtin_paths_remain_available(self):
        response = make_response(self.scanner.url, status=404)
        self.scanner.active = True
        with patch.object(self.scanner, "check_tool_available", return_value=True), patch.object(
            self.scanner, "request", return_value=response
        ) as request, patch("scanner.run_bounded_process") as run_process:
            self.scanner.run_directory_bruteforce()

        self.assertEqual(request.call_count, 9)
        run_process.assert_not_called()
        self.assertTrue(
            any("Dirb was not launched" in error for error in self.scanner.errors)
        )

    def test_sqlmap_workspace_is_temporary_and_cleaned_on_failure(self):
        scanner = VulnScanner("http://8.8.8.8", authorized=True, active=True)
        scanner.scope_policy.approve_initial_addresses({"8.8.8.8"})
        parent_dir = tempfile.TemporaryDirectory()
        real_temporary_directory = tempfile.TemporaryDirectory

        def temporary_directory_in_test_dir(prefix):
            return real_temporary_directory(dir=parent_dir.name, prefix=prefix)

        try:
            with patch.object(scanner, "check_tool_available", return_value=True), patch.object(
                scanner,
                "validate_dns_scope",
                return_value={"8.8.8.8"},
            ), patch.object(scanner, "log"), patch(
                "scanner.run_bounded_process",
                side_effect=OutputLimitExceeded(["sqlmap"], 1024, b""),
            ) as run_process, patch(
                "scanner.tempfile.TemporaryDirectory",
                side_effect=temporary_directory_in_test_dir,
            ):
                scanner.run_sqlmap()

            self.assertEqual(os.listdir(parent_dir.name), [])
            self.assertEqual(
                run_process.call_args.kwargs["max_workspace_bytes"],
                64 * 1024 * 1024,
            )
            self.assertTrue(
                any("sqlmap stopped because output exceeded its limit" in error
                    for error in scanner.errors)
            )
        finally:
            scanner.session.close()
            parent_dir.cleanup()

    def test_private_targets_require_explicit_permission(self):
        scanner = VulnScanner("https://internal.example", authorized=True)
        with patch.object(scanner, "resolve_target", return_value={"10.0.0.5"}):
            with self.assertRaises(ValueError):
                scanner.validate_target()
            scanner.allow_private = True
            scanner.validate_target()
        scanner.session.close()

    def test_loopback_is_blocked_even_for_private_network_scans(self):
        self.scanner.allow_private = True
        with patch.object(self.scanner, "resolve_target", return_value={"127.0.0.1"}):
            with self.assertRaises(ValueError):
                self.scanner.validate_target()

    def test_dns_change_during_scan_is_rejected(self):
        self.scanner.resolved_addresses = {"8.8.8.8"}
        self.scanner.scope_policy.approved_addresses = frozenset({"8.8.8.8"})
        with patch.object(self.scanner, "resolve_target", return_value={"10.0.0.5"}):
            with self.assertRaisesRegex(ValueError, "DNS answers changed"):
                self.scanner.validate_dns_scope()

    def test_dns_resolution_uses_a_bounded_helper_process(self):
        with patch(
            "scanner.run_bounded_process",
            return_value=ProcessResult(0, '["8.8.8.8"]'),
        ) as run_process:
            self.assertEqual(self.scanner.resolve_target(), {"8.8.8.8"})

        command = run_process.call_args.args[0]
        self.assertEqual(command[0], sys.executable)
        self.assertEqual(command[-1], "example.test")
        self.assertLessEqual(run_process.call_args.kwargs["timeout"], 5)

    def test_dns_resolution_timeout_is_reported(self):
        with patch(
            "scanner.run_bounded_process",
            side_effect=subprocess.TimeoutExpired("resolver", 5),
        ):
            with self.assertRaisesRegex(ValueError, "DNS resolution exceeded"):
                self.scanner.resolve_target()

    @patch("scanner.run_bounded_process")
    @patch.object(VulnScanner, "check_tool_available", return_value=True)
    @patch.object(VulnScanner, "validate_dns_scope")
    def test_nmap_includes_the_target_custom_port(self, validate_scope, tool_available, run_process):
        self.scanner.session.close()
        self.scanner = VulnScanner("https://example.test:8443", authorized=True, active=True)
        self.scanner.report_file = os.path.join(self.temp_dir.name, "report.txt")
        self.scanner.resolved_addresses = {"8.8.8.8"}
        self.scanner.scope_policy.approve_initial_addresses({"8.8.8.8"})
        validate_scope.return_value = self.scanner.resolved_addresses
        run_process.return_value = ProcessResult(0, "8443/tcp open https\n")

        self.scanner.run_port_scan()

        command = run_process.call_args.args[0]
        self.assertIn("8443", command[command.index("-p") + 1].split(","))
        self.assertEqual(command[-1], "8.8.8.8")
        self.assertIn("Open Port: 8443", self.scanner.findings)
        validate_scope.assert_called_once_with()
        tool_available.assert_called_once_with("nmap")

    def test_cors_wildcard_credentials_is_not_reported_as_exploitable(self):
        response = make_response(
            self.scanner.url,
            headers={
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Credentials": "true",
            },
        )
        with patch.object(self.scanner, "request", return_value=response):
            self.scanner.analyze_cors()

        self.assertEqual(self.scanner.findings, [])
        self.assertEqual(len(self.scanner.structured_findings), 1)
        self.assertEqual(
            self.scanner.structured_findings[0].severity,
            Severity.INFORMATIONAL,
        )
        self.assertEqual(
            self.scanner.structured_findings[0].category,
            FindingCategory.CORS,
        )

    def test_cors_reflection_with_credentials_is_reported(self):
        response = make_response(
            self.scanner.url,
            headers={
                "Access-Control-Allow-Origin": "https://scanner-invalid.example",
                "Access-Control-Allow-Credentials": "true",
            },
        )
        with patch.object(self.scanner, "request", return_value=response):
            self.scanner.analyze_cors()

        self.assertTrue(any("reflected with credential access" in finding for finding in self.scanner.findings))
        finding = self.scanner.structured_findings[0]
        self.assertEqual(finding.severity, Severity.MEDIUM)
        self.assertEqual(finding.confidence, Confidence.HIGH)
        self.assertEqual(finding.cwe, "CWE-942")
        self.assertEqual(finding.validation_status, ValidationStatus.UNVALIDATED)
        self.assertIn("status_code", finding.evidence)

    def test_http_hsts_and_csp_frame_ancestors_are_not_false_positives(self):
        self.scanner.session.close()
        self.scanner = VulnScanner("http://example.test", authorized=True)
        self.scanner.report_file = os.path.join(self.temp_dir.name, "report.txt")
        response = make_response(
            self.scanner.url,
            headers={"Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'"},
        )

        with patch.object(self.scanner, "request", return_value=response):
            self.scanner.analyze_headers()

        self.assertNotIn("Missing Security Header: HSTS", self.scanner.findings)
        self.assertFalse(any("Clickjacking Protection" in finding for finding in self.scanner.findings))

    def test_secret_and_mixed_content_checks_skip_non_html_responses(self):
        response = make_response(
            self.scanner.url,
            headers={"Content-Type": "application/json"},
            body=b'{"api_key":"ABCDEFGHIJKLMNOPQRSTUVWX"}',
        )
        with patch.object(self.scanner, "request", return_value=response), patch.object(
            self.scanner, "validate_dns_scope", return_value=self.scanner.resolved_addresses
        ), patch.object(self.scanner, "log") as log:
            self.scanner.scan_for_secrets()
            self.scanner.analyze_dns_and_mixed_content()

        self.assertEqual(self.scanner.structured_findings, [])
        log.assert_any_call(
            "Skipping secret-pattern checks because the response is not HTML.",
            "INFO",
        )
        log.assert_any_call(
            "Skipping mixed-content parsing because the response is not HTML.",
            "INFO",
        )

    def test_tls_verification_failure_is_reported_without_a_finding(self):
        with patch.object(
            self.scanner,
            "request",
            side_effect=requests.exceptions.SSLError("synthetic certificate failure"),
        ):
            self.scanner.analyze_headers()

        self.assertEqual(self.scanner.structured_findings, [])
        self.assertTrue(
            any("synthetic certificate failure" in error for error in self.scanner.errors)
        )

    def test_https_reports_missing_hsts(self):
        response = make_response(self.scanner.url)

        with patch.object(self.scanner, "request", return_value=response):
            self.scanner.analyze_headers()

        self.assertIn("Missing Security Header: HSTS", self.scanner.findings)
        hsts = next(
            finding
            for finding in self.scanner.structured_findings
            if finding.title == "HSTS header absent or ineffective"
        )
        self.assertEqual(hsts.severity, Severity.LOW)
        self.assertEqual(hsts.confidence, Confidence.HIGH)
        self.assertEqual(hsts.validation_status, ValidationStatus.OBSERVED)
        self.assertEqual(hsts.evidence["header"], "Strict-Transport-Security")
        self.assertIn("not proof of exploitability", hsts.potential_impact)

    def test_invalid_security_header_value_is_reported_as_observation(self):
        response = make_response(
            self.scanner.url,
            headers={
                "Strict-Transport-Security": "max-age=31536000",
                "X-Content-Type-Options": "wrong-value",
                "X-Frame-Options": "ALLOW-FROM https://legacy.example",
            },
        )

        with patch.object(self.scanner, "request", return_value=response):
            self.scanner.analyze_headers()

        findings = self.scanner.structured_findings
        xcto = next(f for f in findings if "X-Content-Type-Options" in f.title)
        clickjacking = next(f for f in findings if "clickjacking protection" in f.title)
        self.assertEqual(xcto.severity, Severity.LOW)
        self.assertEqual(xcto.evidence["value"], "wrong-value")
        self.assertEqual(clickjacking.evidence["x_frame_options"], "ALLOW-FROM HTTPS://LEGACY.EXAMPLE")

    def test_cookie_flags_are_informational_and_do_not_store_cookie_value(self):
        response = make_response(self.scanner.url)
        response.cookies.set("analytics_id", "synthetic-cookie-value")

        self.scanner.analyze_response_metadata(response)

        finding = self.scanner.structured_findings[0]
        self.assertEqual(finding.category, FindingCategory.COOKIE)
        self.assertEqual(finding.severity, Severity.INFORMATIONAL)
        self.assertEqual(finding.confidence, Confidence.HIGH)
        self.assertNotIn("synthetic-cookie-value", str(finding.evidence))
        self.assertIn("depends on whether the cookie is sensitive", finding.potential_impact)

    def test_robots_disallow_is_reported_as_information_not_finding(self):
        response = make_response(
            self.scanner.url,
            body=b"User-agent: *\nDisallow: /admin\n",
        )

        with patch.object(self.scanner, "request", return_value=response):
            self.scanner.analyze_discovery_files()

        self.assertEqual(self.scanner.findings, [])
        self.assertEqual(len(self.scanner.structured_findings), 3)
        self.assertTrue(
            all(
                finding.category == FindingCategory.DISCOVERY
                and finding.severity == Severity.INFORMATIONAL
                for finding in self.scanner.structured_findings
            )
        )

    def test_tls_observation_records_verified_negotiation_details(self):
        tls = unittest.mock.Mock()
        tls.getpeercert.return_value = {
            "subject": ((("commonName", "example.test"),),),
            "issuer": ((("organizationName", "Example CA"),),),
        }
        tls.cipher.return_value = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)
        tls.version.return_value = "TLSv1.3"
        tls_context = unittest.mock.MagicMock()
        tls_context.wrap_socket.return_value.__enter__.return_value = tls

        with patch("scanner.ssl.create_default_context", return_value=tls_context), patch(
            "scanner.socket.create_connection"
        ), patch.object(
            self.scanner,
            "validate_dns_scope",
            return_value=self.scanner.resolved_addresses,
        ):
            self.scanner.analyze_tls()

        finding = self.scanner.structured_findings[0]
        self.assertEqual(finding.category, FindingCategory.TLS)
        self.assertEqual(finding.severity, Severity.INFORMATIONAL)
        self.assertEqual(finding.evidence["protocol"], "TLSv1.3")
        self.assertEqual(finding.evidence["cipher"], "TLS_AES_256_GCM_SHA384")

    def test_mixed_content_records_reference_without_claiming_resource_loaded(self):
        response = make_response(
            self.scanner.url,
            body=(
                b'<html><script src="http://cdn.example.test/app.js?token=synthetic-secret">'
                b"</script></html>"
            ),
        )
        with patch.object(
            self.scanner,
            "validate_dns_scope",
            return_value=self.scanner.resolved_addresses,
        ), patch.object(self.scanner, "request", return_value=response):
            self.scanner.analyze_dns_and_mixed_content()

        finding = next(
            finding
            for finding in self.scanner.structured_findings
            if finding.category == FindingCategory.MIXED_CONTENT
        )
        self.assertEqual(finding.validation_status, ValidationStatus.UNVALIDATED)
        self.assertIn("was not fetched", finding.observed_behavior)
        self.assertNotIn("synthetic-secret", str(finding.evidence))

    def test_documentation_placeholder_is_ignored_and_candidate_value_is_not_saved(self):
        placeholder_response = make_response(
            self.scanner.url,
            body=b"<script>const api_key = 'YOUR_API_KEY_HERE_123456';</script>",
        )
        with patch.object(self.scanner, "request", return_value=placeholder_response):
            self.scanner.scan_for_secrets()
        self.assertEqual(self.scanner.structured_findings, [])

        synthetic_value = "ABCDEFGHIJKLMNOPQRSTUVWX"
        candidate_response = make_response(
            self.scanner.url,
            body=f"<script>const api_key = '{synthetic_value}';</script>".encode(),
        )
        with patch.object(self.scanner, "request", return_value=candidate_response):
            self.scanner.scan_for_secrets()

        finding = self.scanner.structured_findings[0]
        self.assertEqual(finding.category, FindingCategory.SECRET)
        self.assertEqual(finding.severity, Severity.INFORMATIONAL)
        self.assertEqual(finding.confidence, Confidence.LOW)
        self.assertEqual(finding.validation_status, ValidationStatus.NEEDS_REVIEW)
        self.assertNotIn(synthetic_value, str(finding.evidence))
        self.assertIn("not recorded or used", finding.observed_behavior)

    def test_incomplete_secret_scan_response_does_not_create_finding(self):
        with patch.object(
            self.scanner,
            "request",
            side_effect=ValueError("HTTP response exceeds the 2 MiB size limit."),
        ):
            self.scanner.scan_for_secrets()

        self.assertEqual(self.scanner.structured_findings, [])
        self.assertTrue(any("Secret Scan Error" in error for error in self.scanner.errors))

    def test_duplicate_structured_findings_are_deduplicated(self):
        finding_data = {
            "title": "Synthetic observation",
            "description": "A test observation.",
            "category": FindingCategory.CONFIGURATION,
            "severity": Severity.LOW,
            "confidence": Confidence.HIGH,
            "evidence": {"header": "X-Test", "observed": "absent"},
            "expected_behavior": "The header has an appropriate value.",
            "observed_behavior": "The response omitted X-Test.",
            "potential_impact": "Impact depends on application context.",
            "remediation": "Review the header policy.",
            "affected_url": self.scanner.report_target,
            "http_method": "GET",
            "legacy_message": "Missing Security Header: X-Test",
        }

        self.assertTrue(self.scanner.record_finding(**finding_data))
        self.assertFalse(self.scanner.record_finding(**finding_data))
        self.assertEqual(len(self.scanner.structured_findings), 1)
        self.assertEqual(self.scanner.findings, ["Missing Security Header: X-Test"])

    def test_finding_limit_is_reported_and_stops_growth(self):
        for index in range(MAX_STRUCTURED_FINDINGS):
            self.scanner.record_finding(
                title=f"Synthetic finding {index}",
                description="A bounded test observation.",
                category=FindingCategory.CONFIGURATION,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                evidence={"item": str(index)},
                expected_behavior="Expected.",
                observed_behavior="Observed.",
                potential_impact="Informational.",
                remediation="Review.",
                deduplication_key=str(index),
            )

        self.assertFalse(
            self.scanner.record_finding(
                title="Finding beyond limit",
                description="This must be discarded.",
                category=FindingCategory.CONFIGURATION,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                evidence={"item": "beyond-limit"},
                expected_behavior="Expected.",
                observed_behavior="Observed.",
                potential_impact="Informational.",
                remediation="Review.",
            )
        )
        self.assertEqual(len(self.scanner.structured_findings), MAX_STRUCTURED_FINDINGS)
        self.assertEqual(
            sum("Finding limit reached" in error for error in self.scanner.errors),
            1,
        )

    def test_reports_redact_url_queries_from_errors_and_findings(self):
        self.scanner.errors.append(
            "Request failed for https://example.test/?token=errorsecret "
            "url: /?token=relative-secret"
        )
        self.scanner.findings.append(
            "Potential path: https://example.test/login?api_key=findingsecret"
        )
        self.scanner.record_finding(
            title="Synthetic URL evidence",
            description="A URL query is sanitized in structured evidence.",
            category=FindingCategory.DISCOVERY,
            severity=Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            affected_url="https://example.test/item?token=affected-secret",
            evidence={"observed_url": "https://example.test/item?token=evidence-secret"},
            expected_behavior="Sensitive query values are not persisted.",
            observed_behavior="A synthetic query URL was observed.",
            potential_impact="A query may contain credentials.",
            remediation="Avoid logging secret query parameters.",
        )
        scan_methods = (
            "run_port_scan",
            "analyze_tls",
            "analyze_discovery_files",
            "crawl_target",
            "analyze_headers",
            "analyze_cors",
            "analyze_dns_and_mixed_content",
            "scan_for_secrets",
            "analyze_forms",
            "analyze_javascript",
            "discover_apis",
            "run_sqlmap",
            "run_directory_bruteforce",
        )

        with ExitStack() as stack:
            stack.enter_context(patch.object(self.scanner, "validate_target"))
            for method in scan_methods:
                stack.enter_context(patch.object(self.scanner, method))
            self.scanner._execute_full_scan()

        self.scanner.log("Request failed for /?token=logsecret", "WARN")
        with open(self.scanner.report_file, encoding="utf-8") as report_file:
            text_report = report_file.read()
        with open(self.scanner.json_report_file, encoding="utf-8") as report_file:
            json_report = json.load(report_file)

        output = text_report + json.dumps(json_report)
        for secret in (
            "errorsecret",
            "relative-secret",
            "findingsecret",
            "logsecret",
            "affected-secret",
            "evidence-secret",
        ):
            self.assertNotIn(secret, output)
        self.assertIn("?<redacted>", output)
        self.assertIn("structured_findings", json_report)
        self.assertEqual(
            json_report["findings"][0],
            "Potential path: https://example.test/login?<redacted>",
        )

    def test_nmap_passes_multiple_ips_separately_and_handles_ipv6(self):
        self.scanner.session.close()
        self.scanner = VulnScanner("https://example.test:8443", authorized=True, active=True)
        self.scanner.report_file = os.path.join(self.temp_dir.name, "report.txt")
        self.scanner.resolved_addresses = {"8.8.8.8", "2001:4860:4860::8888"}
        self.scanner.scope_policy.approve_initial_addresses(self.scanner.resolved_addresses)

        responses = [
            ProcessResult(0, "Nmap scan report for 8.8.8.8\n8443/tcp open https\n"),
            ProcessResult(0, "Nmap scan report for 2001:4860:4860::8888\n8443/tcp open https\n"),
        ]
        with patch.object(self.scanner, "check_tool_available", return_value=True), patch.object(
            self.scanner, "validate_dns_scope", return_value=self.scanner.resolved_addresses
        ), patch("scanner.run_bounded_process", side_effect=responses) as run_process:
            self.scanner.run_port_scan()

        self.assertEqual(run_process.call_count, 2)
        v4_cmd = run_process.call_args_list[0].args[0]
        v6_cmd = run_process.call_args_list[1].args[0]
        self.assertIn("-n", v4_cmd)
        self.assertNotIn("-6", v4_cmd)
        self.assertEqual(v4_cmd[-1], "8.8.8.8")
        self.assertIn("-6", v6_cmd)
        self.assertEqual(v6_cmd[-1], "2001:4860:4860::8888")
        self.assertEqual(len(self.scanner.structured_findings), 2)

    def test_dns_change_mid_scan_aborts_remaining_checks_and_writes_reports(self):
        with patch.object(self.scanner, "validate_target"), patch.object(
            self.scanner, "run_port_scan"
        ), patch.object(
            self.scanner,
            "analyze_tls",
            side_effect=ScopeViolation("Target DNS answers changed during the scan."),
        ), patch.object(self.scanner, "analyze_headers") as analyze_headers, patch.object(
            self.scanner, "run_directory_bruteforce"
        ) as dir_check:
            self.scanner._execute_full_scan()

        analyze_headers.assert_not_called()
        dir_check.assert_not_called()
        with open(self.scanner.json_report_file, encoding="utf-8") as report_file:
            report = json.load(report_file)
        self.assertIn("DNS answers changed", report["summary"]["aborted_reason"])

    def test_first_request_does_not_resolve_dns_twice_and_ip_literal_skips_subprocess(self):
        response = make_response(self.scanner.url, body=b"ok")
        fresh = VulnScanner("https://example.test", authorized=True)
        try:
            with patch.object(
                fresh, "resolve_target", return_value={"93.184.216.34"}
            ) as resolve_target, patch.object(
                fresh.session, "request", return_value=response
            ):
                fresh.request("GET", fresh.url)
            self.assertEqual(resolve_target.call_count, 1)
        finally:
            fresh.session.close()

        ip_scanner = VulnScanner("http://8.8.8.8", authorized=True)
        try:
            with patch("scanner.run_bounded_process") as run_process:
                self.assertEqual(ip_scanner.resolve_target(), {"8.8.8.8"})
            run_process.assert_not_called()
        finally:
            ip_scanner.session.close()

    def test_404_headers_insecure_csp_and_weak_hsts_are_inspected(self):
        response = make_response(
            self.scanner.url,
            status=404,
            headers={
                "Strict-Transport-Security": 'max-age="60"',
                "Content-Security-Policy": "default-src * 'unsafe-inline' 'unsafe-eval'; frame-ancestors *",
                "Referrer-Policy": "unsafe-url",
            },
        )
        with patch.object(self.scanner, "request", return_value=response):
            self.scanner.analyze_headers()

        titles = {finding.title for finding in self.scanner.structured_findings}
        self.assertIn("HSTS max-age is shorter than recommended baseline", titles)
        self.assertIn("clickjacking protection header absent or ineffective", titles)
        self.assertIn("Content-Security-Policy permits potentially unsafe directives", titles)
        self.assertIn("Referrer-Policy uses unsafe-url", titles)

    def test_bare_samesite_and_redirect_cookies_are_flagged_properly(self):
        redirect_hop = make_response(self.scanner.url, status=302)
        redirect_hop.cookies.set("redir_sess", "secret-val", rest={"SameSite": None})
        final = make_response(self.scanner.url, status=200)
        final.cookies.set("cross_cookie", "secret-val-2", rest={"SameSite": "None"})
        final.history = [redirect_hop]

        self.scanner.analyze_response_metadata(final)

        self.assertEqual(len(self.scanner.structured_findings), 2)
        by_name = {f.evidence["cookie_name"]: f for f in self.scanner.structured_findings}
        self.assertIn("Missing or invalid SameSite", by_name["redir_sess"].evidence["missing_attributes"])
        self.assertIn("SameSite=None requires Secure", by_name["cross_cookie"].evidence["missing_attributes"])

    def test_tls_checks_expired_deprecated_weak_cipher_and_verification_failure(self):
        past = (datetime.now(timezone.utc) - timedelta(days=2)).strftime("%b %d %H:%M:%S %Y GMT")
        tls = unittest.mock.Mock()
        tls.getpeercert.return_value = {
            "subject": ((("commonName", "example.test"),),),
            "issuer": ((("organizationName", "Example CA"),),),
            "notAfter": past,
        }
        tls.cipher.return_value = ("RC4-SHA", "TLSv1.0", 56)
        tls.version.return_value = "TLSv1"
        tls_context = unittest.mock.MagicMock()
        tls_context.wrap_socket.return_value.__enter__.return_value = tls

        with patch("scanner.ssl.create_default_context", return_value=tls_context), patch(
            "scanner.socket.create_connection"
        ), patch.object(
            self.scanner, "validate_dns_scope", return_value=self.scanner.resolved_addresses
        ):
            self.scanner.analyze_tls()

        titles = {finding.title for finding in self.scanner.structured_findings}
        self.assertIn("TLS certificate is expired", titles)
        self.assertIn("Deprecated TLS protocol negotiated", titles)
        self.assertIn("Weak TLS cipher suite negotiated", titles)

        self.scanner.structured_findings.clear()
        self.scanner._finding_ids.clear()
        failing_ctx = unittest.mock.MagicMock()
        failing_ctx.wrap_socket.side_effect = ssl.SSLCertVerificationError("expired")
        with patch("scanner.ssl.create_default_context", return_value=failing_ctx), patch(
            "scanner.socket.create_connection"
        ), patch.object(
            self.scanner, "validate_dns_scope", return_value=self.scanner.resolved_addresses
        ):
            self.scanner.analyze_tls()

        self.assertEqual(self.scanner.structured_findings[0].cwe, "CWE-295")
        self.assertEqual(self.scanner.structured_findings[0].severity, Severity.HIGH)

    def test_cors_null_origin_and_risky_options_methods_are_reported(self):
        def fake_request(method, url, **kwargs):
            origin = (kwargs.get("headers") or {}).get("Origin")
            if method == "OPTIONS":
                return make_response(url, headers={"Allow": "GET, OPTIONS, TRACE, PUT"})
            if origin == "null":
                return make_response(
                    url,
                    headers={
                        "Access-Control-Allow-Origin": "null",
                        "Access-Control-Allow-Credentials": "true",
                    },
                )
            return make_response(url)

        with patch.object(self.scanner, "request", side_effect=fake_request):
            self.scanner.analyze_cors()

        titles = {finding.title for finding in self.scanner.structured_findings}
        self.assertIn("CORS permits the null origin with credentials", titles)
        self.assertIn("Potentially risky HTTP methods advertised", titles)

    def test_discovery_soft_404_and_mixed_content_sri_and_error_disclosure(self):
        html_page = (
            b"<html><head>"
            b'<link rel="canonical" href="http://example.test/page">'
            b'<link rel="stylesheet" href="https://cdn.other.example/app.css">'
            b"</head><body>"
            b"<form action='http://example.test/submit'></form>"
            b"<p>password: required</p>"
            b"<script>const tok = 'ghp_1234567890abcdefghij1234567890abcd';</script>"
            b"Traceback (most recent call last):\n"
            b"</body></html>"
        )
        landing = make_response(self.scanner.url, body=html_page)
        with patch.object(
            self.scanner, "validate_dns_scope", return_value=self.scanner.resolved_addresses
        ), patch.object(self.scanner, "request", return_value=landing):
            self.scanner.analyze_dns_and_mixed_content()
            self.scanner.scan_for_secrets()
            self.scanner.analyze_error_disclosure()

        titles = {finding.title for finding in self.scanner.structured_findings}
        self.assertIn("HTTP resource referenced by an HTTPS page", titles)
        self.assertIn("External subresource lacks Subresource Integrity", titles)
        self.assertIn("Server error or debug trace indicator observed", titles)

        # Canonical link must not be flagged as mixed content, only the form action
        mixed = [f for f in self.scanner.structured_findings if f.category == FindingCategory.MIXED_CONTENT]
        self.assertEqual(len(mixed), 1)
        self.assertEqual(mixed[0].evidence["tag"], "form")

        # Non-secret 'password: required' ignored; synthetic GitHub token caught in inline script
        secrets = [f for f in self.scanner.structured_findings if f.category == FindingCategory.SECRET]
        self.assertEqual(len(secrets), 1)
        self.assertEqual(secrets[0].evidence["pattern"], "github_token")
        self.assertEqual(secrets[0].evidence["source_region"], "inline script")

    def test_redaction_strips_embedded_userinfo_and_queries(self):
        redacted = self.scanner.redact_sensitive_text(
            "Redirected to https://alice:p@ssword@other.example/cb?code=12345 contact security@example.com"
        )
        self.assertNotIn("alice", redacted)
        self.assertNotIn("p@ssword", redacted)
        self.assertNotIn("12345", redacted)
        self.assertIn("https://<redacted>@other.example/cb?<redacted>", redacted)
        self.assertIn("security@example.com", redacted)

    def test_end_to_end_local_loopback_scan_generates_all_report_formats(self):
        class FixtureHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/robots.txt":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/plain")
                    self.end_headers()
                    self.wfile.write(b"User-agent: *\nDisallow: /internal\n")
                    return
                if self.path == "/admin":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html>Admin</html>")
                    return
                if self.path == "/":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Server", "FixtureHTTP/1.0")
                    self.send_header("Set-Cookie", "prefs=dark; SameSite=Lax")
                    self.end_headers()
                    self.wfile.write(b"<html><body>Hello</body></html>")
                    return
                self.send_response(404)
                self.end_headers()

            def do_OPTIONS(self):
                self.send_response(204)
                self.send_header("Allow", "GET, OPTIONS, TRACE")
                self.end_headers()

            def log_message(self, _format_string, *_args):
                _ = (_format_string, _args)

        server = ThreadingHTTPServer(("127.0.0.1", 0), FixtureHandler)
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()

        with tempfile.TemporaryDirectory() as out_dir:
            scanner = VulnScanner(
                f"http://example.test:{server.server_port}/",
                authorized=True,
                active=True,
                output_dir=out_dir,
                report_formats=("txt", "json", "sarif", "md"),
                authorization_ref="CHG-42",
                assessor="sec-team",
            )
            scanner.resolved_addresses = {"127.0.0.1"}
            try:
                with patch.object(scanner, "validate_target"), patch.object(
                    scanner, "validate_dns_scope", return_value={"127.0.0.1"}
                ), patch.object(
                    scanner.scope_policy, "choose_approved_address", return_value="127.0.0.1"
                ), patch.object(
                    scanner, "check_tool_available", return_value=False
                ), patch("scanner.socket.create_connection", side_effect=OSError("closed")):
                    scanner.execute_full_scan()

                for path in (
                    scanner.report_file,
                    scanner.json_report_file,
                    scanner.sarif_report_file,
                    scanner.markdown_report_file,
                ):
                    self.assertTrue(os.path.isfile(path), f"Missing report {path}")

                with open(scanner.json_report_file, encoding="utf-8") as f:
                    json_data = json.load(f)
                with open(scanner.sarif_report_file, encoding="utf-8") as f:
                    sarif_data = json.load(f)

                self.assertEqual(json_data["summary"]["authorization_ref"], "CHG-42")
                self.assertEqual(json_data["summary"]["checks"]["headers"], "completed")
                self.assertEqual(json_data["summary"]["checks"]["tls"], "skipped (http)")
                self.assertGreaterEqual(json_data["summary"]["total_findings"], 5)
                self.assertEqual(sarif_data["version"], "2.1.0")
                self.assertEqual(
                    len(sarif_data["runs"][0]["results"]),
                    json_data["summary"]["total_findings"],
                )
            finally:
                scanner.session.close()
                server.shutdown()
                server.server_close()
                server_thread.join(timeout=2)

    def test_whitespace_only_headers_and_expired_security_txt_are_handled_safely(self):
        response = make_response(
            self.scanner.url,
            headers={
                "Server": "   ",
                "X-Powered-By": "   ",
                "X-Content-Type-Options": "   ",
                "Strict-Transport-Security": "   ",
                "Access-Control-Allow-Origin": "   ",
            },
        )
        with patch.object(self.scanner, "request", return_value=response):
            self.scanner.analyze_headers()
            self.scanner.analyze_cors()

        # No ValueError from empty evidence; whitespace X-Content-Type-Options/HSTS treated as missing
        titles = {f.title for f in self.scanner.structured_findings}
        self.assertIn("HSTS header absent or ineffective", titles)
        self.assertIn("X-Content-Type-Options header absent or ineffective", titles)

        self.scanner.structured_findings.clear()
        self.scanner._finding_ids.clear()
        sec_txt = make_response(
            self.scanner.url,
            body=b"Contact: mailto:sec@example.test\nExpires: 2020-01-01T00:00:00Z\n",
        )
        with patch.object(self.scanner, "request", return_value=sec_txt):
            self.scanner.analyze_discovery_files()
        self.assertTrue(
            any(f.title == "security.txt policy file is expired" for f in self.scanner.structured_findings)
        )

    def test_non_txt_report_format_does_not_create_txt_file(self):
        with tempfile.TemporaryDirectory() as out_dir:
            scanner = VulnScanner(
                "https://example.test",
                authorized=True,
                output_dir=out_dir,
                report_formats=("json", "sarif"),
            )
            try:
                with ExitStack() as stack:
                    stack.enter_context(patch.object(scanner, "validate_target"))
                    for method in (
                        "run_port_scan",
                        "analyze_tls",
                        "analyze_discovery_files",
                        "crawl_target",
                        "analyze_headers",
                        "analyze_cors",
                        "analyze_dns_and_mixed_content",
                        "scan_for_secrets",
                        "analyze_forms",
                        "analyze_javascript",
                        "discover_apis",
                        "run_sqlmap",
                        "run_directory_bruteforce",
                    ):
                        stack.enter_context(patch.object(scanner, method))
                    scanner.execute_full_scan()

                self.assertFalse(os.path.exists(scanner.report_file))
                self.assertTrue(os.path.isfile(scanner.json_report_file))
                self.assertTrue(os.path.isfile(scanner.sarif_report_file))
                self.assertFalse(os.path.exists(scanner.markdown_report_file))
            finally:
                scanner.session.close()

    def test_environment_proxies_and_explicit_proxies_cannot_redirect_traffic(self):
        class DirectOnlyHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"direct-pinned")

            def log_message(self, _format_string, *_args):
                _ = (_format_string, _args)

        server = ThreadingHTTPServer(("127.0.0.1", 0), DirectOnlyHandler)
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        scanner = VulnScanner(f"http://example.test:{server.server_port}/", authorized=True)
        scanner.resolved_addresses = {"127.0.0.1"}

        try:
            with patch.dict(
                os.environ,
                {"HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1"},
            ), patch.object(
                scanner, "validate_dns_scope", return_value={"127.0.0.1"}
            ), patch.object(
                scanner.scope_policy, "choose_approved_address", return_value="127.0.0.1"
            ):
                response = scanner.request("GET", scanner.url)
                self.assertEqual(response.text, "direct-pinned")

            with self.assertRaisesRegex(ScopeViolation, "Proxy connections are disabled"):
                scanner.request("GET", scanner.url, proxies={"http": "http://127.0.0.1:1"})
        finally:
            scanner.session.close()
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=2)

    def test_pinned_adapter_enforces_exact_origin_scheme_host_and_port(self):
        adapter = self.scanner.pinned_adapter
        adapter.set_pinned_address("93.184.216.34")
        for bad_url in (
            "http://example.test/",
            "https://example.test:8443/",
            "https://other.example/",
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(requests.exceptions.InvalidURL):
                    adapter.get_connection(bad_url)

    def test_dns_rebinding_during_redirect_stops_second_hop_before_sending(self):
        class RebindRedirectHandler(BaseHTTPRequestHandler):
            hits = 0

            def do_GET(self):
                type(self).hits += 1
                self.send_response(302)
                self.send_header("Location", "/next")
                self.end_headers()

            def log_message(self, _format_string, *_args):
                _ = (_format_string, _args)

        server = ThreadingHTTPServer(("127.0.0.1", 0), RebindRedirectHandler)
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        scanner = VulnScanner(f"http://example.test:{server.server_port}/", authorized=True)
        scanner.resolved_addresses = {"127.0.0.1"}
        scanner.scope_policy.approved_addresses = frozenset({"93.184.216.34"})

        try:
            with patch.object(
                scanner,
                "resolve_target",
                side_effect=[{"93.184.216.34"}, {"1.1.1.1"}],
            ), patch.object(
                scanner.scope_policy, "choose_approved_address", return_value="127.0.0.1"
            ):
                with self.assertRaisesRegex(ScopeViolation, "DNS answers changed"):
                    scanner.request("GET", scanner.url)
            self.assertEqual(RebindRedirectHandler.hits, 1)
        finally:
            scanner.session.close()
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=2)

    def test_redirect_escape_and_hop_limit_are_enforced_against_local_server(self):
        class EscapeRedirectHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/escape":
                    self.send_response(302)
                    self.send_header("Location", "https://outside.example/steal")
                    self.end_headers()
                    return
                if self.path == "/loop":
                    self.send_response(302)
                    self.send_header("Location", "/loop")
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()

            def log_message(self, _format_string, *_args):
                _ = (_format_string, _args)

        server = ThreadingHTTPServer(("127.0.0.1", 0), EscapeRedirectHandler)
        server_thread = threading.Thread(target=server.serve_forever, daemon=True)
        server_thread.start()
        scanner = VulnScanner(f"http://example.test:{server.server_port}/", authorized=True)
        scanner.resolved_addresses = {"127.0.0.1"}

        try:
            with patch.object(
                scanner, "validate_dns_scope", return_value={"127.0.0.1"}
            ), patch.object(
                scanner.scope_policy, "choose_approved_address", return_value="127.0.0.1"
            ):
                escaped = scanner.request("GET", f"http://example.test:{server.server_port}/escape")
                self.assertEqual(escaped.status_code, 302)
                self.assertEqual(scanner.http_request_count, 1)

                looped = scanner.request("GET", f"http://example.test:{server.server_port}/loop")
                self.assertEqual(looped.status_code, 302)
                self.assertEqual(len(looped.history), 3)
                self.assertEqual(scanner.http_request_count, 5)
        finally:
            scanner.session.close()
            server.shutdown()
            server.server_close()
            server_thread.join(timeout=2)

    def test_high_severity_finding_displaces_informational_at_cap_and_reports_truncation(self):
        for index in range(MAX_STRUCTURED_FINDINGS):
            self.scanner.record_finding(
                title=f"Info finding {index}",
                description="Low-priority observation.",
                category=FindingCategory.CONFIGURATION,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                evidence={"item": str(index)},
                expected_behavior="Expected.",
                observed_behavior="Observed.",
                potential_impact="Informational.",
                remediation="Review.",
                deduplication_key=str(index),
                legacy_message=f"Info legacy {index}",
            )

        self.assertTrue(
            self.scanner.record_finding(
                title="Critical security finding",
                description="High-priority finding must not be hidden by 500 info items.",
                category=FindingCategory.TLS,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                cwe="CWE-295",
                evidence={"status": "expired"},
                expected_behavior="Valid cert.",
                observed_behavior="Expired cert.",
                potential_impact="Verification fails.",
                remediation="Renew.",
                legacy_message="High TLS finding",
            )
        )
        self.assertEqual(len(self.scanner.structured_findings), MAX_STRUCTURED_FINDINGS)
        self.assertEqual(self.scanner.omitted_findings_count, 1)
        self.assertTrue(any(f.severity == Severity.HIGH for f in self.scanner.structured_findings))
        self.assertIn("High TLS finding", self.scanner.findings)

        self.scanner._write_reports()
        with open(self.scanner.json_report_file, encoding="utf-8") as report_file:
            report = json.load(report_file)
        self.assertTrue(report["summary"]["findings_truncated"])
        self.assertEqual(report["summary"]["omitted_findings_count"], 1)

    def test_relative_redirect_location_and_fragment_bearer_tokens_are_redacted(self):
        redirect_response = make_response(
            self.scanner.url,
            status=302,
            headers={"Location": "callback?code=relsecret123#access_token=fragsecret456"},
        )
        self.scanner.analyze_response_metadata(redirect_response)
        with open(self.scanner.report_file, encoding="utf-8") as report_file:
            log_text = report_file.read()
        self.assertNotIn("relsecret123", log_text)
        self.assertNotIn("fragsecret456", log_text)

        redacted = self.scanner.redact_sensitive_text(
            "Authorization: Bearer superSecretBearer99 https://example.test/cb?a=1#id_token=frag99"
        )
        self.assertNotIn("superSecretBearer99", redacted)
        self.assertNotIn("frag99", redacted)
        self.assertIn("Bearer <redacted>", redacted)
        self.assertIn("?<redacted>#<redacted>", redacted)
        self.assertEqual(self.scanner.redact_sensitive_text(redacted), redacted)


if __name__ == "__main__":
    unittest.main()
