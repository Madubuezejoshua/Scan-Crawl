import http.server
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import requests

from api_discovery import _extract_spec_summary, parse_safe_yaml_subset
from baseline import (
    compare_with_baseline,
    load_baseline,
    save_baseline,
)
from correlation import correlate_findings
from findings import Confidence, FindingCategory, Severity, ValidationStatus, create_finding
from js_analyzer import JSAnalysisResult, _inspect_js_text, run_js_analysis
from owasp import build_owasp_coverage_matrix, classify_finding_owasp
from reporting import (
    build_json_report,
    build_markdown_report,
    build_sarif_report,
    build_scan_summary,
    format_txt_footer,
)
from scanner import PinnedAddressAdapter, VulnScanner
from scope import ScopePolicy, ScopeViolation
import start
from subprocess_utils import run_bounded_process


def _make_finding(
    title: str,
    *,
    category: FindingCategory = FindingCategory.CONFIGURATION,
    severity: Severity = Severity.MEDIUM,
    confidence: Confidence = Confidence.HIGH,
    cwe: str = "CWE-693",
    url: str = "https://example.test/",
    method: str = "GET",
    validation: ValidationStatus = ValidationStatus.OBSERVED,
    evidence=None,
    dedup: str = "",
):
    return create_finding(
        title=title,
        description=f"Description for {title}",
        category=category,
        severity=severity,
        confidence=confidence,
        cwe=cwe,
        affected_url=url,
        http_method=method,
        evidence=evidence or {"detail": "observed value"},
        expected_behavior="Expected secure behavior",
        observed_behavior=f"Observed {title}",
        potential_impact="Potential impact",
        remediation=f"Remediate {title}",
        validation_status=validation,
        deduplication_key=dedup,
    )


class ScopeRegressionTests(unittest.TestCase):
    def test_ipv4_mapped_ipv6_public_and_private_cross_version_canonical(self):
        # Public IPv4-mapped IPv6 must be accepted even on Python <=3.11.9
        public_policy = ScopePolicy("https://example.test", authorized=True, allow_private=False)
        approved_pub = public_policy.approve_initial_addresses(["::ffff:93.184.216.34"])
        self.assertEqual(approved_pub, frozenset({"::ffff:93.184.216.34"}))

        # Private IPv4-mapped IPv6 blocked by default, accepted with allow_private=True
        # and formatted canonically as dotted-quad across Python 3.10-3.14
        blocked_priv = ScopePolicy("https://internal.test", authorized=True, allow_private=False)
        with self.assertRaisesRegex(ScopeViolation, "allow_private=True"):
            blocked_priv.approve_initial_addresses(["::ffff:0a00:0005"])

        allowed_priv = ScopePolicy("https://internal.test", authorized=True, allow_private=True)
        approved_priv = allowed_priv.approve_initial_addresses(["::ffff:0a00:0005"])
        self.assertEqual(approved_priv, frozenset({"::ffff:10.0.0.5"}))

        # Loopback and cloud metadata via IPv4-mapped IPv6 remain strictly blocked even with allow_private=True
        for dangerous in ("::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:0.1.2.3"):
            p = ScopePolicy("https://internal.test", authorized=True, allow_private=True)
            with self.assertRaises(ScopeViolation, msg=f"Expected {dangerous} to be blocked"):
                p.approve_initial_addresses([dangerous])

    def test_special_use_non_routable_networks_blocked_even_with_allow_private(self):
        special_ips = (
            "0.1.2.3",          # 0.0.0.0/8 (routes to localhost on Linux)
            "192.0.0.1",        # IETF Protocol Assignments
            "192.88.99.1",      # Deprecated 6to4 Relay Anycast
            "198.18.0.1",       # Benchmarking
            "240.0.0.1",        # Reserved future use
            "100.64.0.1",       # CGNAT
            "2001:2::1",        # IPv6 Benchmarking
            "2001:10::1",       # Deprecated ORCHID
            "2001:20::1",       # ORCHIDv2
            "::ffff:0:0:10.0.0.1",  # IPv4-translated RFC 2765
            "64:ff9b::10.0.0.1",    # NAT64
        )
        for ip_text in special_ips:
            for allow_private in (False, True):
                policy = ScopePolicy(
                    "https://example.test",
                    authorized=True,
                    allow_private=allow_private,
                )
                with self.assertRaises(
                    ScopeViolation,
                    msg=f"Special-use IP {ip_text} should be blocked (allow_private={allow_private})",
                ):
                    policy.approve_initial_addresses([ip_text])

    def test_explicit_rfc1918_and_ula_require_allow_private(self):
        for private_ip in ("10.0.0.5", "172.16.12.34", "192.168.1.10", "fd12:3456:789a::1"):
            blocked = ScopePolicy("https://internal.test", authorized=True, allow_private=False)
            with self.assertRaisesRegex(ScopeViolation, "allow_private=True"):
                blocked.approve_initial_addresses([private_ip])

            allowed = ScopePolicy("https://internal.test", authorized=True, allow_private=True)
            approved = allowed.approve_initial_addresses([private_ip])
            self.assertEqual(approved, frozenset({private_ip}))


class PosixSubprocessContainmentTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "POSIX process-group containment test")
    def test_orphaned_grandchild_killed_on_parent_exit_without_hanging(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pid_file = os.path.join(tmpdir, "grandchild.pid")
            script = (
                "import subprocess, sys, time\n"
                "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
                f"open({pid_file!r}, 'w').write(str(gc.pid))\n"
                "print('parent_done', flush=True)\n"
            )
            started = time.monotonic()
            result = run_bounded_process(
                [sys.executable, "-c", script],
                timeout=10.0,
                max_output_bytes=4096,
            )
            elapsed = time.monotonic() - started
            self.assertEqual(result.returncode, 0)
            self.assertIn("parent_done", result.output)
            # Previously hung for ~6 seconds waiting on stdout reader join
            self.assertLess(elapsed, 3.0)

            with open(pid_file, "r", encoding="utf-8") as handle:
                grandchild_pid = int(handle.read().strip())

            # Poll briefly for kernel reap after SIGKILL
            alive = True
            for _ in range(20):
                try:
                    os.kill(grandchild_pid, 0)
                    time.sleep(0.05)
                except ProcessLookupError:
                    alive = False
                    break
            self.assertFalse(alive, f"Grandchild PID {grandchild_pid} survived parent exit!")

    @unittest.skipUnless(os.name == "posix", "POSIX process-group timeout test")
    def test_timeout_kills_both_child_and_grandchild(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            pid_file = os.path.join(tmpdir, "gc_timeout.pid")
            script = (
                "import subprocess, sys, time\n"
                "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
                f"open({pid_file!r}, 'w').write(str(gc.pid))\n"
                "time.sleep(30)\n"
            )
            with self.assertRaises(subprocess.TimeoutExpired):
                run_bounded_process(
                    [sys.executable, "-c", script],
                    timeout=0.5,
                    max_output_bytes=4096,
                )
            with open(pid_file, "r", encoding="utf-8") as handle:
                grandchild_pid = int(handle.read().strip())
            alive = True
            for _ in range(20):
                try:
                    os.kill(grandchild_pid, 0)
                    time.sleep(0.05)
                except ProcessLookupError:
                    alive = False
                    break
            self.assertFalse(alive, f"Grandchild PID {grandchild_pid} survived timeout!")


class RealLocalTLSAndPinnedSocketTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("openssl") is not None, "openssl CLI required for local CA TLS test")
    def test_pinned_adapter_real_tls_sni_host_and_ca_enforcement(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            ca_key = os.path.join(tmpdir, "ca.key")
            ca_crt = os.path.join(tmpdir, "ca.crt")
            good_key = os.path.join(tmpdir, "good.key")
            good_csr = os.path.join(tmpdir, "good.csr")
            good_crt = os.path.join(tmpdir, "good.crt")
            good_ext = os.path.join(tmpdir, "good.ext")
            wrong_key = os.path.join(tmpdir, "wrong.key")
            wrong_csr = os.path.join(tmpdir, "wrong.csr")
            wrong_crt = os.path.join(tmpdir, "wrong.crt")
            wrong_ext = os.path.join(tmpdir, "wrong.ext")
            self_key = os.path.join(tmpdir, "self.key")
            self_crt = os.path.join(tmpdir, "self.crt")

            with open(good_ext, "w", encoding="utf-8") as f:
                f.write(
                    "basicConstraints=CA:FALSE\n"
                    "keyUsage=digitalSignature,keyEncipherment\n"
                    "extendedKeyUsage=serverAuth\n"
                    "subjectAltName=DNS:example.test\n"
                )
            with open(wrong_ext, "w", encoding="utf-8") as f:
                f.write(
                    "basicConstraints=CA:FALSE\n"
                    "keyUsage=digitalSignature,keyEncipherment\n"
                    "extendedKeyUsage=serverAuth\n"
                    "subjectAltName=DNS:other.test\n"
                )

            def run_ossl(args):
                subprocess.run(["openssl", *args], check=True, capture_output=True)

            # Generate local ephemeral CA with RFC 5280 extensions required by Python 3.13+ VERIFY_X509_STRICT
            run_ossl(
                [
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    ca_key,
                    "-out",
                    ca_crt,
                    "-days",
                    "2",
                    "-subj",
                    "/CN=LocalTestCA",
                    "-addext",
                    "basicConstraints=critical,CA:TRUE",
                    "-addext",
                    "keyUsage=critical,keyCertSign,cRLSign",
                ]
            )
            # Valid leaf cert for example.test signed by local CA
            run_ossl(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", good_key, "-out", good_csr, "-subj", "/CN=example.test"])
            run_ossl(["x509", "-req", "-in", good_csr, "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial", "-out", good_crt, "-days", "2", "-extfile", good_ext])
            # Wrong-hostname cert signed by local CA
            run_ossl(["req", "-newkey", "rsa:2048", "-nodes", "-keyout", wrong_key, "-out", wrong_csr, "-subj", "/CN=other.test"])
            run_ossl(["x509", "-req", "-in", wrong_csr, "-CA", ca_crt, "-CAkey", ca_key, "-CAcreateserial", "-out", wrong_crt, "-days", "2", "-extfile", wrong_ext])
            # Untrusted self-signed cert for example.test
            run_ossl(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", self_key, "-out", self_crt, "-days", "2", "-subj", "/CN=example.test", "-addext", "subjectAltName=DNS:example.test"])

            def start_tls_server(certfile, keyfile):
                observed = {"sni": None, "host": None}

                class Handler(http.server.BaseHTTPRequestHandler):
                    def do_GET(self):
                        observed["host"] = self.headers.get("Host")
                        self.send_response(200)
                        self.send_header("Content-Type", "text/plain")
                        self.end_headers()
                        self.wfile.write(b"ok-tls")

                    def log_message(self, *args):
                        pass

                server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)

                def sni_cb(sock, server_name, _ctx):
                    observed["sni"] = server_name

                ctx.sni_callback = sni_cb
                server.socket = ctx.wrap_socket(server.socket, server_side=True)
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                return server, thread, observed

            # 1. Valid CA-signed cert: pinned socket to 127.0.0.1 succeeds with SNI + Host preserved
            srv, th, obs = start_tls_server(good_crt, good_key)
            try:
                port = srv.server_address[1]
                session = requests.Session()
                session.trust_env = False
                adapter = PinnedAddressAdapter("example.test", target_scheme="https", target_port=port)
                adapter.set_pinned_address("127.0.0.1")
                session.mount("https://", adapter)
                try:
                    resp = session.get(
                        f"https://example.test:{port}/",
                        headers={"Host": f"example.test:{port}"},
                        verify=ca_crt,
                        timeout=5,
                    )
                    self.assertEqual(resp.status_code, 200)
                    self.assertEqual(resp.text, "ok-tls")
                    self.assertEqual(obs["sni"], "example.test")
                    self.assertEqual(obs["host"], f"example.test:{port}")
                finally:
                    session.close()
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=3)

            # 2. Wrong-hostname cert must be REJECTED (proving assert_hostname works over pinned IP)
            srv, th, _ = start_tls_server(wrong_crt, wrong_key)
            try:
                port = srv.server_address[1]
                session = requests.Session()
                session.trust_env = False
                adapter = PinnedAddressAdapter("example.test", target_scheme="https", target_port=port)
                adapter.set_pinned_address("127.0.0.1")
                session.mount("https://", adapter)
                try:
                    with self.assertRaises(requests.exceptions.SSLError):
                        session.get(
                            f"https://example.test:{port}/",
                            headers={"Host": f"example.test:{port}"},
                            verify=ca_crt,
                            timeout=5,
                        )
                finally:
                    session.close()
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=3)

            # 3. Untrusted self-signed cert must be REJECTED against our CA bundle
            srv, th, _ = start_tls_server(self_crt, self_key)
            try:
                port = srv.server_address[1]
                session = requests.Session()
                session.trust_env = False
                adapter = PinnedAddressAdapter("example.test", target_scheme="https", target_port=port)
                adapter.set_pinned_address("127.0.0.1")
                session.mount("https://", adapter)
                try:
                    with self.assertRaises(requests.exceptions.SSLError):
                        session.get(
                            f"https://example.test:{port}/",
                            headers={"Host": f"example.test:{port}"},
                            verify=ca_crt,
                            timeout=5,
                        )
                finally:
                    session.close()
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=3)


class ScannerHardeningRegressionTests(unittest.TestCase):
    def setUp(self):
        self.scanner = VulnScanner("https://EXAMPLE.TEST/App", authorized=True)
        self.scanner.resolved_addresses = {"93.184.216.34"}
        self.scanner.scope_policy.approve_initial_addresses(self.scanner.resolved_addresses)

    def tearDown(self):
        self.scanner.session.close()

    def test_uppercase_target_hostname_is_canonicalized(self):
        self.assertEqual(self.scanner.url, "https://example.test/App")
        self.assertEqual(self.scanner.report_target, "https://example.test/App")
        self.assertEqual(self.scanner.host_header, "example.test")

    def test_case_insensitive_host_header_is_stripped(self):
        captured = {}
        resp = requests.Response()
        resp.status_code = 200
        resp.url = "https://example.test/"
        resp._content = b"ok"
        resp._content_consumed = True

        def fake_request(method, url, **kwargs):
            captured["headers"] = kwargs.get("headers")
            return resp

        with patch.object(self.scanner, "validate_dns_scope", return_value=self.scanner.resolved_addresses):
            with patch.object(self.scanner.session, "request", side_effect=fake_request):
                self.scanner.request("GET", "https://example.test/", headers={"host": "evil.test", "X-Test": "1"})

        self.assertEqual(captured["headers"], {"X-Test": "1", "Host": "example.test"})
        self.assertNotIn("host", captured["headers"])

    def test_malformed_redirect_location_does_not_crash_request(self):
        resp = requests.Response()
        resp.status_code = 302
        resp.headers["Location"] = "http://[::1"
        resp.url = "https://example.test/"
        resp._content = b""
        resp._content_consumed = True

        with patch.object(self.scanner, "validate_dns_scope", return_value=self.scanner.resolved_addresses):
            with patch.object(self.scanner.session, "request", return_value=resp):
                result = self.scanner.request("GET", "https://example.test/")
        self.assertEqual(result.status_code, 302)

    def test_expanded_redaction_covers_basic_cookie_and_apikey_headers(self):
        self.assertEqual(
            self.scanner.redact_sensitive_text("Authorization: Basic dXNlcjpwYXNzMTIz"),
            "Authorization: Basic <redacted>",
        )
        self.assertEqual(
            self.scanner.redact_sensitive_text("Cookie: session=supersecret123; theme=dark"),
            "Cookie: <redacted>",
        )
        self.assertEqual(
            self.scanner.redact_sensitive_text("Set-Cookie: sid=abc999; HttpOnly"),
            "Set-Cookie: <redacted>",
        )
        self.assertEqual(
            self.scanner.redact_sensitive_text("X-Api-Key: sk_live_1234567890abcdef"),
            "X-Api-Key: <redacted>",
        )


class UpgradedJSAndAPITests(unittest.TestCase):
    def test_js_block_comment_sourcemap_template_routes_jwt_and_sinks(self):
        sample_js = """
        /*# sourceMappingURL=bundle.js.map */
        const r1 = fetch(`/api/v2/users/${userId}/profile`);
        const r2 = fetch("https://example.test/api/v1/orders");
        const x = new XMLHttpRequest(); x.open("GET", "/api/internal/metrics");
        const j = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        const db = "postgresql://svc:superSecretPass99@db.internal:5432/app";
        window.postMessage(payload, "*");
        el.innerHTML = userInput;
        """
        pol = ScopePolicy("https://example.test/", authorized=True)
        pol.approve_initial_addresses(["93.184.216.34"])

        js_resp = requests.Response()
        js_resp.status_code = 200
        js_resp.headers["Content-Type"] = "application/javascript"
        js_resp._content = sample_js.encode("utf-8")
        js_resp._content_consumed = True

        map_resp = requests.Response()
        map_resp.status_code = 200
        map_resp.headers["Content-Type"] = "application/json"
        map_resp._content = json.dumps({"version": 3, "sources": ["src/app.ts"], "mappings": "AAAA"}).encode("utf-8")
        map_resp._content_consumed = True

        requested = []

        def fake_req(method, url):
            requested.append(url)
            if url.endswith("bundle.js.map"):
                return map_resp
            return js_resp

        result = run_js_analysis(
            pages_inspected=(),
            same_origin_scripts=["https://example.test/static/bundle.js"],
            scope_policy=pol,
            request_fn=fake_req,
            remaining_budget_fn=lambda: 20,
            budget_exception_cls=RuntimeError,
            fatal_exceptions=(ScopeViolation,),
            is_placeholder_fn=lambda v: False,
        )
        self.assertEqual(len(result.source_maps_analyzed), 1)
        self.assertIn("/api/v2/users/{param}/profile", result.api_routes_found)
        self.assertIn("/api/v1/orders", result.api_routes_found)
        self.assertIn("/api/internal/metrics", result.api_routes_found)
        pattern_names = {m.pattern_name for m in result.secret_matches}
        self.assertIn("jwt_token", pattern_names)
        self.assertIn("connection_string_credentials", pattern_names)
        sink_names = {name for _, name in result.client_sink_observations}
        self.assertIn("postmessage_wildcard_origin", sink_names)
        self.assertIn("unsafe_dom_html_sink", sink_names)
        # Ensure discovered API routes were NEVER requested
        self.assertEqual(
            requested,
            [
                "https://example.test/static/bundle.js",
                "https://example.test/static/bundle.js.map",
            ],
        )

    def test_openapi_anonymous_empty_security_object_and_yaml_block_scalars(self):
        yaml_doc = """
openapi: 3.0.3
info:
  title: Orders API
  description: |
    Multi-line description
    that previously broke subset parser
  version: 2.0.0
servers:
  - url: https://api.example.test/v1
security:
  - bearerAuth: []
paths:
  /v1/admin/users:
    get:
      summary: Anonymous via empty security object
      security:
        - {}
  /v2/admin/mixed:
    post:
      summary: Optional auth
      security:
        - bearerAuth: []
        - {}
  /v2/broken:
    get:
      security:
        - missingScheme: []
components:
  securitySchemes:
    bearerAuth:
      type: http
      scheme: bearer
    legacyOAuth:
      type: oauth2
      flows:
        implicit:
          authorizationUrl: https://example.test/oauth
          scopes: {}
"""
        parsed = parse_safe_yaml_subset(yaml_doc)
        self.assertEqual(parsed["openapi"], "3.0.3")
        self.assertIn("Multi-line description", parsed["info"]["description"])

        summary = _extract_spec_summary("https://example.test/openapi.yaml", "yaml", parsed)
        self.assertIsNotNone(summary)
        self.assertIn("GET /v1/admin/users", summary.unauthenticated_endpoints)
        self.assertIn("POST /v2/admin/mixed", summary.unauthenticated_endpoints)
        self.assertIn("missingScheme", summary.undefined_security_schemes)
        self.assertTrue(any("implicit" in flow for flow in summary.deprecated_oauth_flows))
        self.assertEqual(set(summary.api_versions_detected), {"v1", "v2"})

    def test_swagger2_basepath_is_preserved(self):
        swagger = {
            "swagger": "2.0",
            "host": "example.test",
            "basePath": "/api/v2",
            "schemes": ["http"],
            "paths": {
                "/admin/export": {
                    "get": {"summary": "Export"},
                }
            },
        }
        summary = _extract_spec_summary("https://example.test/swagger.json", "json", swagger)
        self.assertIsNotNone(summary)
        self.assertIn("http://example.test/api/v2", summary.insecure_servers)
        self.assertIn("GET /api/v2/admin/export", summary.unauthenticated_endpoints)
        self.assertEqual(summary.api_versions_detected, ("v2",))


class CorrelationOwaspBaselineTests(unittest.TestCase):
    def test_correlation_and_owasp_matrix_and_reports(self):
        f1 = _make_finding(
            "Target uses cleartext HTTP",
            category=FindingCategory.TLS,
            severity=Severity.HIGH,
            cwe="CWE-319",
        )
        f2 = _make_finding(
            "Cookie missing Secure attribute",
            category=FindingCategory.COOKIE,
            severity=Severity.MEDIUM,
            cwe="CWE-614",
        )
        f3 = _make_finding(
            "Missing Content-Security-Policy header",
            category=FindingCategory.CONFIGURATION,
            severity=Severity.MEDIUM,
            cwe="CWE-693",
        )
        f4 = _make_finding(
            "Missing Subresource Integrity (SRI) on external script",
            category=FindingCategory.CONFIGURATION,
            severity=Severity.LOW,
            cwe="CWE-353",
        )
        findings = [f1, f2, f3, f4]

        corr = correlate_findings(
            findings,
            js_api_routes=["/api/v1/orders", "/api/v1/hidden-debug"],
            api_spec_routes=["/api/v1/orders"],
        )
        self.assertGreaterEqual(len(corr["clusters"]), 2)
        self.assertEqual(corr["js_to_api_spec_overlap"], ["/api/v1/orders"])
        self.assertEqual(corr["js_undocumented_api_routes"], ["/api/v1/hidden-debug"])

        owasp = build_owasp_coverage_matrix(
            active_checks_enabled=False,
            check_statuses={"headers": "completed", "tls": "completed"},
            findings=findings,
        )
        self.assertIn("NOT a compliance certification", owasp["disclaimer"])
        codes = {row["code"] for row in owasp["entries"]}
        self.assertIn("OWASP-A05:2021", codes)
        self.assertIn("OWASP-API2:2023", codes)
        self.assertIn("OWASP-A02:2021", classify_finding_owasp(f1))

        summary = build_scan_summary(
            structured_findings=findings,
            errors=[],
            http_requests=5,
            active_checks_enabled=False,
            resolved_addresses=["93.184.216.34"],
            correlation=corr,
            owasp_coverage=owasp,
        )
        sarif = build_sarif_report(
            target="https://example.test/",
            structured_findings=findings,
            summary=summary,
        )
        self.assertEqual(sarif["version"], "2.1.0")
        first_rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
        self.assertTrue(any(tag.startswith("OWASP-") for tag in first_rule["properties"]["tags"]))

        md = build_markdown_report(
            target="https://example.test/",
            structured_findings=findings,
            report_errors=[],
            summary=summary,
        )
        self.assertIn("## Correlated Root-Cause Clusters & Remediation Priorities", md)
        self.assertIn("## OWASP Coverage Matrix", md)

        json_doc = build_json_report(
            target="https://example.test/",
            report_findings=["f1"],
            structured_findings=findings,
            report_errors=[],
            summary=summary,
            max_http_requests=40,
            max_scan_seconds=600,
        )
        self.assertIn("owasp_tags", json_doc["structured_findings"][0])

    def test_baseline_save_sanitizes_evidence_and_detects_regressions(self):
        base_f1 = _make_finding(
            "Missing HSTS header",
            severity=Severity.LOW,
            evidence={"raw_header": "SECRET_EVIDENCE_SHOULD_NOT_BE_SAVED"},
        )
        base_f2 = _make_finding("Server header discloses version", severity=Severity.INFORMATIONAL)

        with tempfile.TemporaryDirectory() as tmpdir:
            baseline_file = os.path.join(tmpdir, "baseline.json")
            summary = build_scan_summary(
                structured_findings=[base_f1, base_f2],
                errors=[],
                http_requests=2,
                active_checks_enabled=False,
            )
            save_baseline(
                baseline_file,
                target="https://example.test/",
                structured_findings=[base_f1, base_f2],
                summary=summary,
            )
            with open(baseline_file, "r", encoding="utf-8") as handle:
                raw_text = handle.read()
            # Baseline MUST NOT store raw evidence blobs
            self.assertNotIn("SECRET_EVIDENCE_SHOULD_NOT_BE_SAVED", raw_text)
            self.assertNotIn('"evidence"', raw_text)

            loaded = load_baseline(baseline_file)
            # Current scan: base_f1 escalated Low -> High, base_f2 resolved, new_f3 added
            escalated_f1 = _make_finding("Missing HSTS header", severity=Severity.HIGH)
            new_f3 = _make_finding("Wildcard CORS policy", category=FindingCategory.CORS, severity=Severity.MEDIUM)
            diff = compare_with_baseline(
                current_findings=[escalated_f1, new_f3],
                baseline_data=loaded,
                current_target="https://example.test/",
            )
            self.assertTrue(diff["has_regressions"])
            self.assertEqual(diff["counts"]["new"], 1)
            self.assertEqual(diff["counts"]["resolved"], 1)
            self.assertEqual(diff["counts"]["escalated"], 1)
            self.assertEqual(diff["severity_changed"][0]["direction"], "escalated")

            # Verify TXT footer includes BASELINE COMPARISON
            diff_summary = build_scan_summary(
                structured_findings=[escalated_f1, new_f3],
                errors=[],
                http_requests=2,
                active_checks_enabled=False,
                baseline_diff=diff,
            )
            txt = format_txt_footer(
                report_findings=[],
                structured_findings=[escalated_f1, new_f3],
                report_errors=[],
                summary=diff_summary,
            )
            self.assertIn("BASELINE COMPARISON:", txt)
            self.assertIn("Regressions=YES", txt)

    def test_cli_fail_on_regression_requires_baseline(self):
        rc = start.main(["https://example.test", "--authorized", "--fail-on-regression", "--no-banner"])
        self.assertEqual(rc, 1)

    def test_end_to_end_local_http_baseline_and_regression_detection(self):
        state = {"include_cors_wildcard": False}

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("X-Content-Type-Options", "nosniff")
                if state["include_cors_wildcard"]:
                    self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(b"<html><body><h1>App</h1></body></html>")

            def do_OPTIONS(self):
                self.send_response(200)
                self.send_header("Allow", "GET, OPTIONS")
                self.end_headers()

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            target = f"http://example.test:{port}/"
            with tempfile.TemporaryDirectory() as tmpdir:
                baseline_path = os.path.join(tmpdir, "baseline.json")
                out1 = os.path.join(tmpdir, "run1")
                out2 = os.path.join(tmpdir, "run2")
                out3 = os.path.join(tmpdir, "run3")

                def fake_validate_target(self_scanner):
                    self_scanner.resolved_addresses = {"127.0.0.1"}
                    self_scanner.scope_policy.approved_addresses = frozenset({"127.0.0.1"})

                def fake_validate_dns(self_scanner):
                    return {"127.0.0.1"}

                with patch.object(VulnScanner, "validate_target", fake_validate_target), patch.object(
                    VulnScanner, "validate_dns_scope", fake_validate_dns
                ), patch.object(
                    ScopePolicy, "choose_approved_address", return_value="127.0.0.1"
                ):
                    # Run 1: save baseline
                    rc1 = start.main(
                        [
                            target,
                            "--authorized",
                            "--no-crawl",
                            "--no-js-analysis",
                            "--no-api-discovery",
                            "--format",
                            "json",
                            "--output-dir",
                            out1,
                            "--save-baseline",
                            baseline_path,
                            "--no-banner",
                        ]
                    )
                    self.assertEqual(rc1, 0)
                    self.assertTrue(os.path.isfile(baseline_path))

                    # Run 2: same target state -> zero regressions -> exit 0
                    rc2 = start.main(
                        [
                            target,
                            "--authorized",
                            "--no-crawl",
                            "--no-js-analysis",
                            "--no-api-discovery",
                            "--format",
                            "json,md",
                            "--output-dir",
                            out2,
                            "--baseline",
                            baseline_path,
                            "--fail-on-regression",
                            "--no-banner",
                        ]
                    )
                    self.assertEqual(rc2, 0)

                    # Run 3: introduce wildcard CORS regression -> exit 2
                    state["include_cors_wildcard"] = True
                    rc3 = start.main(
                        [
                            target,
                            "--authorized",
                            "--no-crawl",
                            "--no-js-analysis",
                            "--no-api-discovery",
                            "--format",
                            "json",
                            "--output-dir",
                            out3,
                            "--baseline",
                            baseline_path,
                            "--fail-on-regression",
                            "--no-banner",
                        ]
                    )
                    self.assertEqual(rc3, 2)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash") is not None, "POSIX bash syntax check")
    def test_install_sh_syntax_is_valid(self):
        install_script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "install.sh")
        completed = subprocess.run(["bash", "-n", install_script], capture_output=True, text=True)
        self.assertEqual(completed.returncode, 0, completed.stderr)


if __name__ == "__main__":
    unittest.main()
