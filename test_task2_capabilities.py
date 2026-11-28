import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import tempfile
import threading
import unittest
from unittest.mock import patch

import api_discovery
from findings import FindingCategory, Severity, ValidationStatus
from scanner import VulnScanner


class _LoopbackServerMixin:
    def start_fixture_server(self, handler_cls):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, thread

    @staticmethod
    def stop_fixture_server(server, thread):
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    @staticmethod
    def make_loopback_scanner(port: int, **kwargs) -> VulnScanner:
        defaults = dict(
            authorized=True,
            allow_private=True,
            report_formats=("json",),
        )
        defaults.update(kwargs)
        scanner = VulnScanner(f"http://example.test:{port}/", **defaults)
        scanner.resolved_addresses = {"127.0.0.1"}
        return scanner


class CrawlCapabilityTests(unittest.TestCase, _LoopbackServerMixin):
    def test_same_origin_crawl_discovers_links_forms_scripts_and_blocks_external(self):
        recorded_requests = []

        class AppHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                recorded_requests.append(("GET", self.path))
                if self.path == "/":
                    body = (
                        b"<html><body>"
                        b'<a href="/about">About</a>'
                        b'<a href="/docs?token=crawlsecret">Docs</a>'
                        b'<a href="/redir-external">Redirect Out</a>'
                        b'<a href="https://evil.external/exfil">External</a>'
                        b'<a href="http://127.0.0.1:9999/other-port">Other Port</a>'
                        b'<a href="mailto:sec@example.test">Mail</a>'
                        b'<script src="/static/app.js"></script>'
                        b'<script src="https://cdn.other.example/lib.js"></script>'
                        b'<form method="POST" action="/login">'
                        b'<input type="text" name="username">'
                        b'<input type="password" name="password">'
                        b"</form>"
                        b"</body></html>"
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/about":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b'<html><body><a href="/">Home</a><a href="/team">Team</a></body></html>')
                    return
                if self.path == "/docs?token=crawlsecret":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html><body><h1>Documentation</h1></body></html>")
                    return
                if self.path == "/team":
                    # Duplicate content hash matching /docs? wait keep distinct text
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html><body><h1>Team</h1></body></html>")
                    return
                if self.path == "/redir-external":
                    self.send_response(302)
                    self.send_header("Location", "https://evil.external/phish")
                    self.end_headers()
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self):
                recorded_requests.append(("POST", self.path))
                self.send_response(500)
                self.end_headers()

            def log_message(self, _fmt, *_args):
                _ = (_fmt, _args)

        server, thread = self.start_fixture_server(AppHandler)
        scanner = self.make_loopback_scanner(server.server_port, crawl_max_depth=2, crawl_max_pages=8)
        try:
            with patch.object(scanner, "validate_dns_scope", return_value={"127.0.0.1"}), patch.object(
                scanner.scope_policy, "choose_approved_address", return_value="127.0.0.1"
            ):
                scanner.crawl_target()
                scanner.analyze_forms()

            result = scanner._crawl_result
            self.assertIsNotNone(result)
            inspected_paths = [u.split("://", 1)[1].split("/", 1)[1] for u, _ in result.pages_inspected]
            self.assertIn("about", inspected_paths)
            self.assertIn("team", inspected_paths)
            # Forms and external URLs were never submitted/fetched
            self.assertTrue(all(method == "GET" for method, _ in recorded_requests))
            self.assertNotIn(("GET", "/login"), recorded_requests)
            self.assertGreaterEqual(result.skipped_external_urls_count, 2)
            self.assertEqual(len(result.forms), 1)
            self.assertEqual(result.forms[0].method, "POST")
            self.assertTrue(result.forms[0].has_password_input)
            self.assertIn("username", result.forms[0].input_names)
            self.assertEqual(result.same_origin_scripts, [f"http://example.test:{server.server_port}/static/app.js"])

            # Redaction & cleartext HTTP password form check
            self.assertFalse(any("crawlsecret" in f.description or "crawlsecret" in str(f.evidence) for f in scanner.structured_findings))
            pw_findings = [
                f for f in scanner.structured_findings if "password input" in f.title.lower()
            ]
            self.assertTrue(any(f.severity == Severity.MEDIUM and f.cwe == "CWE-319" for f in pw_findings))
        finally:
            scanner.session.close()
            self.stop_fixture_server(server, thread)

    def test_crawl_detects_loops_duplicate_content_and_truncates_at_depth_and_page_limits(self):
        class LoopHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/":
                    body = b'<html><body><a href="/a">A</a><a href="/dup-a">Dup</a></body></html>'
                elif self.path == "/a":
                    body = b'<html><body><a href="/b">B</a><a href="/">Back</a></body></html>'
                elif self.path == "/dup-a":
                    body = b'<html><body><a href="/b">B</a><a href="/">Back</a></body></html>'
                elif self.path == "/b":
                    body = b'<html><body><a href="/c">C</a></body></html>'
                else:
                    body = b"<html><body>Leaf</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _fmt, *_args):
                _ = (_fmt, _args)

        server, thread = self.start_fixture_server(LoopHandler)
        scanner = self.make_loopback_scanner(server.server_port, crawl_max_depth=1, crawl_max_pages=2)
        try:
            with patch.object(scanner, "validate_dns_scope", return_value={"127.0.0.1"}), patch.object(
                scanner.scope_policy, "choose_approved_address", return_value="127.0.0.1"
            ):
                scanner.crawl_target()

            result = scanner._crawl_result
            self.assertEqual(len(result.pages_inspected), 2)
            self.assertTrue(result.truncated_reasons)
            self.assertIn("truncated", scanner.check_statuses["crawl"])
            self.assertTrue(
                any("crawl reached configured bounds" in f.title.lower() for f in scanner.structured_findings)
            )
        finally:
            scanner.session.close()
            self.stop_fixture_server(server, thread)

        # Verify duplicate-content skipping when budget allows more pages
        server2, thread2 = self.start_fixture_server(LoopHandler)
        scanner2 = self.make_loopback_scanner(server2.server_port, crawl_max_depth=3, crawl_max_pages=10)
        try:
            with patch.object(scanner2, "validate_dns_scope", return_value={"127.0.0.1"}), patch.object(
                scanner2.scope_policy, "choose_approved_address", return_value="127.0.0.1"
            ):
                scanner2.crawl_target()

            self.assertGreaterEqual(scanner2._crawl_result.duplicate_content_skipped, 1)
            self.assertGreaterEqual(scanner2._crawl_result.duplicate_urls_skipped, 1)
        finally:
            scanner2.session.close()
            self.stop_fixture_server(server2, thread2)


class JSAnalysisCapabilityTests(unittest.TestCase, _LoopbackServerMixin):
    def test_static_js_and_sourcemap_analysis_enforces_limits_and_redacts_secrets(self):
        inline_map_json = json.dumps(
            {
                "version": 3,
                "sources": ["webpack:///src/inlineDebug.ts"],
                "sourcesContent": ["fetch('/api/v2/debug/metrics');"],
            }
        ).encode("utf-8")
        inline_map_b64 = base64.b64encode(inline_map_json).decode("ascii")
        main_map_json = json.dumps(
            {
                "version": 3,
                "sources": ["src/client.ts", "src/secrets.ts"],
                "sourcesContent": [
                    "const endpoint = '/api/v1/admin/users';",
                    "const devUrl = 'http://staging-api.internal:8080/health';",
                ],
            }
        ).encode("utf-8")
        oversized_js = b"console.log('x');\n" + (b"a" * (520 * 1024))

        gh_secret = "ghp_1234567890abcdef1234567890abcdef12"
        heuristic_secret = "mySyntheticClientSecretValue9876"

        class JSHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/":
                    html = (
                        "<html><body>"
                        f"<script>const nodeEnv = 'development';\nconst x = 1;\n//# sourceMappingURL=data:application/json;base64,{inline_map_b64}</script>"
                        '<script src="/static/main.js"></script>'
                        '<script src="/static/huge.js"></script>'
                        "</body></html>"
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(html)
                    return
                if self.path == "/static/main.js":
                    js_body = (
                        f"const githubTok = '{gh_secret}';\n"
                        f"const client_secret = '{heuristic_secret}';\n"
                        "const sample = 'YOUR_API_KEY_HERE_SAMPLE';\n"
                        "const route = '/api/v1/orders';\n"
                        "const dbg = process.env.DEBUG_MODE;\n"
                        "//# sourceMappingURL=/static/main.js.map\n"
                        "//# sourceMappingURL=https://evil.external/leak.js.map\n"
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript")
                    self.end_headers()
                    self.wfile.write(js_body)
                    return
                if self.path == "/static/main.js.map":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(main_map_json)
                    return
                if self.path == "/static/huge.js":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript")
                    self.end_headers()
                    self.wfile.write(oversized_js)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, _fmt, *_args):
                _ = (_fmt, _args)

        server, thread = self.start_fixture_server(JSHandler)
        scanner = self.make_loopback_scanner(server.server_port, max_js_files=6)
        try:
            with patch.object(scanner, "validate_dns_scope", return_value={"127.0.0.1"}), patch.object(
                scanner.scope_policy, "choose_approved_address", return_value="127.0.0.1"
            ):
                scanner.crawl_target()
                scanner.analyze_javascript()

            js_res = scanner._js_result
            self.assertIsNotNone(js_res)
            self.assertEqual(len(js_res.js_files_analyzed), 1)
            self.assertEqual(js_res.inline_scripts_analyzed, 1)
            self.assertEqual(len(js_res.source_maps_analyzed), 2)
            self.assertEqual(js_res.skipped_external_maps, 1)
            self.assertTrue(any("huge.js" in item for item in js_res.skipped_oversized_js))
            self.assertIn("/api/v1/orders", js_res.api_routes_found)
            self.assertIn("/api/v1/admin/users", js_res.api_routes_found)
            self.assertIn("/api/v2/debug/metrics", js_res.api_routes_found)

            # Never store any complete secret characters in findings or evidence
            serialized = json.dumps([f.to_dict() for f in scanner.structured_findings])
            self.assertNotIn(gh_secret, serialized)
            self.assertNotIn(heuristic_secret, serialized)

            # Distinguish high-signal secret vs heuristic secret
            js_secret_findings = [
                f for f in scanner.structured_findings if f.category == FindingCategory.SECRET
            ]
            tiers = {f.severity: f for f in js_secret_findings}
            self.assertIn(Severity.LOW, tiers)  # high-signal github token
            self.assertIn(Severity.INFORMATIONAL, tiers)  # heuristic secret
            self.assertEqual(tiers[Severity.LOW].validation_status, ValidationStatus.NEEDS_REVIEW)
        finally:
            scanner.session.close()
            self.stop_fixture_server(server, thread)


class APIDiscoveryCapabilityTests(unittest.TestCase, _LoopbackServerMixin):
    def test_openapi_json_and_yaml_discovery_without_invoking_endpoints(self):
        requested_paths = []
        json_spec = json.dumps(
            {
                "openapi": "3.0.1",
                "info": {"title": "Orders API", "version": "1.0"},
                "servers": [{"url": "http://api.example.test/v1"}],
                "paths": {
                    "/admin/users": {"get": {"summary": "List users"}},
                    "/orders/{id}": {
                        "get": {"security": [{"bearerAuth": []}]},
                        "delete": {},
                    },
                },
            }
        ).encode("utf-8")
        yaml_spec = (
            "openapi: 3.0.0\n"
            "info:\n"
            "  title: Legacy YAML API\n"
            "  version: '2.0'\n"
            "servers:\n"
            "  - url: https://api.example.test/v2\n"
            "paths:\n"
            "  /internal/reset:\n"
            "    post:\n"
            "      summary: Reset state\n"
            "  /status:\n"
            "    get:\n"
            "      security:\n"
            "        - apiKey: []\n"
        ).encode("utf-8")

        class APIHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                requested_paths.append(self.path)
                if self.path == "/openapi.json":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json_spec)
                    return
                if self.path == "/openapi.yaml":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/yaml")
                    self.end_headers()
                    self.wfile.write(yaml_spec)
                    return
                if self.path == "/swagger.json":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b"{not valid json")
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, _fmt, *_args):
                _ = (_fmt, _args)

        server, thread = self.start_fixture_server(APIHandler)
        # Verify built-in zero-dependency YAML subset parser works even without PyYAML
        scanner = self.make_loopback_scanner(server.server_port, max_api_specs=6)
        try:
            with patch.object(api_discovery, "yaml", None), patch.object(
                scanner, "validate_dns_scope", return_value={"127.0.0.1"}
            ), patch.object(scanner.scope_policy, "choose_approved_address", return_value="127.0.0.1"):
                scanner.discover_apis()

            api_res = scanner._api_result
            self.assertIsNotNone(api_res)
            self.assertEqual(len(api_res.specs_discovered), 2)
            self.assertEqual(api_res.total_routes_discovered, 4)
            self.assertEqual(len(api_res.malformed_specs), 1)
            # Discovered API routes were NEVER invoked
            self.assertNotIn("/admin/users", requested_paths)
            self.assertNotIn("/orders/{id}", requested_paths)
            self.assertNotIn("/internal/reset", requested_paths)
            self.assertNotIn("/status", requested_paths)

            titles = {f.title for f in scanner.structured_findings}
            self.assertTrue(any("OpenAPI/Swagger specification discovered" in t for t in titles))
            self.assertTrue(any("without declared authentication" in t for t in titles))
            self.assertTrue(any("sensitive route names" in t for t in titles))
            self.assertTrue(any("cleartext HTTP server" in t for t in titles))

            # Also verify safe_parse_api_spec handles malformed YAML under fallback parser cleanly
            bad_yaml_doc, bad_fmt = api_discovery.safe_parse_api_spec("paths:\n\tbad: [", content_type="application/yaml")
            self.assertIsNone(bad_yaml_doc)
            self.assertEqual(bad_fmt, "malformed_yaml")
        finally:
            scanner.session.close()
            self.stop_fixture_server(server, thread)


class MultiPagePassiveAndReportTests(unittest.TestCase, _LoopbackServerMixin):
    def test_multipage_aggregation_and_coverage_reports_in_all_formats(self):
        requested = []

        class MultiPageHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                requested.append(self.path)
                if self.path == "/":
                    body = (
                        b"<html><body>"
                        b'<a href="/login?token=urlsecret1">Login</a>'
                        b'<a href="/dashboard">Dashboard</a>'
                        b'<script src="/static/app.js"></script>'
                        b"</body></html>"
                    )
                elif self.path.startswith("/login"):
                    body = (
                        b"<html><body>"
                        b'<form method="GET" action="/auth"><input type="password" name="pwd"></form>'
                        b"<pre>Traceback (most recent call last):\nFile app.py</pre>"
                        b"</body></html>"
                    )
                elif self.path == "/dashboard":
                    body = (
                        b"<html><head>"
                        b'<script src="https://cdn.other.example/widget.js"></script>'
                        b"</head><body>Dashboard page</body></html>"
                    )
                elif self.path == "/static/app.js":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript")
                    self.send_header("Server", "MultiFixture/1.0")
                    self.end_headers()
                    self.wfile.write(b"fetch('/api/v1/profile');")
                    return
                elif self.path == "/openapi.json":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(
                        json.dumps(
                            {
                                "openapi": "3.0.0",
                                "info": {"title": "App API", "version": "1.0"},
                                "paths": {"/api/v1/profile": {"get": {"security": [{"jwt": []}]}}},
                            }
                        ).encode("utf-8")
                    )
                    return
                elif self.path == "/admin":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html>Admin</html>")
                    return
                else:
                    self.send_response(404)
                    self.end_headers()
                    return

                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Server", "MultiFixture/1.0")
                if self.path == "/dashboard":
                    self.send_header("Access-Control-Allow-Origin", "*")
                self.end_headers()
                self.wfile.write(body)

            def do_OPTIONS(self):
                self.send_response(204)
                self.end_headers()

            def log_message(self, _fmt, *_args):
                _ = (_fmt, _args)

        server, thread = self.start_fixture_server(MultiPageHandler)
        with tempfile.TemporaryDirectory() as out_dir:
            scanner = self.make_loopback_scanner(
                server.server_port,
                active=True,
                output_dir=out_dir,
                report_formats=("txt", "json", "sarif", "md"),
                max_requests=40,
            )
            try:
                with patch.object(scanner, "validate_target"), patch.object(
                    scanner, "validate_dns_scope", return_value={"127.0.0.1"}
                ), patch.object(
                    scanner.scope_policy, "choose_approved_address", return_value="127.0.0.1"
                ), patch.object(
                    scanner, "check_tool_available", return_value=False
                ), patch(
                    "scanner.socket.create_connection", side_effect=OSError("closed")
                ):
                    scanner.execute_full_scan()

                # CSP missing across 3 pages is grouped into 1 finding with affected_pages_count == "3"
                csp_missing = [
                    f
                    for f in scanner.structured_findings
                    if f.title == "CSP header absent or ineffective"
                ]
                self.assertEqual(len(csp_missing), 1)
                self.assertEqual(csp_missing[0].evidence.get("affected_pages_count"), "3")

                # Active path checks & OpenAPI discovery both executed without budget starvation
                self.assertIn("/openapi.json", requested)
                self.assertIn("/admin", requested)
                # Discovered API route was NOT invoked
                self.assertNotIn("/api/v1/profile", requested)

                with open(scanner.json_report_file, encoding="utf-8") as f:
                    json_data = json.load(f)
                with open(scanner.sarif_report_file, encoding="utf-8") as f:
                    sarif_data = json.load(f)
                with open(scanner.markdown_report_file, encoding="utf-8") as f:
                    md_text = f.read()
                with open(scanner.report_file, encoding="utf-8") as f:
                    txt_text = f.read()

                cov = json_data["summary"]["coverage"]
                self.assertEqual(cov["pages_inspected_count"], 3)
                self.assertEqual(cov["forms_discovered_count"], 1)
                self.assertEqual(cov["js_files_analyzed_count"], 1)
                self.assertEqual(cov["api_specs_discovered_count"], 1)
                self.assertEqual(cov["api_routes_discovered_count"], 1)
                self.assertIn(
                    "pages_inspected_count",
                    sarif_data["runs"][0]["invocations"][0]["properties"]["summary"]["coverage"],
                )
                self.assertIn("## Scan Coverage & Discovery Summary", md_text)
                self.assertIn("Discovery Coverage:", txt_text)
                self.assertIn("Scan Limitations:", txt_text)
                # Query parameter secret redacted everywhere
                self.assertNotIn("urlsecret1", json.dumps(json_data) + json.dumps(sarif_data) + md_text + txt_text)
            finally:
                scanner.session.close()
                self.stop_fixture_server(server, thread)

    def test_scan_budget_abort_still_writes_partial_coverage_report(self):
        scanner_ref = {}

        class TinyHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b'<html><body><a href="/p2">p2</a></body></html>')

            def log_message(self, _fmt, *_args):
                _ = (_fmt, _args)

        server, thread = self.start_fixture_server(TinyHandler)
        with tempfile.TemporaryDirectory() as out_dir:
            scanner = self.make_loopback_scanner(
                server.server_port,
                output_dir=out_dir,
                max_requests=4,
            )
            scanner_ref["scanner"] = scanner
            try:
                with patch.object(scanner, "validate_target"), patch.object(
                    scanner, "validate_dns_scope", return_value={"127.0.0.1"}
                ), patch.object(
                    scanner.scope_policy, "choose_approved_address", return_value="127.0.0.1"
                ):
                    scanner.execute_full_scan()

                self.assertTrue(os.path.isfile(scanner.json_report_file))
                with open(scanner.json_report_file, encoding="utf-8") as f:
                    json_data = json.load(f)
                self.assertIn("summary", json_data)
                self.assertLessEqual(scanner.http_request_count, 4)
            finally:
                scanner.session.close()
                self.stop_fixture_server(server, thread)


class Task3IntegrationRegressionTests(unittest.TestCase, _LoopbackServerMixin):
    def test_nested_script_resolution_malformed_links_and_api_hint_filtering(self):
        requested_paths = []

        class NestedAppHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                requested_paths.append(self.path)
                if self.path == "/":
                    body = (
                        b"<html><body>"
                        b'<a href="/app/panel">Panel</a>'
                        b'<a href="/api/delete-account">API Endpoint Link</a>'
                        b'<a href="http://example.test:99999/badport">Bad Port</a>'
                        b'<a href="http://[::1">Malformed URL</a>'
                        b"</body></html>"
                    )
                elif self.path == "/app/panel":
                    body = b'<html><body><script src="nested.js"></script></body></html>'
                elif self.path == "/app/nested.js":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript")
                    self.end_headers()
                    self.wfile.write(b"fetch('/api/v1/internal/health');")
                    return
                else:
                    self.send_response(404)
                    self.end_headers()
                    return

                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, _fmt, *_args):
                _ = (_fmt, _args)

        server, thread = self.start_fixture_server(NestedAppHandler)
        scanner = self.make_loopback_scanner(server.server_port, crawl_max_depth=2, crawl_max_pages=6)
        try:
            with patch.object(scanner, "validate_dns_scope", return_value={"127.0.0.1"}), patch.object(
                scanner.scope_policy, "choose_approved_address", return_value="127.0.0.1"
            ):
                scanner.crawl_target()
                scanner.analyze_javascript()
                scanner.discover_apis()

            # Nested relative <script src="nested.js"> on /app/panel resolved to /app/nested.js
            self.assertIn("/app/nested.js", requested_paths)
            self.assertTrue(any(u.endswith("/app/nested.js") for u in scanner._js_result.js_files_analyzed))
            # Regular /api/ endpoint links are not probed by API specification discovery
            self.assertEqual(
                [p for p in requested_paths if "delete-account" in p],
                ["/api/delete-account"],
            )
            self.assertNotIn("/api/v1/internal/health", requested_paths)
        finally:
            scanner.session.close()
            self.stop_fixture_server(server, thread)

    def test_yaml_unquoted_float_version_parsed_under_pyyaml_when_available(self):
        yaml_text = "swagger: 2.0\ninfo:\n  title: Numeric Ver API\npaths:\n  /health:\n    get:\n      responses:\n        '200':\n          description: ok\n"
        doc, fmt = api_discovery.safe_parse_api_spec(yaml_text, content_type="application/yaml")
        self.assertEqual(fmt, "yaml")
        self.assertIsNotNone(doc)
        summary = api_discovery._extract_spec_summary("https://example.test/swagger.yaml", fmt, doc)
        self.assertIsNotNone(summary)
        self.assertEqual(summary.endpoint_count, 1)
        self.assertIn("Swagger", summary.spec_version)

    def test_no_crawl_and_report_write_failure_behave_safely(self):
        class SimpleHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>Simple</body></html>")

            def do_OPTIONS(self):
                self.send_response(204)
                self.end_headers()

            def log_message(self, _fmt, *_args):
                _ = (_fmt, _args)

        server, thread = self.start_fixture_server(SimpleHandler)
        with tempfile.TemporaryDirectory() as tmp_dir:
            scanner = self.make_loopback_scanner(
                server.server_port,
                output_dir=tmp_dir,
                report_formats=("json",),
                enable_crawl=False,
                enable_js_analysis=False,
                enable_api_discovery=False,
            )
            blocking_file = os.path.join(tmp_dir, "not-a-directory")
            with open(blocking_file, "w", encoding="utf-8") as fh:
                fh.write("occupied")
            bad_scanner = self.make_loopback_scanner(
                server.server_port,
                output_dir=blocking_file,
                report_formats=("json",),
                enable_crawl=False,
                enable_js_analysis=False,
                enable_api_discovery=False,
            )
            try:
                with patch.object(scanner, "validate_target"), patch.object(
                    scanner, "validate_dns_scope", return_value={"127.0.0.1"}
                ), patch.object(
                    scanner.scope_policy, "choose_approved_address", return_value="127.0.0.1"
                ):
                    scanner.execute_full_scan()
                self.assertEqual(scanner.check_statuses["crawl"], "disabled")
                self.assertEqual(scanner.check_statuses["javascript"], "disabled")
                self.assertEqual(scanner.check_statuses["api_discovery"], "disabled")
                self.assertEqual(scanner.check_statuses["headers"], "completed")
                with open(scanner.json_report_file, encoding="utf-8") as f:
                    payload = json.load(f)
                self.assertEqual(payload["summary"]["coverage"]["pages_inspected_count"], 1)

                with patch.object(bad_scanner, "validate_target"), patch.object(
                    bad_scanner, "validate_dns_scope", return_value={"127.0.0.1"}
                ), patch.object(
                    bad_scanner.scope_policy, "choose_approved_address", return_value="127.0.0.1"
                ):
                    with self.assertRaises(OSError):
                        bad_scanner.execute_full_scan()
            finally:
                scanner.session.close()
                bad_scanner.session.close()
                self.stop_fixture_server(server, thread)


class FinalStrategicUpgradeTests(unittest.TestCase, _LoopbackServerMixin):
    def test_sitemap_seeding_safe_base_href_cookie_prefix_cache_control_api_and_comments(self):
        requested_paths = []
        comment_secret = "SyntheticHtmlCommentSecret999"
        uuid_token = "123e4567-e89b-12d3-a456-426614174000"

        class UpgradedHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                requested_paths.append(self.path)
                if self.path == "/sitemap.xml":
                    body = (
                        b'<?xml version="1.0" encoding="UTF-8"?>'
                        b"<urlset>"
                        b"<url><loc>/hidden-auth</loc></url>"
                        b"<url><loc>https://evil.external/blocked</loc></url>"
                        b"</urlset>"
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "application/xml")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Set-Cookie", "__Host-sid=val; Path=/custom")
                    self.send_header("Set-Cookie", "__Secure-tok=val; Path=/")
                    self.end_headers()
                    self.wfile.write(
                        (
                            "<html><head>"
                            '<base href="https://evil.external/">'
                            "</head><body>"
                            f"<!-- api_key = '{comment_secret}' -->"
                            f"<script>const token = '{uuid_token}';</script>"
                            '<a href="subpage">SameOriginRel</a>'
                            "</body></html>"
                        ).encode("utf-8")
                    )
                    return
                if self.path == "/hidden-auth":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(
                        b"<html><head><base href=\"/v2/\"></head><body>"
                        b'<script src="widget.js"></script>'
                        b'<form method="POST" action="login"><input type="password" name="pw"></form>'
                        b"</body></html>"
                    )
                    return
                if self.path == "/subpage":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html><body>Subpage</body></html>")
                    return
                if self.path == "/v2/widget.js":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/javascript")
                    self.end_headers()
                    self.wfile.write(b"console.log('ok');")
                    return
                if self.path == "/openapi.json":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(
                        json.dumps(
                            {
                                "openapi": "3.0.1",
                                "info": {"title": "Upgrade API", "version": "1.0"},
                                "servers": [{"url": "https://staging-api.internal/v1"}],
                                "components": {
                                    "securitySchemes": {
                                        "queryKey": {"type": "apiKey", "in": "query", "name": "api_key"},
                                        "legacyBasic": {"type": "http", "scheme": "basic"},
                                    }
                                },
                                "paths": {"/items": {"get": {"security": [{"queryKey": []}]}}},
                            }
                        ).encode("utf-8")
                    )
                    return
                self.send_response(404)
                self.end_headers()

            def do_OPTIONS(self):
                self.send_response(204)
                self.end_headers()

            def log_message(self, _fmt, *_args):
                _ = (_fmt, _args)

        server, thread = self.start_fixture_server(UpgradedHandler)
        with tempfile.TemporaryDirectory() as out_dir:
            scanner = self.make_loopback_scanner(
                server.server_port,
                output_dir=out_dir,
                report_formats=("json",),
                max_requests=40,
            )
            try:
                with patch.object(scanner, "validate_target"), patch.object(
                    scanner, "validate_dns_scope", return_value={"127.0.0.1"}
                ), patch.object(
                    scanner.scope_policy, "choose_approved_address", return_value="127.0.0.1"
                ):
                    scanner.execute_full_scan()

                # Sitemap seeded /hidden-auth and resolved <base href="/v2/"> widget.js
                self.assertIn("/hidden-auth", requested_paths)
                self.assertIn("/v2/widget.js", requested_paths)
                # External <base href="https://evil.external/"> was ignored so relative subpage stayed same-origin
                self.assertIn("/subpage", requested_paths)

                titles = {f.title for f in scanner.structured_findings}
                self.assertIn("Cookie security prefix contract violated", titles)
                self.assertIn("Page containing password form omits Cache-Control: no-store", titles)
                self.assertIn("API specification declares weak or query-string security scheme", titles)
                self.assertIn("API specification references internal or non-public server URLs", titles)

                # HTML comment secret detected (redacted) while UUID token_or_secret suppressed
                secret_findings = [f for f in scanner.structured_findings if f.category == FindingCategory.SECRET]
                self.assertTrue(any(f.evidence.get("source_region") == "html comment" for f in secret_findings))
                self.assertFalse(any(f.evidence.get("pattern") == "token_or_secret" for f in secret_findings))
                self.assertNotIn(comment_secret, json.dumps([f.to_dict() for f in scanner.structured_findings]))
            finally:
                scanner.session.close()
                self.stop_fixture_server(server, thread)


if __name__ == "__main__":
    unittest.main()
