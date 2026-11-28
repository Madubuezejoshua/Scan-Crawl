from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
import tempfile
import threading
import unittest
from unittest.mock import patch

import requests

from api_discovery import _extract_spec_summary, run_api_discovery
from app_intelligence import analyze_application_intelligence
from baseline import compare_with_baseline
from crawler import normalize_crawl_url, run_bounded_crawl
from findings import Confidence, FindingCategory, Severity, ValidationStatus, create_finding
from lifecycle import (
    LifecycleStatus,
    evaluate_finding_lifecycle,
    load_triage_ledger,
    record_scan_history,
)
from owasp import build_owasp_coverage_matrix
from profiles import get_profile, load_scan_config, resolve_effective_settings
from reporting import build_sarif_report, build_scan_summary
from scanner import VulnScanner
from scope import ScopePolicy
import start


def _make_response(url, *, status=200, headers=None, body="", method="GET", history=None):
    response = requests.Response()
    response.status_code = status
    response.url = url
    response.headers.update(headers or {})
    response._content = body.encode("utf-8") if isinstance(body, str) else body
    response._content_consumed = True
    response.request = requests.Request(method, url).prepare()
    response.history = list(history or ())
    return response


class Task2LooseEndRegressionTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_malformed_location_header_does_not_crash_headers_or_metadata(self):
        scanner = VulnScanner(
            "https://example.test/",
            authorized=True,
            output_dir=self.temp_dir.name,
        )
        try:
            bad_redirect = _make_response(
                scanner.url,
                status=302,
                headers={"Location": "http://[::1", "Content-Type": "text/html"},
                body="",
            )
            scanner.analyze_response_metadata(bad_redirect)
            with patch.object(scanner, "_inspected_pages", return_value=[(scanner.url, bad_redirect)]):
                scanner.analyze_headers()
            self.assertEqual(scanner.check_statuses.get("headers"), "completed")
        finally:
            scanner.session.close()

    def test_cookie_host_prefix_missing_explicit_path_and_hop_dedup_regression(self):
        scanner = VulnScanner(
            "https://example.test/",
            authorized=True,
            output_dir=self.temp_dir.name,
        )
        try:
            # Raw Set-Cookie omitting Path=/ on __Host- must fail contract even on root URL!
            hop1 = _make_response(
                "https://example.test/",
                status=302,
                headers={
                    "Location": "https://example.test/home",
                    "Set-Cookie": "session=ok; Secure; HttpOnly; SameSite=Lax",
                },
            )
            final = _make_response(
                "https://example.test/home",
                status=200,
                headers={
                    "Set-Cookie": (
                        "session=weak; Path=/, "
                        "__Host-auth=abc; Secure; HttpOnly; SameSite=Lax"
                    ),
                },
                history=[hop1],
            )
            scanner.analyze_response_metadata(final)

            prefix_findings = [
                f for f in scanner.structured_findings
                if f.title == "Cookie security prefix contract violated"
            ]
            self.assertEqual(len(prefix_findings), 1)
            self.assertIn("__Host- requires Path=/", prefix_findings[0].evidence["prefix_violations"])

            # Hop 2's insecure 'session' cookie must NOT be masked by Hop 1's secure 'session' cookie
            session_findings = [
                f for f in scanner.structured_findings
                if f.category == FindingCategory.COOKIE
                and f.evidence.get("cookie_name") == "session"
            ]
            self.assertEqual(len(session_findings), 1)
            self.assertIn("Missing Secure", session_findings[0].evidence["missing_attributes"])
        finally:
            scanner.session.close()

    def test_multi_header_csp_report_only_and_hsts_preload_prerequisites(self):
        scanner = VulnScanner(
            "https://example.test/",
            authorized=True,
            output_dir=self.temp_dir.name,
        )
        try:
            # 1. Comma-separated multi-header CSP with unsafe directive in second policy
            resp_multi_csp = _make_response(
                scanner.url,
                headers={
                    "Strict-Transport-Security": "max-age=16000000; preload",
                    "Content-Security-Policy": "default-src 'self', script-src 'self' 'unsafe-eval'",
                    "X-Content-Type-Options": "nosniff",
                    "X-Frame-Options": "DENY",
                    "Referrer-Policy": "strict-origin-when-cross-origin",
                    "Permissions-Policy": "geolocation=()",
                },
                body="<html><body>ok</body></html>",
            )
            with patch.object(scanner, "_inspected_pages", return_value=[(scanner.url, resp_multi_csp)]):
                scanner.analyze_headers()

            titles = {f.title for f in scanner.structured_findings}
            self.assertIn("Content-Security-Policy permits potentially unsafe directives", titles)
            self.assertIn("HSTS preload directive missing required prerequisites", titles)

            # 2. Report-Only CSP noted in evidence when enforcing CSP is absent
            scanner2 = VulnScanner(
                "https://example.test/",
                authorized=True,
                output_dir=self.temp_dir.name,
            )
            try:
                resp_ro = _make_response(
                    scanner2.url,
                    headers={
                        "Content-Security-Policy-Report-Only": "default-src 'self'",
                        "X-Content-Type-Options": "nosniff",
                        "X-Frame-Options": "DENY",
                    },
                    body="<html><body>ro</body></html>",
                )
                with patch.object(scanner2, "_inspected_pages", return_value=[(scanner2.url, resp_ro)]):
                    scanner2.analyze_headers()
                csp_missing = [
                    f for f in scanner2.structured_findings
                    if f.title == "CSP header absent or ineffective"
                ]
                self.assertEqual(len(csp_missing), 1)
                self.assertEqual(csp_missing[0].evidence.get("report_only_present"), "true")
            finally:
                scanner2.session.close()
        finally:
            scanner.session.close()

    def test_cors_prefix_bypass_and_missing_vary_origin_detection(self):
        scanner = VulnScanner(
            "https://example.test/",
            authorized=True,
            output_dir=self.temp_dir.name,
        )
        try:
            def fake_request(method, url, **kwargs):
                origin = (kwargs.get("headers") or {}).get("Origin", "")
                if origin.startswith("https://example.test"):
                    return _make_response(
                        url,
                        method=method,
                        headers={
                            "Access-Control-Allow-Origin": origin,
                            "Access-Control-Allow-Credentials": "true",
                        },
                    )
                return _make_response(url, method=method, headers={})

            with patch.object(scanner, "request", side_effect=fake_request):
                scanner.analyze_cors()

            titles = {f.title for f in scanner.structured_findings}
            self.assertIn("CORS reflected the test origin with credentials", titles)
            self.assertIn("Dynamic CORS response omits Vary: Origin", titles)
        finally:
            scanner.session.close()

    def test_crawler_dot_segments_and_ipv4_mapped_ipv6_canonicalization(self):
        policy = ScopePolicy("http://[::ffff:10.0.0.5]/", authorized=True, allow_private=True)
        norm_dot, ext = normalize_crawl_url(
            "http://[::ffff:10.0.0.5]/a/b/page",
            "../c/./item",
            policy,
        )
        self.assertFalse(ext)
        self.assertEqual(norm_dot, "http://[::ffff:10.0.0.5]/a/c/item")

        scanner = VulnScanner("http://[::ffff:10.0.0.5]/", authorized=True, allow_private=True)
        try:
            scanner.pinned_adapter.set_pinned_address("::ffff:10.0.0.5")
            self.assertEqual(scanner.pinned_adapter.pinned_address, "::ffff:10.0.0.5")
        finally:
            scanner.session.close()

    def test_reserved_requests_reclaims_cors_budget_after_cors_completes(self):
        scanner = VulnScanner("https://example.test/", authorized=True, max_requests=30)
        try:
            scanner._in_full_scan = True
            before_cors = scanner._reserved_downstream_requests("javascript")
            scanner.check_statuses["cors"] = "completed"
            after_cors = scanner._reserved_downstream_requests("javascript")
            self.assertEqual(before_cors - after_cors, 3)
        finally:
            scanner.session.close()

    def test_baseline_fallback_does_not_collide_for_distinct_same_title_findings(self):
        f1 = create_finding(
            title="Cookie security attributes missing",
            description="Cookie 1",
            category=FindingCategory.COOKIE,
            severity=Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            cwe=None,
            affected_url="https://example.test/",
            http_method="GET",
            evidence={"cookie_name": "a"},
            expected_behavior="Secure.",
            observed_behavior="Missing.",
            potential_impact="Low.",
            remediation="Fix.",
            deduplication_key="a::/",
        )
        f2 = create_finding(
            title="Cookie security attributes missing",
            description="Cookie 2",
            category=FindingCategory.COOKIE,
            severity=Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            cwe=None,
            affected_url="https://example.test/",
            http_method="GET",
            evidence={"cookie_name": "b"},
            expected_behavior="Secure.",
            observed_behavior="Missing.",
            potential_impact="Low.",
            remediation="Fix.",
            deduplication_key="b::/",
        )
        baseline_data = {
            "target": "https://example.test/",
            "findings": [
                {
                    "finding_id": f1.finding_id,
                    "title": f1.title,
                    "category": f1.category.value,
                    "severity": f1.severity.value,
                    "confidence": f1.confidence.value,
                    "cwe": None,
                    "affected_url": f1.affected_url,
                    "http_method": "GET",
                    "validation_status": "observed",
                }
            ],
        }
        diff = compare_with_baseline(
            current_findings=[f1, f2],
            baseline_data=baseline_data,
            current_target="https://example.test/",
        )
        self.assertEqual(diff["counts"]["unchanged"], 1)
        self.assertEqual(diff["counts"]["new"], 1)

    def test_owasp_matrix_matches_javascript_and_truncated_completed_statuses(self):
        matrix = build_owasp_coverage_matrix(
            active_checks_enabled=False,
            check_statuses={"javascript": "completed (truncated)", "headers": "completed"},
            findings=[],
        )
        by_code = {row["code"]: row for row in matrix["entries"]}
        self.assertEqual(by_code["OWASP-API9:2023"]["status"], "implemented")
        self.assertIn("OWASP-API4:2023", by_code)

    def test_api_discovery_ipv6_internal_server_and_dedup_candidates(self):
        doc = {
            "openapi": "3.0.3",
            "info": {"title": "IPv6 API"},
            "servers": [{"url": "http://[::1]:8080/v1"}],
            "paths": {"/health": {"get": {"responses": {"200": {"description": "ok"}}}}},
        }
        summary = _extract_spec_summary("https://example.test/openapi.json", "json", doc)
        self.assertIsNotNone(summary)
        self.assertIn("http://[::1]:8080/v1", summary.internal_servers)

        seen_urls = []
        policy = ScopePolicy("https://example.test/", authorized=True)

        def fake_req(method, url, **kwargs):
            seen_urls.append(url)
            return _make_response(url, status=404, body="")

        run_api_discovery(
            base_url="https://example.test/",
            scope_policy=policy,
            request_fn=fake_req,
            remaining_budget_fn=lambda: 20,
            budget_exception_cls=RuntimeError,
            fatal_exceptions=(),
            extra_hints=["/./openapi.json#top", "/openapi.json"],
            max_specs=10,
        )
        self.assertEqual(seen_urls.count("https://example.test/openapi.json"), 1)


class ProfilesAndConfigTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_profiles_and_config_precedence_and_forbidden_authorized(self):
        ci_prof = get_profile("ci")
        self.assertEqual(ci_prof.report_formats, ("json", "sarif"))
        self.assertTrue(ci_prof.no_banner)

        bad_cfg_path = os.path.join(self.temp_dir.name, "bad.json")
        with open(bad_cfg_path, "w", encoding="utf-8") as fh:
            json.dump({"authorized": True}, fh)
        with self.assertRaises(ValueError):
            load_scan_config(bad_cfg_path)

        over_limit_path = os.path.join(self.temp_dir.name, "over.json")
        with open(over_limit_path, "w", encoding="utf-8") as fh:
            json.dump({"max_requests": 999}, fh)
        with self.assertRaises(ValueError):
            load_scan_config(over_limit_path)

        good_cfg_path = os.path.join(self.temp_dir.name, "good.json")
        with open(good_cfg_path, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "profile": "quick",
                    "max_pages": 6,
                    "report_formats": ["json", "md"],
                    "authorization_ref": "CHG-2026-99",
                },
                fh,
            )
        cfg = load_scan_config(good_cfg_path)
        effective = resolve_effective_settings(
            config_data=cfg,
            cli_overrides={"max_pages": 10},
        )
        self.assertEqual(effective["profile"], "quick")
        self.assertEqual(effective["max_requests"], 18)  # from quick profile
        self.assertEqual(effective["max_pages"], 10)  # CLI overrides config
        self.assertEqual(effective["report_formats"], ("json", "md"))
        self.assertEqual(effective["authorization_ref"], "CHG-2026-99")


class LifecycleTriageAndHistoryTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.temp_dir.cleanup()

    def _sample_finding(self, title: str, severity=Severity.MEDIUM):
        return create_finding(
            title=title,
            description="Sample finding.",
            category=FindingCategory.CONFIGURATION,
            severity=severity,
            confidence=Confidence.HIGH,
            cwe="CWE-693",
            affected_url="https://example.test/",
            http_method="GET",
            evidence={"key": "value"},
            expected_behavior="Hardened.",
            observed_behavior="Not hardened.",
            potential_impact="Medium.",
            remediation="Fix.",
        )

    def test_risk_acceptance_active_vs_expired_and_sarif_suppressions(self):
        f_active = self._sample_finding("Active accepted finding", Severity.MEDIUM)
        f_expired = self._sample_finding("Expired accepted finding", Severity.HIGH)
        now = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)

        triage_path = os.path.join(self.temp_dir.name, "triage.json")
        with open(triage_path, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "entries": [
                        {
                            "finding_id": f_active.finding_id,
                            "status": "accepted_risk",
                            "reason": "Mitigated by edge WAF rule",
                            "approved_by": "sec-lead@example.org",
                            "ticket": "SEC-101",
                            "expires_at": (now + timedelta(days=30)).isoformat(),
                        },
                        {
                            "finding_id": f_expired.finding_id,
                            "status": "accepted_risk",
                            "reason": "Temporary exception",
                            "approved_by": "sec-lead@example.org",
                            "expires_at": (now - timedelta(days=1)).isoformat(),
                        },
                    ]
                },
                fh,
            )

        triage = load_triage_ledger(triage_path)
        lifecycle = evaluate_finding_lifecycle(
            structured_findings=[f_active, f_expired],
            triage_entries=triage,
            now=now,
        )
        self.assertEqual(lifecycle["accepted_risk_count"], 1)
        self.assertEqual(lifecycle["expired_acceptances_count"], 1)
        self.assertEqual(lifecycle["finding_states"][f_active.finding_id]["status"], LifecycleStatus.ACCEPTED_RISK.value)
        self.assertEqual(lifecycle["finding_states"][f_expired.finding_id]["status"], LifecycleStatus.REOPENED.value)

        # Verify CI threshold excludes active accepted_risk but STILL triggers on expired acceptance
        suppressed_ids = set(lifecycle["accepted_risk_ids"])
        self.assertFalse(start.exceeds_fail_threshold([f_active], "medium", suppressed_finding_ids=suppressed_ids))
        self.assertTrue(start.exceeds_fail_threshold([f_active, f_expired], "high", suppressed_finding_ids=suppressed_ids))

        # Verify SARIF 2.1.0 includes valid suppression object on accepted_risk finding only
        summary = build_scan_summary(
            structured_findings=[f_active, f_expired],
            errors=[],
            http_requests=2,
            active_checks_enabled=False,
            lifecycle=lifecycle,
        )
        sarif = build_sarif_report(
            target="https://example.test/",
            structured_findings=[f_active, f_expired],
            summary=summary,
        )
        by_fid = {r["properties"]["finding_id"]: r for r in sarif["runs"][0]["results"]}
        self.assertIn("suppressions", by_fid[f_active.finding_id])
        self.assertEqual(by_fid[f_active.finding_id]["suppressions"][0]["kind"], "external")
        self.assertEqual(by_fid[f_active.finding_id]["suppressions"][0]["status"], "accepted")
        self.assertNotIn("suppressions", by_fid[f_expired.finding_id])

    def test_scan_history_tracks_resolved_and_reopened_transitions(self):
        f1 = self._sample_finding("Finding One", Severity.LOW)
        f2 = self._sample_finding("Finding Two", Severity.MEDIUM)
        hist_dir = os.path.join(self.temp_dir.name, "history")

        # Run 1: f1 and f2 detected
        lc1 = evaluate_finding_lifecycle(structured_findings=[f1, f2])
        s1 = build_scan_summary(structured_findings=[f1, f2], errors=[], http_requests=3, active_checks_enabled=False, lifecycle=lc1)
        h1 = record_scan_history(
            history_dir=hist_dir,
            target_key="example_test_443",
            target_url="https://example.test/",
            structured_findings=[f1, f2],
            lifecycle_summary=lc1,
            summary=s1,
        )
        self.assertEqual(h1["trend"], "first_run")
        self.assertEqual(h1["total_runs"], 1)

        # Run 2: f2 resolved
        from lifecycle import load_scan_history
        prior2 = load_scan_history(hist_dir, "example_test_443")
        lc2 = evaluate_finding_lifecycle(structured_findings=[f1], history_data=prior2)
        self.assertEqual(lc2["resolved_count"], 1)
        s2 = build_scan_summary(structured_findings=[f1], errors=[], http_requests=3, active_checks_enabled=False, lifecycle=lc2)
        h2 = record_scan_history(
            history_dir=hist_dir,
            target_key="example_test_443",
            target_url="https://example.test/",
            structured_findings=[f1],
            lifecycle_summary=lc2,
            summary=s2,
        )
        self.assertEqual(h2["trend"], "improved")
        self.assertEqual(h2["delta_total_findings"], -1)

        # Run 3: f2 reappears -> must be marked REOPENED!
        prior3 = load_scan_history(hist_dir, "example_test_443")
        lc3 = evaluate_finding_lifecycle(structured_findings=[f1, f2], history_data=prior3)
        self.assertEqual(lc3["reopened_count"], 1)
        self.assertEqual(lc3["finding_states"][f2.finding_id]["status"], LifecycleStatus.REOPENED.value)


class AppIntelligenceAndLiveEndToEndTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_passive_app_intelligence_fingerprinting_sri_and_header_inconsistency(self):
        policy = ScopePolicy("https://example.test/", authorized=True)
        home = _make_response(
            "https://example.test/",
            headers={
                "Server": "nginx/1.25.3",
                "X-Powered-By": "Express",
                "Content-Type": "text/html",
                "Strict-Transport-Security": "max-age=31536000",
                "Content-Security-Policy": "default-src 'self'",
                "X-Content-Type-Options": "nosniff",
                "Set-Cookie": "connect.sid=abc; Secure; HttpOnly; SameSite=Lax",
                "Cache-Control": "public, max-age=60",
            },
            body=(
                '<html><head><meta name="generator" content="CustomCMS 4.2">'
                '<script src="https://cdn.example.org/app.js" integrity="sha384-abc"></script>'
                '<script src="https://analytics.example.net/track.js"></script>'
                '</head><body><div id="__NEXT_DATA__">{}</div></body></html>'
            ),
        )
        subpage = _make_response(
            "https://example.test/login",
            headers={
                "Server": "nginx/1.25.3",
                "Content-Type": "text/html",
                # Intentionally omits CSP and HSTS to trigger inconsistency detection!
                "X-Content-Type-Options": "nosniff",
            },
            body="<html><body>Login</body></html>",
        )
        intel = analyze_application_intelligence(
            pages_inspected=[("https://example.test/", home), ("https://example.test/login", subpage)],
            scope_policy=policy,
            target_is_https=True,
        )
        tech_names = {t["name"] for t in intel.technologies}
        self.assertIn("nginx", tech_names)
        self.assertIn("Express (Node.js)", tech_names)
        self.assertIn("Next.js", tech_names)
        self.assertIn("CustomCMS 4.2", tech_names)
        self.assertEqual(intel.sri_total_external_assets, 2)
        self.assertEqual(intel.sri_protected_assets, 1)
        self.assertEqual(intel.sri_coverage_percent, 50.0)
        inconsistent_headers = {h.header_name for h in intel.header_inconsistencies}
        self.assertIn("Content-Security-Policy", inconsistent_headers)
        self.assertIn("Strict-Transport-Security", inconsistent_headers)
        self.assertEqual(intel.uncached_sensitive_responses, ["https://example.test/"])

    def test_end_to_end_local_server_profile_csrf_intelligence_and_history(self):
        class AppHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/":
                    body = (
                        b'<html><head><meta name="generator" content="DemoPortal 1.0">'
                        b'<script src="https://cdn.thirdparty.example/lib.js"></script></head>'
                        b'<body><a href="/account">Account</a>'
                        b'<form method="POST" action="/account/update"><input name="email"></form>'
                        b"</body></html>"
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Server", "nginx/1.24.0")
                    self.send_header("Content-Security-Policy", "default-src 'self'")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("X-Frame-Options", "DENY")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/account":
                    body = b"<html><body><h1>Account</h1></body></html>"
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    # Missing CSP on /account -> triggers inconsistency finding!
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/openapi.json":
                    spec = json.dumps(
                        {
                            "openapi": "3.0.3",
                            "info": {"title": "Portal API"},
                            "paths": {
                                "/api/v1/items": {"get": {"responses": {"200": {"description": "ok"}}}}
                            },
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(spec)))
                    self.end_headers()
                    self.wfile.write(spec)
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()

            def do_OPTIONS(self):
                self.send_response(204)
                self.send_header("Allow", "GET, OPTIONS")
                self.end_headers()

            def log_message(self, format, *args):
                pass

        server = HTTPServer(("127.0.0.1", 0), AppHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        hist_dir = os.path.join(self.temp_dir.name, "history")
        out_dir = os.path.join(self.temp_dir.name, "reports")
        try:
            # Verify loopback remains blocked even when --allow-private is passed.
            with patch.object(start.sys, "stdout", io.StringIO()), patch.object(
                start.sys, "stderr", io.StringIO()
            ):
                blocked_rc = start.main(
                    [
                        f"http://127.0.0.1:{server.server_port}/",
                        "--authorized",
                        "--allow-private",
                        "--no-banner",
                    ]
                )
            self.assertEqual(blocked_rc, 1)

            url = f"http://example.test:{server.server_port}/"
            with patch.object(
                VulnScanner, "resolve_target", return_value={"127.0.0.1"}
            ), patch.object(
                ScopePolicy, "_validate_single_ip", return_value=None
            ), patch.object(start.sys, "stdout", io.StringIO()), patch.object(
                start.sys, "stderr", io.StringIO()
            ):
                rc = start.main(
                    [
                        url,
                        "--authorized",
                        "--profile",
                        "ci",
                        "--format",
                        "all",
                        "--output-dir",
                        out_dir,
                        "--history-dir",
                        hist_dir,
                    ]
                )
            self.assertEqual(rc, 0)
            json_path = os.path.join(out_dir, f"report_example_test_{server.server_port}.json")
            md_path = os.path.join(out_dir, f"report_example_test_{server.server_port}.md")
            sarif_path = os.path.join(out_dir, f"report_example_test_{server.server_port}.sarif")
            txt_path = os.path.join(out_dir, f"report_example_test_{server.server_port}.txt")
            for p in (json_path, md_path, sarif_path, txt_path):
                self.assertTrue(os.path.isfile(p), f"Missing report: {p}")

            with open(json_path, "r", encoding="utf-8") as fh:
                report = json.load(fh)
            self.assertEqual(report["scanner_version"], "2.3.0")
            self.assertEqual(report["summary"]["profile"], "ci")
            self.assertIn("lifecycle", report["summary"])
            self.assertIn("history", report["summary"])
            self.assertEqual(report["summary"]["history"]["total_runs"], 1)
            self.assertIn("app_intelligence", report["summary"])
            titles = {f["title"] for f in report["structured_findings"]}
            self.assertIn("POST form lacks an obvious hidden CSRF token field", titles)
            self.assertIn(
                "Security header inconsistently applied across pages: Content-Security-Policy",
                titles,
            )
            self.assertIn(
                "No standard HTTP rate-limit headers observed alongside discovered API",
                titles,
            )

            with open(md_path, "r", encoding="utf-8") as fh:
                md = fh.read()
            self.assertIn("Finding Lifecycle & Triage Status", md)
            self.assertIn("Application & Third-Party Intelligence (Passive)", md)
            self.assertIn("Scan History & Trend", md)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
