"""Comprehensive unit and integration test suite for PROMPT 2 — 122 SCAN CRAWL Upgrades."""

from __future__ import annotations

import os
import tempfile
import unittest
from types import SimpleNamespace
from typing import Any, Dict, List

from api_discovery import APISpecSummary, DiscoveredEndpoint
from api_testing import APISecurityTester, compare_api_responses, generate_openapi_test_cases
from asset_discovery import (
    assess_dns_security,
    build_attack_surface_inventory,
    discover_graphql_endpoints,
    evaluate_advanced_tls_posture,
)
from auth_assessment import ApprovedTestAccount, AuthSessionManager, ProtectedRouteRule
from browser_assessment import BrowserAutomationEngine, BrowserRequestInterceptor, is_playwright_available
from business_logic import BusinessLogicScenario, BusinessLogicTester, BusinessScenarioStep
from crawler import DiscoveredForm
from credential_assessment import (
    SuppliedCredentialSpec,
    build_credential_exposure_finding,
    calculate_shannon_entropy,
    classify_credential_candidate,
    is_likely_false_positive_credential,
    verify_authorized_supplied_credential,
)
from dynamic_js_analyzer import run_dynamic_js_analysis
from evidence import (
    AuditTrailLedger,
    CredentialVault,
    EvidenceCollector,
    ResourceMonitor,
    SecureTempWorkspace,
    apply_report_access_controls,
    audit_dependencies,
    check_disk_space_budget,
    compute_risk_priority,
    load_recovery_checkpoint,
    save_recovery_checkpoint,
)
from findings import (
    Confidence,
    FindingCategory,
    Severity,
    ValidationStatus,
    classify_verification_tier,
    create_finding,
)
from form_assessment import FormSecurityTester, FormWorkflowStep, extract_form_constraints_from_html
from lifecycle import (
    compare_historical_runs,
    evaluate_finding_lifecycle,
    load_central_scan_history,
    load_scan_history,
    record_scan_history,
    verify_remediation,
)
from mfa_assessment import MFAAssessmentEngine, MFAWorkflowConfig, generate_totp, resolve_otp_code
from network_containment import (
    ALL_ACTIVE_MODULES,
    ActivePermissionError,
    ActiveSafetyController,
    CancellationToken,
    DestructiveOperationBlocked,
    ModuleTimeBudget,
    NetworkContainmentPolicy,
    RateLimiter,
    ScanCancelledError,
)
from owasp import classify_company_policy_tags, classify_finding_owasp
from reporting import build_html_report, build_json_report, build_sarif_report, build_scan_summary
from scope import ScopePolicy, ScopeViolation


class TestPrompt2Upgrades(unittest.TestCase):
    """Covers Part A (1-55), Part B (56-108), and Part C (109-122)."""

    def test_scope_containment_and_metadata_protection(self) -> None:
        """Tests items #56-#69 and #72 (target scope & cloud metadata protection)."""
        policy = ScopePolicy(
            "https://app.example.com/portal",
            authorized=True,
            allow_private=False,
            additional_approved_origins=("https://api.example.com",),
        )
        policy.approve_initial_addresses(["93.184.216.34"])

        # In-scope primary and explicitly approved additional origin (#56, #57)
        policy.validate_url("https://app.example.com/dashboard")
        self.assertEqual(
            policy.validate_api_endpoint("https://api.example.com/v1/users", base_url="https://app.example.com"),
            "https://api.example.com/v1/users",
        )

        # Unapproved subdomain blocked (#57)
        with self.assertRaises(ScopeViolation):
            policy.validate_url("https://unrelated.example.com/admin")

        # Cloud metadata IP and hostnames blocked even if allow_private=True (#72)
        priv_policy = ScopePolicy(
            "https://internal.corp.local",
            authorized=True,
            allow_private=True,
        )
        priv_policy.approve_initial_addresses(["10.10.1.5"])
        with self.assertRaises(ScopeViolation):
            priv_policy.validate_dns_answers(["169.254.169.254"])
        with self.assertRaises(ScopeViolation):
            priv_policy.validate_url("http://metadata.google.internal/computeMetadata/v1/")

        # Redirect, form action, iframe, browser request, and WebSocket scope checks (#61-#66)
        with self.assertRaises(ScopeViolation):
            policy.validate_redirect_url("https://evil.example.org/phish", current_url="https://app.example.com")
        with self.assertRaises(ScopeViolation):
            policy.validate_form_action("https://payments.thirdparty.com/charge", page_url="https://app.example.com")
        with self.assertRaises(ScopeViolation):
            policy.validate_iframe_url("https://ads.tracker.net/frame", page_url="https://app.example.com")
        with self.assertRaises(ScopeViolation):
            policy.validate_browser_request("https://analytics.external.io/collect")
        with self.assertRaises(ScopeViolation):
            policy.validate_websocket_url("wss://chat.external.io/socket")

        policy.validate_websocket_url("wss://app.example.com/ws")

        # Child module inheritance (#68) and scope escape logging (#69)
        child = policy.create_child_policy()
        with self.assertRaises(ScopeViolation):
            child.validate_api_endpoint("https://attacker.tld/steal")
        self.assertGreaterEqual(len(policy.scope_escape_events), 5)

    def test_network_containment_and_active_safety_controls(self) -> None:
        """Tests items #70-#90 (network containment & active-testing safety controls)."""
        policy = ScopePolicy(
            "https://app.example.com",
            authorized=True,
            allow_private=False,
        )
        policy.approve_initial_addresses(["93.184.216.34"])
        net = NetworkContainmentPolicy(scope_policy=policy)

        # Outbound destination & DNS pinning verification (#70-#77)
        ip = net.verify_connection_destination(
            url="https://app.example.com/api",
            pinned_ip="93.184.216.34",
            port=443,
            current_dns_addresses=["93.184.216.34"],
        )
        self.assertEqual(ip, "93.184.216.34")
        with self.assertRaises(ScopeViolation):
            net.verify_connection_destination(
                url="https://evil.org/api",
                pinned_ip="93.184.216.34",
                port=443,
            )

        # Cloud metadata IP and DNS rebinding blocked (#72, #74)
        with self.assertRaises(ScopeViolation):
            net.verify_address_family_consistency("169.254.169.254")
        with self.assertRaises(ScopeViolation):
            net.verify_connection_destination(
                url="https://app.example.com/api",
                pinned_ip="93.184.216.34",
                port=443,
                current_dns_addresses=["127.0.0.1"],
            )

        egress = net.inspect_egress_restrictions(pinned_address="93.184.216.34")
        self.assertTrue(egress.trust_env_disabled)
        self.assertTrue(egress.pinned_ip_enforced)

        # ActiveSafetyController (#79-#90)
        limiter = RateLimiter(requests_per_second=100.0, max_concurrency=4)
        cancel = CancellationToken()
        safety = ActiveSafetyController(
            scope_policy=policy,
            active_approved=False,
            allow_destructive_operations=False,
            rate_limiter=limiter,
            cancellation=cancel,
        )

        # Non-destructive default blocks DELETE and write methods (#79, #80, #82)
        with self.assertRaises(DestructiveOperationBlocked):
            safety.validate_safe_http_operation("DELETE", "https://app.example.com/api/items/1", module_name="api_testing")
        with self.assertRaises(DestructiveOperationBlocked):
            safety.validate_safe_http_operation("POST", "https://app.example.com/api/checkout", module_name="form_testing")

        # Enable active mode, still blocks financial & destructive (#80, #81, #82)
        policy_writes = ScopePolicy(
            "https://93.184.216.34",
            authorized=True,
            allow_private=False,
            active=True,
            allow_controlled_write_methods=True,
        )
        policy_writes.approve_initial_addresses(["93.184.216.34"])
        safety_writes = ActiveSafetyController(
            scope_policy=policy_writes,
            active_approved=True,
            enabled_modules=set(ALL_ACTIVE_MODULES),
            allow_destructive_operations=False,
            rate_limiter=limiter,
            cancellation=cancel,
        )
        with self.assertRaises(DestructiveOperationBlocked):
            safety_writes.validate_safe_http_operation(
                "POST",
                "https://93.184.216.34/api/payment/charge",
                module_name="form_testing",
                field_names=("credit_card", "cvv"),
                has_body=True,
            )

        # Synthetic test data marker (#83)
        synth_email = safety_writes.build_synthetic_test_data("email", "email")
        self.assertIn("scancrawl", synth_email)

        # External tool restrictions (#89, #90)
        with self.assertRaises(ScopeViolation):
            safety_writes.validate_external_tool_invocation(
                "sqlmap",
                ["-u", "https://93.184.216.34", "--batch", "--ignore-redirects", "--os-shell"],
            )

        # Emergency stop / cancellation (#87, #88)
        cancel.cancel("Operator requested emergency stop")
        with self.assertRaises(ScanCancelledError):
            safety_writes.require_module_permission("api_testing")

    def test_auth_and_session_management(self) -> None:
        """Tests items #1-#8 and #94 (authentication, session isolation, RBAC, logout)."""
        policy = ScopePolicy(
            "https://app.example.com",
            authorized=True,
            allow_private=True,
            active=True,
            allow_controlled_write_methods=True,
        )
        policy.approve_initial_addresses(["10.0.0.5"])
        vault = CredentialVault()
        limiter = RateLimiter(requests_per_second=100.0, max_concurrency=4)
        safety = ActiveSafetyController(
            scope_policy=policy,
            active_approved=True,
            enabled_modules=set(ALL_ACTIVE_MODULES),
            rate_limiter=limiter,
        )

        def fake_request(method: str, url: str, **kwargs: Any) -> Any:
            headers = kwargs.get("headers") or {}
            if url.endswith("/admin/users"):
                if headers.get("Authorization") == "Bearer customer-jwt-token":
                    return SimpleNamespace(
                        status_code=200,
                        text='{"users": ["alice", "bob"], "admin_panel": true}',
                        headers={"Content-Type": "application/json"},
                        cookies={},
                    )
                return SimpleNamespace(status_code=403, text="Forbidden", headers={}, cookies={})
            if url.endswith("/api/profile"):
                return SimpleNamespace(status_code=200, text='{"user": "still_logged_in"}', headers={}, cookies={})
            return SimpleNamespace(
                status_code=200,
                text='{"token": "customer-jwt-token"}',
                headers={},
                cookies={"session_id": "sess-123"},
            )

        mgr = AuthSessionManager(
            scope_policy=policy,
            base_url="https://app.example.com",
            request_fn=fake_request,
            safety_controller=safety,
            vault=vault,
        )
        mgr.register_account(
            ApprovedTestAccount(
                role="customer",
                username="cust@example.com",
                password="SecretPassword123!",
                bearer_token="customer-jwt-token",
                login_mode="headers_only",
            )
        )
        self.assertTrue(mgr.login_account("customer"))

        # Role-based access check (#6) detects customer accessing admin endpoint
        rbac_findings = mgr.assess_role_based_access(
            [
                ProtectedRouteRule(
                    path="/admin/users",
                    method="GET",
                    allowed_roles=("administrator",),
                    expected_authorized_marker="admin_panel",
                )
            ]
        )
        self.assertEqual(len(rbac_findings), 1)
        self.assertEqual(rbac_findings[0].category, FindingCategory.AUTHORIZATION)

        # Logout and session cleanup (#8)
        logout_findings = mgr.logout_and_cleanup("customer", protected_verify_path="/api/profile")
        self.assertGreaterEqual(len(logout_findings), 1)

    def test_mfa_assessment_capabilities(self) -> None:
        """Tests items #9-#12 (TOTP, manual OTP, MFA workflow config, MFA bypass detection)."""
        secret = "JBSWY3DPEHPK3PXP"
        code = generate_totp(secret, timestamp=1700000000)
        self.assertEqual(len(code), 6)
        self.assertTrue(code.isdigit())

        cfg_manual = MFAWorkflowConfig(
            account_label="customer_mfa",
            delivery_mode="manual",
            mfa_verify_path="/api/mfa/verify",
            protected_post_mfa_path="/api/account/dashboard",
            expected_protected_marker="dashboard_secret",
        )
        manual_code = resolve_otp_code(cfg_manual, manual_prompt_fn=lambda _label: "654321")
        self.assertEqual(manual_code, "654321")

        policy = ScopePolicy(
            "https://app.example.com",
            authorized=True,
            allow_private=True,
            active=True,
            allow_controlled_write_methods=True,
        )
        policy.approve_initial_addresses(["10.0.0.5"])

        def fake_mfa_req(method: str, url: str, **kwargs: Any) -> Any:
            # Simulates broken MFA where protected resource is accessible pre-MFA
            if url.endswith("/api/account/dashboard"):
                return SimpleNamespace(status_code=200, text='{"dashboard_secret": "accessible_without_mfa"}', headers={})
            if url.endswith("/api/mfa/verify"):
                return SimpleNamespace(status_code=200, text='{"mfa": "verified"}', headers={})
            return SimpleNamespace(status_code=403, text="Forbidden", headers={})

        engine = MFAAssessmentEngine(
            scope_policy=policy,
            base_url="https://app.example.com",
            request_fn=fake_mfa_req,
        )
        cfg_totp = MFAWorkflowConfig(
            account_label="customer_totp",
            delivery_mode="totp",
            totp_secret=secret,
            mfa_verify_path="/api/mfa/verify",
            protected_post_mfa_path="/api/account/dashboard",
            expected_protected_marker="dashboard_secret",
            pre_mfa_headers={"Cookie": "pre_mfa_session=1"},
        )
        summary = engine.assess_mfa_workflow(cfg_totp, reference_timestamp=1700000000)
        self.assertGreaterEqual(summary["findings_recorded"], 1)
        self.assertTrue(any(f.category == FindingCategory.MFA for f in engine.findings))

    def test_browser_automation_and_dynamic_js_analysis(self) -> None:
        """Tests items #13-#28 and #62-#66 (Playwright fallback, request interceptor, dynamic JS analysis)."""
        self.assertIsInstance(is_playwright_available(), bool)
        policy = ScopePolicy(
            "https://app.example.com",
            authorized=True,
            allow_private=True,
        )
        policy.approve_initial_addresses(["10.0.0.5"])
        interceptor = BrowserRequestInterceptor(policy)
        allowed, reason = interceptor.evaluate_request(
            "https://app.example.com/static/app.js",
            method="GET",
            resource_type="script",
        )
        self.assertTrue(allowed)
        self.assertIsNone(reason)

        allowed_ext, reason_ext = interceptor.evaluate_request(
            "https://tracker.evil.com/pixel.js",
            method="GET",
            resource_type="script",
        )
        self.assertFalse(allowed_ext)
        self.assertIsNotNone(reason_ext)
        self.assertEqual(len(interceptor.blocked), 1)

        browser_engine = BrowserAutomationEngine(
            scope_policy=policy,
            base_url="https://app.example.com",
            request_fn=lambda m, u, **kw: SimpleNamespace(
                status_code=200,
                text="<html><body><a href='#/dashboard'>Dashboard</a><iframe src='https://evil.org/frame'></iframe></body></html>",
                headers={},
            ),
        )
        res = browser_engine.assess_application(
            navigation_paths=("/",),
            simulated_storage={"localStorage": {"auth_jwt": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiZXhwIjoxOTAwMDAwMDAwfQ.signature12345"}},
            simulated_cookies=[{"name": "session_id", "value": "secret-cookie", "secure": False, "httpOnly": False}],
            simulated_runtime_errors=["TypeError: Cannot read properties of undefined"],
        )
        self.assertTrue(res.context_closed_cleanly)
        self.assertIn("#/dashboard", res.dynamic_routes_discovered)
        self.assertEqual(len(res.blocked_iframes), 1)
        self.assertGreaterEqual(len(browser_engine.findings), 2)

        # Dynamic JS analysis (#23-#28)
        js_code = """
        window.addEventListener('message', (event) => {
            document.getElementById('output').innerHTML = event.data;
        });
        fetch('/api/v2/internal/feature-flags');
        const ws = new WebSocket('wss://app.example.com/realtime');
        const secret = 'AKIAIOSFODNN7REALKEY1';
        //# sourceMappingURL=app.bundle.js.map
        """
        report = run_dynamic_js_analysis(
            page_url="https://app.example.com/main",
            html_content="<html><body><div id='output'></div></body></html>",
            external_js_payloads=[("https://app.example.com/app.bundle.js", js_code)],
            observed_network_requests=[{"url": "https://app.example.com/api/v2/runtime-config?access_token=secret123", "method": "GET"}],
            runtime_storage_snapshot={"localStorage": {"auth_jwt": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwiZXhwIjoxOTAwMDAwMDAwfQ.signature12345"}},
            canary_rendered_dom="<script>SCANCRAWL_DOM_CANARY_9f3a</script>",
        )
        self.assertTrue(len(report.findings) >= 2)
        categories = {f.category for f in report.findings}
        self.assertIn(FindingCategory.CLIENT_SIDE, categories)

    def test_form_security_testing(self) -> None:
        """Tests items #29-#34 (form constraints, CSRF, server-side validation bypass, upload rules)."""
        html_doc = """
        <form action="/profile/update" method="POST">
            <input type="email" name="email" required maxlength="30" />
            <input type="file" name="avatar" accept=".png,.jpg" />
        </form>
        """
        extracted = extract_form_constraints_from_html(html_doc)
        self.assertEqual(len(extracted), 1)
        _action, constraints = extracted[0]
        self.assertEqual(len(constraints), 2)

        policy = ScopePolicy(
            "https://app.example.com",
            authorized=True,
            allow_private=True,
            active=True,
            allow_controlled_write_methods=True,
        )
        policy.approve_initial_addresses(["10.0.0.5"])
        safety = ActiveSafetyController(
            scope_policy=policy,
            active_approved=True,
            enabled_modules=set(ALL_ACTIVE_MODULES),
        )

        def fake_form_req(method: str, url: str, **kwargs: Any) -> Any:
            return SimpleNamespace(status_code=200, text='{"updated": true}', headers={})

        tester = FormSecurityTester(
            scope_policy=policy,
            base_url="https://app.example.com",
            request_fn=fake_form_req,
            safety_controller=safety,
        )
        form = DiscoveredForm(
            page_url="https://app.example.com/profile",
            action_url="https://app.example.com/profile/update",
            method="POST",
            input_names=("email", "avatar"),
            has_password_input=False,
            has_file_input=True,
            hidden_input_names=(),
        )
        findings = tester.assess_form(form, constraints=constraints)
        self.assertGreaterEqual(len(findings), 1)

    def test_api_and_business_logic_security_testing(self) -> None:
        """Tests items #35-#51 (API security, OpenAPI generation, BOLA, mass assignment, business logic)."""
        spec = APISpecSummary(
            spec_url="https://app.example.com/openapi.json",
            spec_format="json",
            spec_version="3.0.0",
            title="Test API",
            endpoint_count=1,
            unauthenticated_endpoints=(),
            sensitive_endpoints=("/api/v1/orders",),
            insecure_servers=(),
            endpoints=(
                DiscoveredEndpoint(
                    path="/api/v1/orders",
                    methods=("GET", "POST"),
                    auth_declared=True,
                    is_sensitive_name=True,
                ),
            ),
        )
        cases = generate_openapi_test_cases(spec)
        self.assertGreaterEqual(len(cases), 1)

        cmp_res = compare_api_responses(
            SimpleNamespace(status_code=200, text='{"id": 1, "role": "user", "balance": 100}'),
            SimpleNamespace(status_code=200, text='{"id": 1, "role": "admin", "balance": 100, "debug_trace": "sql"}'),
        )
        self.assertTrue(cmp_res.is_meaningfully_different)

        policy = ScopePolicy(
            "https://app.example.com",
            authorized=True,
            allow_private=True,
            active=True,
            allow_controlled_write_methods=True,
        )
        policy.approve_initial_addresses(["10.0.0.5"])
        safety = ActiveSafetyController(
            scope_policy=policy,
            active_approved=True,
            enabled_modules=set(ALL_ACTIVE_MODULES),
        )

        def fake_api_req(method: str, url: str, **kwargs: Any) -> Any:
            return SimpleNamespace(
                status_code=200,
                text='{"id": 101, "owner": "victim", "isAdmin": true, "role": "admin"}',
                headers={"Content-Type": "application/json", "Access-Control-Allow-Origin": "*"},
            )

        api_tester = APISecurityTester(
            scope_policy=policy,
            base_url="https://app.example.com",
            request_fn=fake_api_req,
            safety_controller=safety,
        )
        ep = DiscoveredEndpoint(
            path="/api/v1/orders",
            methods=("GET", "POST"),
            auth_declared=True,
            is_sensitive_name=True,
        )
        api_findings = api_tester.assess_api_endpoint(
            ep,
            primary_auth_headers={"Authorization": "Bearer user1"},
            secondary_role_headers={"Authorization": "Bearer user2"},
        )
        self.assertGreaterEqual(len(api_findings), 1)

        rate_summary = api_tester.assess_rate_limiting("/api/v1/orders", burst_count=4)
        self.assertFalse(rate_summary["throttled_429"])
        self.assertTrue(any("rate-limit" in f.title.lower() for f in api_tester.findings))

        # Business logic tester (#44-#51)
        biz = BusinessLogicTester(
            scope_policy=policy,
            base_url="https://app.example.com",
            request_fn=fake_api_req,
            safety_controller=safety,
        )
        idor_summary = biz.test_user_resource_ownership(
            resource_path="/api/v1/orders/101",
            owner_role="alice",
            owner_headers={"Authorization": "Bearer alice"},
            other_user_role="bob",
            other_user_headers={"Authorization": "Bearer bob"},
        )
        self.assertTrue(idor_summary["bola_detected"])

        priv_summary = biz.test_role_and_privilege_escalation(
            profile_update_path="/api/v1/profile",
            low_privilege_role="customer",
            low_privilege_headers={"Authorization": "Bearer customer"},
        )
        self.assertTrue(priv_summary["privilege_escalation_detected"])

        price_summary = biz.test_price_and_quantity_integrity(
            sandbox_endpoint_path="/api/v1/cart/calculate",
            auth_headers={"Authorization": "Bearer customer"},
        )
        self.assertIsInstance(price_summary, dict)
        self.assertGreaterEqual(len(biz.findings), 2)

    def test_credential_classification_and_safety(self) -> None:
        """Tests items #52-#55 (credential classification, false-positive filtering, redaction, no arbitrary testing)."""
        self.assertGreater(calculate_shannon_entropy("AKIAIOSFODNN7REAL987"), 3.2)

        fp, _reason = is_likely_false_positive_credential("your_api_key_placeholder")
        self.assertTrue(fp)

        real_cls = classify_credential_candidate(
            "AKIA9876543210ZYXWVU",
            source_location="https://app.example.com/bundle.js",
        )
        self.assertEqual(real_cls.credential_type, "aws_access_key_id")
        self.assertFalse(real_cls.is_likely_placeholder)
        self.assertIn("<redacted:", real_cls.redacted_fingerprint)

        finding = build_credential_exposure_finding(
            real_cls,
            affected_url="https://app.example.com/bundle.js",
        )
        self.assertIsNotNone(finding)
        assert finding is not None
        self.assertNotIn("AKIA9876543210ZYXWVU", str(finding.evidence))

        # Safety invariant: discovered credentials from responses MUST NOT be tested (#54)
        policy = ScopePolicy(
            "https://app.example.com",
            authorized=True,
            allow_private=True,
        )
        policy.approve_initial_addresses(["10.0.0.5"])
        discovered_spec = SuppliedCredentialSpec(
            credential_label="leaked_token",
            credential_type="bearer",
            secret_value="AKIA9876543210ZYXWVU",
            verification_path="/api/me",
            is_discovered_from_response=True,
        )
        with self.assertRaises(ScopeViolation):
            verify_authorized_supplied_credential(
                discovered_spec,
                scope_policy=policy,
                base_url="https://app.example.com",
                request_fn=lambda m, u, **kw: SimpleNamespace(status_code=200),
            )

        # Explicitly supplied company credential works against approved in-scope endpoint (#54)
        supplied_spec = SuppliedCredentialSpec(
            credential_label="company_test_token",
            credential_type="bearer",
            secret_value="supplied_token_xyz987654",
            verification_path="/api/me",
            is_discovered_from_response=False,
        )
        verify_res = verify_authorized_supplied_credential(
            supplied_spec,
            scope_policy=policy,
            base_url="https://app.example.com",
            request_fn=lambda m, u, **kw: SimpleNamespace(status_code=200),
        )
        self.assertTrue(verify_res["is_valid_and_active"])

    def test_data_protection_operational_reliability_and_evidence(self) -> None:
        """Tests items #91-#112 and #118 (CredentialVault, temp workspace, checkpoints, audit trail, risk priority)."""
        vault = CredentialVault()
        blob = vault.store_secret("admin_pass", "SuperSecretAdminPass!99")
        self.assertEqual(vault.retrieve_secret("admin_pass"), "SuperSecretAdminPass!99")
        self.assertNotIn("SuperSecretAdminPass!99", blob)
        sanitized = vault.redact_text("Login used SuperSecretAdminPass!99 and Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123456")
        self.assertNotIn("SuperSecretAdminPass!99", sanitized)

        with SecureTempWorkspace() as ws:
            tmp_file = ws.write_secure_file("artifact.txt", b"secret content")
            self.assertTrue(os.path.exists(tmp_file))
            # Checkpoint save & resume (#99, #100, #108)
            cp_path = save_recovery_checkpoint(
                ws,
                target="https://app.example.com",
                structured_findings=[],
                completed_stages=["headers", "tls"],
            )
            loaded = load_recovery_checkpoint(cp_path)
            self.assertEqual(loaded["target"], "https://app.example.com")
            self.assertIn("headers", loaded["completed_stages"])
        self.assertFalse(os.path.exists(tmp_file))

        with tempfile.TemporaryDirectory() as tmpdir:
            # Report access controls (#97)
            rep_file = os.path.join(tmpdir, "report.json")
            with open(rep_file, "w", encoding="utf-8") as fh:
                fh.write("{}")
            apply_report_access_controls(rep_file)

            # Disk space & resource monitor (#102, #103)
            disk = check_disk_space_budget(tmpdir)
            self.assertTrue(disk["sufficient"])

        monitor = ResourceMonitor()
        snap = monitor.snapshot()
        self.assertIn("wall_seconds", snap)

        # Hash-chained audit trail (#98, #107)
        ledger = AuditTrailLedger(vault=vault)
        ledger.record("scan_start", target="https://app.example.com")
        ledger.record("module_complete", target="https://app.example.com", details={"module": "tls"})
        self.assertTrue(ledger.verify_integrity())

        # Dependency audit (#105)
        dep_info = audit_dependencies()
        self.assertIn("packages_checked", dep_info)

        # Structured evidence collector (#111)
        collector = EvidenceCollector(vault=vault)
        ev = collector.capture_http_exchange(
            method="GET",
            url="https://app.example.com/api/v1/orders",
            response=SimpleNamespace(
                status_code=200,
                headers={"Content-Type": "application/json"},
                text='{"orders": []}',
            ),
            request_headers={"Authorization": "Bearer secret-jwt"},
            notes="Verified status 200",
        )
        self.assertEqual(ev["status_code"], "200")
        self.assertNotIn("secret-jwt", str(ev))
        vault.cleanup()

        # Verification tiers (#110) and risk prioritization (#118)
        f = create_finding(
            title="Confirmed SQL Injection",
            description="SQL injection confirmed.",
            category=FindingCategory.INJECTION,
            severity=Severity.CRITICAL,
            confidence=Confidence.HIGH,
            cwe="CWE-89",
            affected_url="https://app.example.com/items?id=1",
            http_method="GET",
            evidence={"param": "id"},
            expected_behavior="Parameterized queries.",
            observed_behavior="Database error.",
            potential_impact="Full DB read.",
            remediation="Use prepared statements.",
            validation_status=ValidationStatus.CONFIRMED,
        )
        self.assertEqual(classify_verification_tier(f), "confirmed")
        prio = compute_risk_priority(f)
        self.assertEqual(prio["priority_band"], "P1-Immediate")

    def test_part_c_asset_discovery_reporting_and_lifecycle(self) -> None:
        """Tests items #113-#122 (Attack surface, DNS, GraphQL, advanced TLS, HTML report, remediation, history)."""
        # #114 DNS security assessment
        def fake_dns_resolver(qname: str, rtype: str) -> Any:
            if rtype == "TXT" and not qname.startswith("_dmarc."):
                return (["v=spf1 +all"], False)
            if rtype == "TXT" and qname.startswith("_dmarc."):
                return (["v=DMARC1; p=none;"], False)
            return ([], False)

        dns_summary, dns_findings = assess_dns_security("example.com", resolver=fake_dns_resolver)
        self.assertEqual(dns_summary["spf"]["policy"], "pass_all_insecure")
        self.assertGreaterEqual(len(dns_findings), 2)

        # #115 GraphQL discovery
        policy = ScopePolicy(
            "https://app.example.com",
            authorized=True,
            allow_private=True,
        )
        policy.approve_initial_addresses(["10.0.0.5"])

        def fake_gql_req(url: str, method: str = "GET", **kwargs: Any) -> Any:
            if "__typename" in url and "/graphql" in url:
                return SimpleNamespace(status_code=200, text='{"data": {"__typename": "Query"}}')
            if "__schema" in url and "/graphql" in url:
                return SimpleNamespace(status_code=200, text='{"data": {"__schema": {"queryType": {"name": "Query"}}}}')
            return SimpleNamespace(status_code=404, text="Not Found")

        gql_summary, gql_findings = discover_graphql_endpoints("https://app.example.com", policy, fake_gql_req)
        self.assertGreaterEqual(gql_summary["endpoints_discovered"], 1)
        self.assertTrue(any(f.category == FindingCategory.GRAPHQL for f in gql_findings))

        # #116 Advanced TLS evaluation
        tls_posture, tls_findings = evaluate_advanced_tls_posture(
            {
                "tls_version": "TLSv1.2",
                "cipher_name": "AES256-CBC-SHA",
                "cipher_bits": 256,
                "alpn_protocol": "http/1.1",
                "subject_alt_names": ["app.example.com"],
                "days_until_expiry": 90,
            },
            "https://app.example.com",
        )
        self.assertFalse(tls_posture["forward_secrecy"])
        self.assertGreaterEqual(len(tls_findings), 1)

        # #113 Attack surface inventory
        inv = build_attack_surface_inventory(
            target_url="https://app.example.com",
            crawled_pages=["https://app.example.com/"],
            graphql_endpoints=gql_summary["endpoints"],
        )
        self.assertEqual(inv["counts"]["pages"], 1)
        self.assertGreaterEqual(inv["counts"]["graphql_endpoints"], 1)

        # #121 Compliance tags
        sample_finding = dns_findings[0]
        owasp_tags = classify_finding_owasp(sample_finding)
        self.assertTrue(len(owasp_tags) >= 1)
        policy_tags = classify_company_policy_tags(sample_finding)
        self.assertTrue(len(policy_tags) >= 1)

        # #117 Self-contained offline HTML report
        summary = build_scan_summary(
            structured_findings=dns_findings + gql_findings,
            errors=[],
            http_requests=12,
            active_checks_enabled=False,
            attack_surface=inv,
            dns_security=dns_summary,
            graphql_discovery=gql_summary,
            advanced_tls=tls_posture,
        )
        html_doc = build_html_report(
            target="https://app.example.com",
            summary=summary,
            structured_findings=dns_findings + gql_findings,
            report_errors=[],
        )
        self.assertIn("<!DOCTYPE html>", html_doc)
        self.assertIn("SCAN CRAWL", html_doc)
        self.assertNotIn("https://cdn.", html_doc)

        # #119, #120, #122 Lifecycle, remediation verification, historical comparison, central history
        with tempfile.TemporaryDirectory() as tmpdir:
            lifecycle_summary = evaluate_finding_lifecycle(structured_findings=dns_findings)
            record_scan_history(
                history_dir=tmpdir,
                target_key="app_example_com_443",
                target_url="https://app.example.com",
                structured_findings=dns_findings,
                lifecycle_summary=lifecycle_summary,
                summary=summary,
            )
            prior_history = load_scan_history(tmpdir, "app_example_com_443")
            rem = verify_remediation(
                prior_findings=list(prior_history["finding_index"].values()),
                current_findings=[],
            )
            self.assertEqual(rem["verified_fixed_count"], len(dns_findings))

            hist = compare_historical_runs(prior_history)
            self.assertEqual(hist["total_runs"], 1)

            central = load_central_scan_history(tmpdir)
            self.assertIn("app_example_com_443", central["targets"])


if __name__ == "__main__":
    unittest.main()
