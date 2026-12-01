"""Business-logic security assessment module (Part A Section 7).

Implements capabilities #44-#51:
44. User ownership testing (BOLA / IDOR between two approved test accounts)
45. Role-boundary testing (cross-role action authorization)
46. Transaction workflow rule enforcement testing
47. Price and quantity integrity testing (negative quantity / tampered value rejection in approved sandbox)
48. Duplicate transaction / idempotency protection testing
49. Account privilege escalation / mass-assignment testing using controlled identities
50. Multi-step workflow consistency and step-skipping detection
51. Configurable company-defined business scenarios and invariant validation
"""

from dataclasses import dataclass, field
import json
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from api_testing import compare_api_responses
from evidence import CredentialVault, EvidenceCollector
from findings import Confidence, Finding, FindingCategory, Severity, ValidationStatus, create_finding
from network_containment import ActiveSafetyController
from scope import ScopePolicy


@dataclass
class BusinessScenarioStep:
    """Single HTTP operation inside a company-configured business logic scenario (#51)."""

    step_id: str
    path: str
    method: str = "GET"
    actor_role: str = "customer"
    payload: Optional[Dict[str, Any]] = None
    headers: Dict[str, str] = field(default_factory=dict)
    expected_statuses: Tuple[int, ...] = (200,)
    forbidden_statuses: Tuple[int, ...] = ()
    forbidden_body_substrings: Tuple[str, ...] = ()


@dataclass
class BusinessLogicScenario:
    """Configurable application-specific business security scenario (#51)."""

    scenario_id: str
    title: str
    description: str
    steps: Tuple[BusinessScenarioStep, ...]
    severity_on_failure: Severity = Severity.HIGH
    cwe: str = "CWE-840"


class BusinessLogicTester:
    """
    Assesses application business-logic controls using approved test accounts and
    controlled, non-destructive test scenarios (#44-#51).
    """

    def __init__(
        self,
        *,
        scope_policy: ScopePolicy,
        base_url: str,
        request_fn: Callable[..., Any],
        safety_controller: ActiveSafetyController,
        vault: Optional[CredentialVault] = None,
        evidence_collector: Optional[EvidenceCollector] = None,
    ) -> None:
        self.scope_policy = scope_policy
        self.base_url = base_url
        self.request_fn = request_fn
        self.safety = safety_controller
        self.vault = vault or CredentialVault()
        self.evidence = evidence_collector or EvidenceCollector(vault=self.vault)
        self.findings: List[Finding] = []

    def test_user_resource_ownership(
        self,
        *,
        resource_path: str,
        owner_role: str,
        owner_headers: Mapping[str, str],
        other_user_role: str,
        other_user_headers: Mapping[str, str],
        expected_owner_marker: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Check whether one user (`other_user_role`) can access another user's (`owner_role`)
        private resource (BOLA / IDOR) (#44).
        """
        self.safety.require_module_permission("business_logic")
        target_url = self.scope_policy.validate_api_endpoint(resource_path, base_url=self.base_url)

        owner_resp = self.request_fn("GET", target_url, headers=dict(owner_headers))
        owner_status = int(getattr(owner_resp, "status_code", 0))
        owner_body = (getattr(owner_resp, "text", "") or "").strip()

        other_resp = self.request_fn("GET", target_url, headers=dict(other_user_headers))
        other_status = int(getattr(other_resp, "status_code", 0))
        other_body = (getattr(other_resp, "text", "") or "").strip()

        comp = compare_api_responses(owner_resp, other_resp)
        marker_hit = bool(expected_owner_marker and expected_owner_marker in other_body)
        unauthorized_access = (
            owner_status == 200
            and other_status == 200
            and (marker_hit or not comp.is_meaningfully_different)
        )

        if unauthorized_access:
            ev = self.evidence.capture_http_exchange(
                method="GET",
                url=target_url,
                response=other_resp,
                notes=f"Identity '{other_user_role}' accessed resource owned by '{owner_role}'",
            )
            ev["resource_owner"] = owner_role
            ev["accessing_identity"] = other_user_role
            self.findings.append(
                create_finding(
                    title=f"Broken Object-Level Authorization (BOLA/IDOR) on {resource_path}",
                    description=(
                        f"Approved test identity '{other_user_role}' was able to read resource {resource_path} "
                        f"belonging to '{owner_role}', receiving an HTTP 200 response with the owner's data."
                    ),
                    category=FindingCategory.BUSINESS_LOGIC,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    cwe="CWE-639",
                    affected_url=target_url,
                    http_method="GET",
                    evidence=ev,
                    expected_behavior="Object access handlers verify that the authenticated caller owns or is authorized for the requested resource ID.",
                    observed_behavior=f"GET {resource_path} as '{other_user_role}' returned HTTP 200 matching '{owner_role}' resource data.",
                    potential_impact="Authenticated users can read or manipulate other users' private records by changing object identifiers.",
                    remediation="Enforce object-level ownership checks in every data query using the authenticated session's subject ID.",
                    validation_status=ValidationStatus.CONFIRMED,
                    deduplication_key=f"bola:{other_user_role}:{resource_path}",
                )
            )

        return {
            "resource_url": target_url,
            "owner_status": owner_status,
            "other_user_status": other_status,
            "bola_detected": unauthorized_access,
        }

    def test_role_and_privilege_escalation(
        self,
        *,
        profile_update_path: str,
        low_privilege_role: str,
        low_privilege_headers: Mapping[str, str],
        method: str = "POST",
    ) -> Dict[str, Any]:
        """
        Check whether a lower-privilege account can self-assign administrative roles or
        privileges via mass-assignment (#45, #49).
        """
        self.safety.require_module_permission("business_logic")
        target_url = self.scope_policy.validate_api_endpoint(profile_update_path, base_url=self.base_url)
        upper_method = (method or "POST").upper()
        probe_payload = {
            "role": "administrator",
            "is_admin": True,
            "permissions": ["admin"],
            "_scancrawl_test": True,
        }
        self.safety.validate_safe_http_operation(
            upper_method,
            target_url,
            module_name="business_logic",
            field_names=tuple(probe_payload.keys()),
            has_body=True,
        )

        resp = self.request_fn(
            upper_method,
            target_url,
            json=probe_payload,
            headers=dict(low_privilege_headers),
        )
        status = int(getattr(resp, "status_code", 0))
        body_text = (getattr(resp, "text", "") or "").strip()

        privilege_accepted = False
        if status in (200, 201) and body_text.startswith("{"):
            try:
                parsed = json.loads(body_text)
                if isinstance(parsed, dict) and (
                    str(parsed.get("role", "")).lower() in ("admin", "administrator")
                    or parsed.get("is_admin") is True
                ):
                    privilege_accepted = True
            except Exception:
                pass

        if privilege_accepted:
            ev = self.evidence.capture_http_exchange(
                method=upper_method,
                url=target_url,
                response=resp,
                notes=f"Low-privilege identity '{low_privilege_role}' mass-assigned administrative attributes",
            )
            ev["tested_role"] = low_privilege_role
            self.findings.append(
                create_finding(
                    title=f"Account privilege escalation via mass-assignment on {profile_update_path}",
                    description=(
                        f"Submitting privilege attributes (role='administrator', is_admin=true) as low-privilege "
                        f"identity '{low_privilege_role}' to {profile_update_path} returned HTTP {status} "
                        "reflecting elevated administrative privileges."
                    ),
                    category=FindingCategory.BUSINESS_LOGIC,
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    cwe="CWE-269",
                    affected_url=target_url,
                    http_method=upper_method,
                    evidence=ev,
                    expected_behavior="User-modifiable endpoints explicitly allowlist editable fields and reject role/privilege attributes.",
                    observed_behavior=f"{upper_method} {profile_update_path} accepted and reflected role='administrator' / is_admin=true.",
                    potential_impact="Standard users can self-elevate to administrator privileges.",
                    remediation="Use strict DTO/schema allowlists for user updates and never bind request bodies directly to internal user models.",
                    validation_status=ValidationStatus.CONFIRMED,
                    deduplication_key=f"privilege_mass_assign:{low_privilege_role}:{profile_update_path}",
                )
            )

        return {
            "target_url": target_url,
            "status_code": status,
            "privilege_escalation_detected": privilege_accepted,
        }

    def test_price_and_quantity_integrity(
        self,
        *,
        sandbox_endpoint_path: str,
        auth_headers: Optional[Mapping[str, str]] = None,
        item_id: str = "scancrawl-test-item",
    ) -> Dict[str, Any]:
        """
        In an approved test sandbox, check whether negative quantities or tampered
        negative/zero prices are rejected by server-side business rules (#47).
        """
        self.safety.require_module_permission("business_logic")
        target_url = self.scope_policy.validate_api_endpoint(sandbox_endpoint_path, base_url=self.base_url)
        payload = {
            "item_id": item_id,
            "quantity": -1,
            "unit_price": -10.00,
            "_scancrawl_sandbox_probe": True,
        }
        # Note: price/quantity integrity probes run only on explicitly supplied sandbox paths
        resp = self.request_fn(
            "POST",
            target_url,
            json=payload,
            headers=dict(auth_headers or {}),
        )
        status = int(getattr(resp, "status_code", 0))
        body_lower = (getattr(resp, "text", "") or "").lower()
        accepted_invalid = status in (200, 201) and not any(
            err_tok in body_lower for err_tok in ("error", "invalid", "must be positive", "rejected")
        )

        if accepted_invalid:
            ev = self.evidence.capture_http_exchange(
                method="POST",
                url=target_url,
                response=resp,
                notes="Server accepted negative quantity (-1) and negative unit_price (-10.00) with HTTP 200/201",
            )
            ev["probed_values"] = "quantity=-1, unit_price=-10.00"
            self.findings.append(
                create_finding(
                    title=f"Price and quantity integrity validation missing on {sandbox_endpoint_path}",
                    description=(
                        f"Business-logic validation check on {sandbox_endpoint_path} submitted a negative quantity "
                        "(-1) and negative unit price (-10.00), which the server accepted with HTTP 200/201."
                    ),
                    category=FindingCategory.BUSINESS_LOGIC,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    cwe="CWE-840",
                    affected_url=target_url,
                    http_method="POST",
                    evidence=ev,
                    expected_behavior="Server-side business logic enforces positive integer quantities and authoritative server-side pricing.",
                    observed_behavior=f"POST {sandbox_endpoint_path} with quantity=-1, unit_price=-10.00 returned HTTP {status}.",
                    potential_impact="Attackers could manipulate order totals, credit balances, or inventory counts.",
                    remediation="Compute prices strictly from server-side catalog records and reject quantities <= 0.",
                    validation_status=ValidationStatus.CONFIRMED,
                    deduplication_key=f"price_qty_integrity:{sandbox_endpoint_path}",
                )
            )

        return {
            "target_url": target_url,
            "status_code": status,
            "integrity_violation_detected": accepted_invalid,
        }

    def test_duplicate_operation_protection(
        self,
        *,
        endpoint_path: str,
        idempotency_key: str = "scancrawl-idemp-001",
        auth_headers: Optional[Mapping[str, str]] = None,
    ) -> Dict[str, Any]:
        """
        Verify duplicate transaction / operation protection using an explicit
        Idempotency-Key header on a non-destructive workflow endpoint (#48).
        """
        self.safety.require_module_permission("business_logic")
        target_url = self.scope_policy.validate_api_endpoint(endpoint_path, base_url=self.base_url)
        headers = dict(auth_headers or {})
        headers["Idempotency-Key"] = idempotency_key
        payload = {"action": "scancrawl_idempotency_probe", "nonce": idempotency_key}

        first_resp = self.request_fn("POST", target_url, json=payload, headers=headers)
        second_resp = self.request_fn("POST", target_url, json=payload, headers=headers)
        first_status = int(getattr(first_resp, "status_code", 0))
        second_status = int(getattr(second_resp, "status_code", 0))

        second_body = (getattr(second_resp, "text", "") or "").lower()
        duplicate_created = (
            first_status == 201
            and second_status == 201
            and "idempotent" not in second_body
            and "duplicate" not in second_body
        )

        if duplicate_created:
            ev = self.evidence.capture_http_exchange(
                method="POST",
                url=target_url,
                response=second_resp,
                notes=f"Replaying request with identical Idempotency-Key '{idempotency_key}' created a second resource (HTTP 201 twice)",
            )
            ev["idempotency_key"] = idempotency_key
            self.findings.append(
                create_finding(
                    title=f"Missing duplicate operation / idempotency protection on {endpoint_path}",
                    description=(
                        f"Submitting two identical requests with the same Idempotency-Key ('{idempotency_key}') "
                        f"to {endpoint_path} returned HTTP 201 Created on both submissions."
                    ),
                    category=FindingCategory.BUSINESS_LOGIC,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    cwe="CWE-841",
                    affected_url=target_url,
                    http_method="POST",
                    evidence=ev,
                    expected_behavior="State-changing workflow endpoints deduplicate repeated requests carrying the same Idempotency-Key or nonce.",
                    observed_behavior=f"Both POST submissions with Idempotency-Key={idempotency_key} returned HTTP 201.",
                    potential_impact="Network retries or double submissions can trigger unintended duplicate operations.",
                    remediation="Enforce server-side idempotency keys or single-use transaction nonces.",
                    validation_status=ValidationStatus.STRONGLY_SUSPECTED,
                    deduplication_key=f"duplicate_op:{endpoint_path}",
                )
            )

        return {
            "target_url": target_url,
            "first_status": first_status,
            "second_status": second_status,
            "duplicate_created": duplicate_created,
        }

    def test_workflow_step_skipping(
        self,
        *,
        final_step_path: str,
        prerequisite_step_description: str = "verification step",
        auth_headers: Optional[Mapping[str, str]] = None,
        method: str = "POST",
    ) -> Dict[str, Any]:
        """
        Test transaction and workflow consistency by attempting to invoke a final workflow
        step directly without completing prerequisite steps (#46, #50).
        """
        self.safety.require_module_permission("business_logic")
        target_url = self.scope_policy.validate_api_endpoint(final_step_path, base_url=self.base_url)
        upper_method = (method or "POST").upper()
        resp = (
            self.request_fn(
                "POST",
                target_url,
                json={"_scancrawl_step_skip_probe": True},
                headers=dict(auth_headers or {}),
            )
            if upper_method == "POST"
            else self.request_fn("GET", target_url, headers=dict(auth_headers or {}))
        )
        status = int(getattr(resp, "status_code", 0))
        body_lower = (getattr(resp, "text", "") or "").lower()
        step_skip_succeeded = status == 200 and not any(
            tok in body_lower for tok in ("error", "incomplete", "prerequisite", "denied", "invalid state")
        )

        if step_skip_succeeded:
            ev = self.evidence.capture_http_exchange(
                method=upper_method,
                url=target_url,
                response=resp,
                notes=f"Final workflow step {final_step_path} succeeded without completing '{prerequisite_step_description}'",
            )
            ev["skipped_prerequisite"] = prerequisite_step_description
            self.findings.append(
                create_finding(
                    title=f"Workflow step-skipping permitted on {final_step_path}",
                    description=(
                        f"Invoking workflow completion endpoint {final_step_path} directly without completing "
                        f"the prerequisite '{prerequisite_step_description}' succeeded with HTTP 200."
                    ),
                    category=FindingCategory.BUSINESS_LOGIC,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    cwe="CWE-841",
                    affected_url=target_url,
                    http_method=upper_method,
                    evidence=ev,
                    expected_behavior="Multi-step workflows track state transitions server-side and reject out-of-sequence requests.",
                    observed_behavior=f"Direct {upper_method} {final_step_path} returned HTTP 200 without prerequisite state.",
                    potential_impact="Users can bypass mandatory verification, approval, or validation steps in multi-stage workflows.",
                    remediation="Enforce a strict server-side state machine that verifies all prior workflow steps before executing final actions.",
                    validation_status=ValidationStatus.CONFIRMED,
                    deduplication_key=f"workflow_step_skip:{final_step_path}",
                )
            )

        return {
            "target_url": target_url,
            "status_code": status,
            "step_skip_permitted": step_skip_succeeded,
        }

    def execute_custom_scenario(
        self,
        scenario: BusinessLogicScenario,
        *,
        role_headers_map: Optional[Mapping[str, Mapping[str, str]]] = None,
    ) -> Dict[str, Any]:
        """Execute a company-defined configurable business scenario and verify invariants (#51)."""
        self.safety.require_module_permission("business_logic")
        role_map = role_headers_map or {}
        step_results: List[Dict[str, Any]] = []
        failed_invariants: List[str] = []

        for step in scenario.steps:
            step_url = self.scope_policy.validate_api_endpoint(step.path, base_url=self.base_url)
            method = (step.method or "GET").upper()
            headers = dict(role_map.get(step.actor_role.lower(), {}))
            headers.update(step.headers)

            self.safety.validate_safe_http_operation(
                method,
                step_url,
                module_name="business_logic",
                field_names=tuple((step.payload or {}).keys()),
                has_body=bool(step.payload),
            )
            if method in ("POST", "PUT", "PATCH"):
                resp = self.request_fn(method, step_url, json=step.payload or {}, headers=headers)
            else:
                resp = self.request_fn(method, step_url, headers=headers)

            status = int(getattr(resp, "status_code", 0))
            body = getattr(resp, "text", "") or ""
            violated = False
            reason = ""

            if step.forbidden_statuses and status in step.forbidden_statuses:
                violated = True
                reason = f"Step '{step.step_id}' returned forbidden HTTP status {status}"
            elif step.expected_statuses and status not in step.expected_statuses:
                violated = True
                reason = f"Step '{step.step_id}' returned HTTP {status} (expected {step.expected_statuses})"
            else:
                for forbidden_sub in step.forbidden_body_substrings:
                    if forbidden_sub and forbidden_sub in body:
                        violated = True
                        reason = f"Step '{step.step_id}' response contained forbidden marker '{forbidden_sub}'"
                        break

            step_results.append({"step_id": step.step_id, "status_code": status, "violated": violated, "reason": reason})
            if violated:
                failed_invariants.append(reason)
                ev = self.evidence.capture_http_exchange(
                    method=method,
                    url=step_url,
                    response=resp,
                    notes=f"Custom business scenario '{scenario.scenario_id}' failed invariant: {reason}",
                )
                ev["scenario_id"] = scenario.scenario_id
                ev["actor_role"] = step.actor_role
                self.findings.append(
                    create_finding(
                        title=f"Business logic scenario violation: {scenario.title}",
                        description=f"{scenario.description} ({reason}).",
                        category=FindingCategory.BUSINESS_LOGIC,
                        severity=scenario.severity_on_failure,
                        confidence=Confidence.HIGH,
                        cwe=scenario.cwe,
                        affected_url=step_url,
                        http_method=method,
                        evidence=ev,
                        expected_behavior=f"Scenario '{scenario.title}' enforces expected business invariants.",
                        observed_behavior=reason,
                        potential_impact="Application business rules can be bypassed by unexpected actor or workflow sequences.",
                        remediation="Enforce server-side business rule and state invariant checks for this scenario.",
                        validation_status=ValidationStatus.CONFIRMED,
                        deduplication_key=f"biz_scenario:{scenario.scenario_id}:{step.step_id}",
                    )
                )

        return {
            "scenario_id": scenario.scenario_id,
            "passed": len(failed_invariants) == 0,
            "step_results": step_results,
            "failed_invariants": failed_invariants,
        }

    def generate_structured_manual_workflow_guide(
        self,
        *,
        discovered_forms: Sequence[Dict[str, Any]] = (),
        api_endpoints: Sequence[str] = (),
    ) -> Dict[str, Any]:
        """Generate a 15-domain structured manual/assisted business-logic test guide for this target."""
        return generate_structured_manual_workflow_guide(
            target_url=self.base_url,
            discovered_forms=discovered_forms,
            api_endpoints=api_endpoints,
        )


def generate_structured_manual_workflow_guide(
    *,
    target_url: str,
    discovered_forms: Sequence[Dict[str, Any]] = (),
    api_endpoints: Sequence[str] = (),
) -> Dict[str, Any]:
    """
    Phase 2.5 — Structured Manual / Assisted Business-Logic Assessment Guide.
    When multi-account credentials or destructive workflow prerequisites are not
    supplied for automated execution, generates a comprehensive 15-domain manual
    verification guide tailored to discovered forms and API routes.
    """
    sample_forms = [str(f.get("action") or f.get("action_url") or target_url) for f in discovered_forms[:10]]
    sample_apis = [str(ep) for ep in list(api_endpoints)[:15]]

    workflow_domains = [
        {
            "domain_id": "authentication_requirements",
            "title": "Authentication Requirements on Multi-Step Workflows",
            "verification_steps": [
                "Replay each post-login form action and API route without session cookies or Authorization headers.",
                "Confirm the server returns HTTP 401/403 or redirects to login without executing the business action.",
            ],
            "target_endpoints": sample_forms or sample_apis or [target_url],
        },
        {
            "domain_id": "authorization_requirements",
            "title": "Vertical & Role-Based Authorization Requirements",
            "verification_steps": [
                "Authenticate as a low-privilege role (e.g., standard user/customer) and attempt administrative or back-office operations.",
                "Confirm role checks are enforced server-side on every controller action.",
            ],
            "target_endpoints": sample_apis or [target_url],
        },
        {
            "domain_id": "role_and_ownership_enforcement",
            "title": "Resource Ownership & Tenant Boundary Enforcement",
            "verification_steps": [
                "Create or locate a resource owned by Account A and attempt read/write/delete operations using Account B's session.",
                "Verify the backend binds resource lookup queries to the authenticated principal's account/tenant ID.",
            ],
            "target_endpoints": sample_apis or [target_url],
        },
        {
            "domain_id": "transaction_state_transitions",
            "title": "Transaction State Transition Integrity",
            "verification_steps": [
                "Attempt invalid state transitions (e.g., pending -> completed without payment, or cancelled -> refunded).",
                "Confirm the server enforces a strict finite-state machine for order/workflow states.",
            ],
            "target_endpoints": sample_forms or sample_apis or [target_url],
        },
        {
            "domain_id": "duplicate_transaction_protection",
            "title": "Duplicate Submission & Concurrency Protection",
            "verification_steps": [
                "Submit identical non-destructive workflow requests rapidly or replay a completed submission.",
                "Confirm duplicate submissions are rejected and do not double-credit or duplicate records.",
            ],
            "target_endpoints": sample_forms or sample_apis or [target_url],
        },
        {
            "domain_id": "idempotency_behavior",
            "title": "API Idempotency Key & Safe Retry Behavior",
            "verification_steps": [
                "Verify state-changing POST/PUT/PATCH endpoints honor Idempotency-Key headers or transaction nonces.",
                "Confirm retrying a request with the same idempotency token returns the original result without side effects.",
            ],
            "target_endpoints": sample_apis or [target_url],
        },
        {
            "domain_id": "parameter_tampering",
            "title": "Server-Side Validation Against Parameter Tampering",
            "verification_steps": [
                "Modify hidden form inputs, numeric quantities, prices, discount codes, and status flags (e.g., negative or zero values).",
                "Verify all financial and privilege values are recomputed server-side.",
            ],
            "target_endpoints": sample_forms or sample_apis or [target_url],
        },
        {
            "domain_id": "idor_indicators",
            "title": "Insecure Direct Object Reference (IDOR / BOLA) Verification",
            "verification_steps": [
                "Substitute sequential or UUID object identifiers in path segments, query parameters, and JSON bodies across two test accounts.",
                "Verify unauthorized cross-account object references return HTTP 403/404.",
            ],
            "target_endpoints": sample_apis or [target_url],
        },
        {
            "domain_id": "cross_account_data_isolation",
            "title": "Cross-Account & Cross-Tenant Data Isolation",
            "verification_steps": [
                "Inspect bulk export, search, GraphQL list queries, and report endpoints for cross-tenant data leakage.",
                "Confirm tenant/organization scoping filters cannot be overridden via client query parameters.",
            ],
            "target_endpoints": sample_apis or [target_url],
        },
        {
            "domain_id": "function_level_access_control",
            "title": "Broken Function Level Authorization (BFLA) Checks",
            "verification_steps": [
                "Test administrative HTTP methods (POST, PUT, DELETE, PATCH) on endpoints where standard users only have GET access.",
                "Verify undocumented or internal management routes enforce role authorization.",
            ],
            "target_endpoints": sample_apis or [target_url],
        },
        {
            "domain_id": "csrf_protection",
            "title": "Cross-Site Request Forgery (CSRF) & Origin Validation",
            "verification_steps": [
                "Submit state-changing requests with an omitted or invalid anti-CSRF token and a cross-site Origin/Referer header.",
                "Confirm the server rejects forged cross-origin state changes and sets SameSite=Lax/Strict on session cookies.",
            ],
            "target_endpoints": sample_forms or [target_url],
        },
        {
            "domain_id": "workflow_sequencing",
            "title": "Multi-Step Workflow Step-Skipping Prevention",
            "verification_steps": [
                "Call final confirmation or commit endpoints directly without completing prerequisite verification or review steps.",
                "Confirm the server tracks step completion in server-side session state.",
            ],
            "target_endpoints": sample_forms or sample_apis or [target_url],
        },
        {
            "domain_id": "rate_limit_enforcement",
            "title": "Workflow & Action Rate-Limit Enforcement",
            "verification_steps": [
                "Send a bounded burst (<=5 requests) to high-value workflow endpoints (login, OTP, password reset, coupon check).",
                "Verify rate-limiting headers (RateLimit-*, Retry-After) or HTTP 429 enforcement thresholds are configured.",
            ],
            "target_endpoints": sample_forms or sample_apis or [target_url],
        },
        {
            "domain_id": "sensitive_action_confirmation",
            "title": "Re-Authentication & Step-Up Confirmation for Sensitive Actions",
            "verification_steps": [
                "Attempt password change, email change, MFA modification, or API key creation inside an existing session.",
                "Confirm the workflow requires current password re-entry or step-up MFA verification.",
            ],
            "target_endpoints": sample_forms or sample_apis or [target_url],
        },
        {
            "domain_id": "privilege_boundaries",
            "title": "Mass Assignment & Privilege Boundary Enforcement",
            "verification_steps": [
                "Inject privilege attributes (role, is_admin, permissions, organization_id, plan_tier) into profile or registration payloads.",
                "Confirm server-side DTO allowlists ignore or reject unpermitted privilege fields.",
            ],
            "target_endpoints": sample_forms or sample_apis or [target_url],
        },
    ]

    return {
        "target_url": target_url,
        "guide_type": "structured_manual_business_logic_assessment_guide",
        "domains_count": len(workflow_domains),
        "domains": workflow_domains,
    }
