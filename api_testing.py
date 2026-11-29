"""Active and specification-driven API security testing module (Part A Section 6 & Part B #60, #82).

Implements capabilities #35-#43 and containment #60:
35. Active API endpoint security assessment (within approved scope and budget)
36. OpenAPI/Swagger specification-driven test generation
37. Parameter boundary testing
38. Safe, non-destructive API fuzzing
39. API authorization testing (unauthenticated and cross-role BFLA/BOLA checks)
40. HTTP method restriction testing
41. Structural API response comparison (reducing false positives)
42. API authentication testing using approved credentials
43. Non-disruptive API rate-limit verification
"""

from dataclasses import dataclass, field
import hashlib
import json
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urlencode, urljoin

from api_discovery import APISpecSummary, DiscoveredEndpoint
from evidence import CredentialVault, EvidenceCollector
from findings import Confidence, Finding, FindingCategory, Severity, ValidationStatus, create_finding
from network_containment import ActiveSafetyController
from scope import ScopePolicy

_SAFE_BOUNDARY_PROBES: Tuple[Tuple[str, str], ...] = (
    ("negative_boundary", "-1"),
    ("zero_boundary", "0"),
    ("overflow_int_boundary", "2147483648"),
    ("unexpected_type_token", "scancrawl_type_probe"),
)


@dataclass(frozen=True)
class GeneratedAPITestCase:
    """Test case generated from an OpenAPI/Swagger endpoint specification (#36)."""

    endpoint_path: str
    declared_methods: Tuple[str, ...]
    auth_declared: bool
    is_sensitive: bool
    test_type: str  # "auth_enforcement" | "method_restriction" | "boundary_fuzz" | "rate_limit"


@dataclass(frozen=True)
class APIResponseComparison:
    """Normalized comparison between two API responses (#41, #109)."""

    status_match: bool
    json_keys_match: bool
    body_hash_match: bool
    similarity_ratio: float
    is_meaningfully_different: bool


def compare_api_responses(resp_a: Any, resp_b: Any) -> APIResponseComparison:
    """Compare two HTTP responses structurally to identify suspicious differences (#41, #109)."""
    status_a = int(getattr(resp_a, "status_code", 0))
    status_b = int(getattr(resp_b, "status_code", 0))
    text_a = (getattr(resp_a, "text", "") or "").strip()
    text_b = (getattr(resp_b, "text", "") or "").strip()

    hash_a = hashlib.sha256(text_a.encode("utf-8", errors="ignore")).hexdigest()
    hash_b = hashlib.sha256(text_b.encode("utf-8", errors="ignore")).hexdigest()

    keys_a: Set[str] = set()
    keys_b: Set[str] = set()
    try:
        obj_a = json.loads(text_a)
        if isinstance(obj_a, dict):
            keys_a = set(obj_a.keys())
    except Exception:
        pass
    try:
        obj_b = json.loads(text_b)
        if isinstance(obj_b, dict):
            keys_b = set(obj_b.keys())
    except Exception:
        pass

    keys_match = (keys_a == keys_b) if (keys_a or keys_b) else (hash_a == hash_b)
    if keys_a or keys_b:
        union_len = max(1, len(keys_a | keys_b))
        sim = round(len(keys_a & keys_b) / float(union_len), 3)
    else:
        sim = 1.0 if hash_a == hash_b else 0.0

    different = (status_a != status_b) or (not keys_match)
    return APIResponseComparison(
        status_match=(status_a == status_b),
        json_keys_match=keys_match,
        body_hash_match=(hash_a == hash_b),
        similarity_ratio=sim,
        is_meaningfully_different=different,
    )


def generate_openapi_test_cases(
    spec: APISpecSummary,
    *,
    max_endpoints: int = 10,
) -> List[GeneratedAPITestCase]:
    """Generate safe, bounded test cases from an OpenAPI specification (#36)."""
    cases: List[GeneratedAPITestCase] = []
    for ep in spec.endpoints[:max_endpoints]:
        if ep.auth_declared or ep.is_sensitive_name:
            cases.append(
                GeneratedAPITestCase(
                    endpoint_path=ep.path,
                    declared_methods=ep.methods,
                    auth_declared=ep.auth_declared,
                    is_sensitive=ep.is_sensitive_name,
                    test_type="auth_enforcement",
                )
            )
        if "GET" in ep.methods:
            cases.append(
                GeneratedAPITestCase(
                    endpoint_path=ep.path,
                    declared_methods=ep.methods,
                    auth_declared=ep.auth_declared,
                    is_sensitive=ep.is_sensitive_name,
                    test_type="boundary_fuzz",
                )
            )
            if len(ep.methods) == 1:
                cases.append(
                    GeneratedAPITestCase(
                        endpoint_path=ep.path,
                        declared_methods=ep.methods,
                        auth_declared=ep.auth_declared,
                        is_sensitive=ep.is_sensitive_name,
                        test_type="method_restriction",
                    )
                )
    return cases


class APISecurityTester:
    """
    Executes active, non-destructive API security assessments including OpenAPI test
    generation, parameter boundary & safe fuzzing, authentication/authorization
    verification, HTTP method restriction checks, response comparison, and rate-limit
    verification (#35-#43).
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
        self.endpoints_tested: List[str] = []

    @staticmethod
    def _materialize_route_path(route_template: str, param_value: str = "1") -> str:
        """Replace OpenAPI path parameters like /users/{id} with a concrete synthetic test ID."""
        import re

        return re.sub(r"\{[^}]+\}", param_value, route_template)

    def assess_api_endpoint(
        self,
        endpoint: DiscoveredEndpoint,
        *,
        primary_auth_headers: Optional[Mapping[str, str]] = None,
        secondary_role_headers: Optional[Mapping[str, str]] = None,
        secondary_role_name: str = "customer",
        run_boundary_probes: bool = True,
        run_method_probes: bool = True,
    ) -> Dict[str, Any]:
        """Run active, non-destructive security checks on an in-scope API endpoint (#35, #37-#42)."""
        self.safety.require_module_permission("api_testing")

        concrete_path = self._materialize_route_path(endpoint.path, "1")
        target_url = self.scope_policy.validate_api_endpoint(concrete_path, base_url=self.base_url)

        is_dest, reason = self.safety.is_destructive_or_financial(target_url, method="GET")
        if is_dest and not self.safety.allow_destructive_operations:
            return {"endpoint": target_url, "tested": False, "skipped_reason": reason}

        self.endpoints_tested.append(target_url)
        auth_hdrs = dict(primary_auth_headers or {})

        # 1. Baseline authenticated (or primary) GET request
        baseline_resp = self.request_fn("GET", target_url, headers=auth_hdrs)
        baseline_status = int(getattr(baseline_resp, "status_code", 0))

        # 2. API Authentication & Authorization Enforcement (#39, #41, #42)
        if endpoint.auth_declared or endpoint.is_sensitive_name:
            unauth_resp = self.request_fn("GET", target_url)
            unauth_status = int(getattr(unauth_resp, "status_code", 0))
            comp = compare_api_responses(baseline_resp, unauth_resp) if auth_hdrs else None
            unauth_text = (getattr(unauth_resp, "text", "") or "").lstrip()
            looks_like_html_soft404 = unauth_text[:64].lower().startswith(("<!doctype html", "<html"))

            if unauth_status == 200 and not looks_like_html_soft404 and (
                comp is None or not comp.is_meaningfully_different
            ):
                ev = self.evidence.capture_http_exchange(
                    method="GET",
                    url=target_url,
                    response=unauth_resp,
                    notes="API endpoint declaring authentication returned HTTP 200 to an unauthenticated request",
                )
                ev["auth_declared_in_spec"] = str(endpoint.auth_declared)
                self.findings.append(
                    create_finding(
                        title=f"Unauthenticated access permitted on protected API endpoint {endpoint.path}",
                        description=(
                            f"API endpoint {endpoint.path} declares authentication requirements or exposes a "
                            "sensitive resource, yet an unauthenticated GET request succeeded with HTTP 200."
                        ),
                        category=FindingCategory.API,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        cwe="CWE-306",
                        affected_url=target_url,
                        http_method="GET",
                        evidence=ev,
                        expected_behavior="Protected API endpoints reject unauthenticated requests with HTTP 401/403.",
                        observed_behavior=f"Unauthenticated GET {concrete_path} returned HTTP 200 with API data.",
                        potential_impact="Anonymous callers can read protected API resources without credentials.",
                        remediation="Enforce authentication and scope validation middleware on the API route.",
                        validation_status=ValidationStatus.CONFIRMED,
                        deduplication_key=f"api_unauth_access:{endpoint.path}",
                    )
                )

            if secondary_role_headers and baseline_status == 200 and endpoint.is_sensitive_name:
                sec_resp = self.request_fn("GET", target_url, headers=dict(secondary_role_headers))
                sec_status = int(getattr(sec_resp, "status_code", 0))
                sec_comp = compare_api_responses(baseline_resp, sec_resp)
                if sec_status == 200 and not sec_comp.is_meaningfully_different:
                    ev = self.evidence.capture_http_exchange(
                        method="GET",
                        url=target_url,
                        response=sec_resp,
                        notes=f"Lower-privilege role '{secondary_role_name}' received identical 200 response on sensitive endpoint",
                    )
                    ev["tested_role"] = secondary_role_name
                    self.findings.append(
                        create_finding(
                            title=f"Broken function-level authorization on API endpoint {endpoint.path}",
                            description=(
                                f"Sensitive API endpoint {endpoint.path} returned identical HTTP 200 data "
                                f"when queried with lower-privilege role '{secondary_role_name}'."
                            ),
                            category=FindingCategory.API,
                            severity=Severity.HIGH,
                            confidence=Confidence.HIGH,
                            cwe="CWE-285",
                            affected_url=target_url,
                            http_method="GET",
                            evidence=ev,
                            expected_behavior="Sensitive administrative or privileged API routes deny lower-privilege tokens with HTTP 403.",
                            observed_behavior=f"Role '{secondary_role_name}' received HTTP 200 matching privileged response.",
                            potential_impact="Lower-privilege API users can access privileged function-level endpoints.",
                            remediation="Verify caller role/scopes on every sensitive API operation (OWASP API5:2023).",
                            validation_status=ValidationStatus.CONFIRMED,
                            deduplication_key=f"api_bfla:{secondary_role_name}:{endpoint.path}",
                        )
                    )

        # 3. Parameter Boundary Testing & Safe Non-Destructive Fuzzing (#37, #38)
        if run_boundary_probes and "GET" in endpoint.methods:
            for probe_label, probe_val in _SAFE_BOUNDARY_PROBES[:2]:
                probe_path = self._materialize_route_path(endpoint.path, probe_val)
                probe_url = self.scope_policy.validate_api_endpoint(probe_path, base_url=self.base_url)
                sep = "&" if "?" in probe_url else "?"
                fuzzed_url = f"{probe_url}{sep}{urlencode({'limit': probe_val, 'id': probe_val})}"
                self.scope_policy.validate_url(fuzzed_url)
                probe_resp = self.request_fn("GET", fuzzed_url, headers=auth_hdrs)
                probe_status = int(getattr(probe_resp, "status_code", 0))
                probe_text = getattr(probe_resp, "text", "") or ""
                if probe_status >= 500 or "traceback" in probe_text.lower() or "sqlstate" in probe_text.lower():
                    ev = self.evidence.capture_http_exchange(
                        method="GET",
                        url=fuzzed_url,
                        response=probe_resp,
                        notes=f"Boundary probe '{probe_label}' ({probe_val}) triggered HTTP {probe_status}",
                    )
                    ev["boundary_probe"] = f"{probe_label}={probe_val}"
                    self.findings.append(
                        create_finding(
                            title=f"API endpoint unhandled server error on boundary input ({endpoint.path})",
                            description=(
                                f"Supplying safe boundary parameter value ({probe_label}={probe_val}) to "
                                f"{endpoint.path} caused the server to return HTTP {probe_status}."
                            ),
                            category=FindingCategory.API,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            cwe="CWE-20",
                            affected_url=target_url,
                            http_method="GET",
                            evidence=ev,
                            expected_behavior="API endpoints validate parameter bounds and return structured HTTP 400/422 client errors.",
                            observed_behavior=f"Boundary input {probe_label}={probe_val} triggered HTTP {probe_status}.",
                            potential_impact="Unhandled boundary values can cause unhandled exceptions, denial of service, or logic faults.",
                            remediation="Enforce strict input type and range validation before executing downstream queries.",
                            validation_status=ValidationStatus.CONFIRMED,
                            deduplication_key=f"api_boundary_500:{endpoint.path}:{probe_label}",
                        )
                    )
                    break

        # 4. HTTP Method Restriction Testing (#40)
        if run_method_probes and tuple(endpoint.methods) == ("GET",):
            self.safety.validate_safe_http_operation("POST", target_url, module_name="api_testing", has_body=True)
            post_resp = self.request_fn(
                "POST",
                target_url,
                json={"_scancrawl_method_probe": True},
                headers=auth_hdrs,
            )
            post_status = int(getattr(post_resp, "status_code", 0))
            if post_status in (200, 201):
                ev = self.evidence.capture_http_exchange(
                    method="POST",
                    url=target_url,
                    response=post_resp,
                    notes="GET-only OpenAPI endpoint accepted an undocumented POST request with HTTP 200/201",
                )
                ev["declared_methods"] = ",".join(endpoint.methods)
                self.findings.append(
                    create_finding(
                        title=f"API endpoint accepts undocumented HTTP POST method ({endpoint.path})",
                        description=(
                            f"OpenAPI documentation declares only {','.join(endpoint.methods)} for {endpoint.path}, "
                            f"but the endpoint accepted a POST request with HTTP {post_status}."
                        ),
                        category=FindingCategory.API,
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        cwe="CWE-749",
                        affected_url=target_url,
                        http_method="POST",
                        evidence=ev,
                        expected_behavior="Endpoints reject undocumented HTTP verbs with HTTP 405 Method Not Allowed.",
                        observed_behavior=f"Undocumented POST to {concrete_path} returned HTTP {post_status}.",
                        potential_impact="Undocumented verb handlers may bypass method-specific middleware or authorization rules.",
                        remediation="Restrict route handlers to explicitly intended HTTP methods and return 405 for all others.",
                        validation_status=ValidationStatus.STRONGLY_SUSPECTED,
                        deduplication_key=f"api_undocumented_method:POST:{endpoint.path}",
                    )
                )

        return {
            "endpoint": target_url,
            "tested": True,
            "baseline_status": baseline_status,
        }

    def assess_rate_limiting(
        self,
        endpoint_path: str,
        *,
        burst_count: int = 4,
        auth_headers: Optional[Mapping[str, str]] = None,
    ) -> Dict[str, Any]:
        """
        Verify rate-limit enforcement using a small, non-disruptive read-only burst
        (capped at 5 requests) without overwhelming the target service (#43).
        """
        self.safety.require_module_permission("api_testing")
        bounded_burst = max(2, min(int(burst_count), 5))
        target_url = self.scope_policy.validate_api_endpoint(endpoint_path, base_url=self.base_url)
        headers = dict(auth_headers or {})

        statuses: List[int] = []
        rate_headers_seen: List[str] = []
        last_resp = None

        for _ in range(bounded_burst):
            resp = self.request_fn("GET", target_url, headers=headers)
            last_resp = resp
            statuses.append(int(getattr(resp, "status_code", 0)))
            resp_hdrs = {str(k).lower(): str(v) for k, v in (getattr(resp, "headers", {}) or {}).items()}
            for hdr_name in ("ratelimit-remaining", "x-ratelimit-remaining", "retry-after", "ratelimit-limit", "x-ratelimit-limit"):
                if hdr_name in resp_hdrs and hdr_name not in rate_headers_seen:
                    rate_headers_seen.append(hdr_name)

        throttled = 429 in statuses
        enforced_or_advertised = throttled or bool(rate_headers_seen)

        if not enforced_or_advertised and last_resp is not None:
            ev = self.evidence.capture_http_exchange(
                method="GET",
                url=target_url,
                response=last_resp,
                notes=f"Sent {bounded_burst} controlled GET probes; no 429 or RateLimit headers observed",
            )
            ev["burst_requests_sent"] = str(bounded_burst)
            self.findings.append(
                create_finding(
                    title=f"No rate-limit headers or throttling observed on API endpoint {endpoint_path}",
                    description=(
                        f"A controlled {bounded_burst}-request check against {endpoint_path} completed "
                        "without observing RateLimit headers or HTTP 429 throttling."
                    ),
                    category=FindingCategory.API,
                    severity=Severity.LOW,
                    confidence=Confidence.LOW,
                    cwe="CWE-770",
                    affected_url=target_url,
                    http_method="GET",
                    evidence=ev,
                    expected_behavior="API endpoints enforce request quotas and advertise limits via RateLimit headers.",
                    observed_behavior=f"All {bounded_burst} requests returned {statuses} with no RateLimit headers.",
                    potential_impact="Unthrottled API endpoints may be susceptible to automated scraping or resource exhaustion (OWASP API4:2023).",
                    remediation="Configure per-client and per-endpoint rate limiting at the API gateway or application middleware.",
                    validation_status=ValidationStatus.REQUIRES_MANUAL_VALIDATION,
                    deduplication_key=f"api_rate_limit_active:{endpoint_path}",
                )
            )

        return {
            "endpoint": target_url,
            "requests_sent": bounded_burst,
            "statuses": statuses,
            "throttled_429": throttled,
            "rate_limit_headers": rate_headers_seen,
        }
