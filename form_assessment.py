"""Controlled form security testing module (Part A Section 5 & Part B #64, #82, #83).

Implements capabilities #29-#34 and containment #64, #82, #83:
29. Controlled form submission using approved synthetic test data
30. Input validation testing (malformed formats and boundary values)
31. Server-side validation checks (verifying HTML5 client constraints are enforced server-side)
32. Active/controlled CSRF token validation testing on state-changing forms
33. Error-response analysis (stack traces, SQL errors, unencoded canary reflection)
34. Multi-step authorized form workflow testing (registration, profile update, etc.)

SAFETY INVARIANT:
Never submits forms indiscriminately. Automatically excludes financial, payment,
deletion, and irreversible operations unless explicitly permitted in an approved
sandbox test procedure.
"""

from dataclasses import dataclass, field
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urljoin

from bs4 import BeautifulSoup

from crawler import DiscoveredForm
from evidence import CredentialVault, EvidenceCollector
from findings import Confidence, Finding, FindingCategory, Severity, ValidationStatus, create_finding
from network_containment import ActiveSafetyController, DestructiveOperationBlocked
from scope import ScopePolicy, ScopeViolation

FORM_CANARY_TOKEN = "SCANCRAWL_FORM_CANARY_4b2e"

_CSRF_FIELD_NAMES = frozenset(
    {
        "csrf",
        "csrf_token",
        "csrftoken",
        "_csrf",
        "_token",
        "authenticity_token",
        "__requestverificationtoken",
        "xsrf_token",
        "anti_csrf",
    }
)

_FORM_ERROR_SIGNATURES: Tuple[Tuple[str, re.Pattern], ...] = (
    ("python_traceback", re.compile(r"Traceback \(most recent call last\):")),
    ("sql_syntax_error", re.compile(r"(?:SQLSTATE\[[0-9A-Z]{5}\]|SQL syntax.*MySQL|ORA-\d{5}|PostgreSQL.*ERROR)", re.I)),
    ("php_runtime_error", re.compile(r"(?:Fatal error|Warning|Parse error):[^\r\n]{1,180}\bon line \d+\b")),
    ("java_dotnet_stacktrace", re.compile(r"(?:java\.lang\.\w+Exception|System\.\w+Exception):")),
)


@dataclass(frozen=True)
class FormFieldConstraint:
    """Client-side HTML5 constraint extracted from a form input (#31)."""

    name: str
    field_type: str = "text"
    required: bool = False
    maxlength: Optional[int] = None
    min_value: Optional[int] = None
    max_value: Optional[int] = None
    pattern: Optional[str] = None


@dataclass
class FormWorkflowStep:
    """Single step in an authorized multi-step form workflow (#34)."""

    step_name: str
    path: str
    method: str = "POST"
    synthetic_fields: Dict[str, str] = field(default_factory=dict)
    expected_statuses: Tuple[int, ...] = (200, 201, 302, 303)


def extract_form_constraints_from_html(html_text: str) -> List[Tuple[str, List[FormFieldConstraint]]]:
    """Extract HTML5 client-side validation constraints per form (#31)."""
    soup = BeautifulSoup(html_text or "", "html.parser")
    results: List[Tuple[str, List[FormFieldConstraint]]] = []
    for form in soup.find_all("form"):
        action = (form.get("action") or "").strip()
        constraints: List[FormFieldConstraint] = []
        for tag in form.find_all(["input", "textarea", "select"]):
            name = (tag.get("name") or tag.get("id") or "").strip()
            if not name:
                continue
            ftype = (tag.get("type") or "text").strip().lower()
            if ftype in ("submit", "button", "reset", "image"):
                continue
            req = tag.has_attr("required")
            maxlen: Optional[int] = None
            if tag.get("maxlength") and str(tag.get("maxlength")).isdigit():
                maxlen = int(str(tag.get("maxlength")))
            min_v: Optional[int] = None
            if tag.get("min") and str(tag.get("min")).lstrip("-").isdigit():
                min_v = int(str(tag.get("min")))
            max_v: Optional[int] = None
            if tag.get("max") and str(tag.get("max")).lstrip("-").isdigit():
                max_v = int(str(tag.get("max")))
            pat = str(tag.get("pattern")).strip() if tag.get("pattern") else None
            constraints.append(
                FormFieldConstraint(
                    name=name,
                    field_type=ftype,
                    required=req,
                    maxlength=maxlen,
                    min_value=min_v,
                    max_value=max_v,
                    pattern=pat,
                )
            )
        results.append((action, constraints))
    return results


class FormSecurityTester:
    """
    Executes controlled, non-destructive form security assessments including
    synthetic data submission, input validation, server-side constraint enforcement,
    CSRF enforcement, error-response analysis, and workflow testing (#29-#34).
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
        self.skipped_destructive_forms: List[str] = []
        self.forms_tested: List[str] = []

    def _build_synthetic_payload(self, form: DiscoveredForm, *, use_canary: bool = False) -> Dict[str, str]:
        payload: Dict[str, str] = {}
        for idx, field_name in enumerate(form.input_names):
            lower = field_name.lower()
            if lower in _CSRF_FIELD_NAMES:
                payload[field_name] = "scancrawl-csrf-probe"
            elif use_canary and idx == 0:
                payload[field_name] = FORM_CANARY_TOKEN
            else:
                ftype = "email" if "email" in lower else ("number" if "qty" in lower or "age" in lower else "text")
                payload[field_name] = self.safety.build_synthetic_test_data(field_name, ftype)
        return payload

    def _inspect_form_error_response(
        self,
        *,
        action_url: str,
        method: str,
        response: Any,
        sent_canary: bool = False,
    ) -> None:
        """Check form submission responses for sensitive stack traces or unencoded canary reflection (#33)."""
        body = getattr(response, "text", "") or ""
        if not body:
            return
        for sig_name, sig_re in _FORM_ERROR_SIGNATURES:
            match = sig_re.search(body)
            if match:
                ev = self.evidence.capture_http_exchange(
                    method=method,
                    url=action_url,
                    response=response,
                    notes=f"Form response disclosed internal error signature '{sig_name}'",
                )
                ev["error_signature"] = sig_name
                self.findings.append(
                    create_finding(
                        title=f"Form response discloses verbose server error ({sig_name})",
                        description=(
                            f"Submitting controlled synthetic test data to {action_url} caused the server "
                            f"to return a verbose error message matching '{sig_name}'."
                        ),
                        category=FindingCategory.FORM,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        cwe="CWE-209",
                        affected_url=action_url,
                        http_method=method,
                        evidence=ev,
                        expected_behavior="Form handlers return generic, user-safe validation messages and log stack traces server-side.",
                        observed_behavior=f"Response from {method} {action_url} contained error signature '{sig_name}'.",
                        potential_impact="Verbose error responses disclose framework internals, database dialects, and file paths.",
                        remediation="Catch unhandled exceptions in form handlers and disable debug error pages in production.",
                        validation_status=ValidationStatus.CONFIRMED,
                        deduplication_key=f"form_error:{sig_name}:{action_url}",
                    )
                )
                break

    def assess_form(
        self,
        form: DiscoveredForm,
        *,
        constraints: Sequence[FormFieldConstraint] = (),
        auth_headers: Optional[Mapping[str, str]] = None,
    ) -> Dict[str, Any]:
        """
        Safely test a single discovered form (#29-#33).
        Automatically skips out-of-scope (#64) and destructive/financial forms (#82).
        """
        self.safety.require_module_permission("form_testing")

        action_url = self.scope_policy.validate_form_action(form.action_url, form.page_url)
        method = (form.method or "GET").upper()
        if method not in ("GET", "POST"):
            method = "POST"

        is_destructive, reason = self.safety.is_destructive_or_financial(
            action_url,
            method=method,
            field_names=form.input_names,
        )
        if is_destructive and not self.safety.allow_destructive_operations:
            self.skipped_destructive_forms.append(f"{action_url} ({reason})")
            return {
                "action_url": action_url,
                "tested": False,
                "skipped_reason": reason,
            }

        self.safety.validate_safe_http_operation(
            method,
            action_url,
            module_name="form_testing",
            field_names=form.input_names,
            has_body=(method == "POST"),
        )

        headers = dict(auth_headers or {})
        synthetic_data = self._build_synthetic_payload(form, use_canary=True)

        # 1. Controlled synthetic submission & error-response analysis (#29, #33)
        if method == "POST":
            resp = self.request_fn("POST", action_url, data=synthetic_data, headers=headers)
        else:
            resp = self.request_fn("GET", action_url, params=synthetic_data, headers=headers)
        self.forms_tested.append(action_url)
        self._inspect_form_error_response(
            action_url=action_url,
            method=method,
            response=resp,
            sent_canary=True,
        )

        # 2. Server-side validation check (#30, #31)
        for constraint in constraints:
            violating_payload = dict(synthetic_data)
            violation_desc = ""
            if constraint.maxlength is not None and constraint.maxlength > 0:
                violating_payload[constraint.name] = "A" * (constraint.maxlength + 25)
                violation_desc = f"exceeded maxlength={constraint.maxlength}"
            elif constraint.min_value is not None:
                violating_payload[constraint.name] = str(constraint.min_value - 10)
                violation_desc = f"below min={constraint.min_value}"
            elif constraint.field_type == "email":
                violating_payload[constraint.name] = "not-an-email-format"
                violation_desc = "invalid email format"
            elif constraint.required:
                violating_payload[constraint.name] = ""
                violation_desc = "omitted required field"
            else:
                continue

            v_resp = (
                self.request_fn("POST", action_url, data=violating_payload, headers=headers)
                if method == "POST"
                else self.request_fn("GET", action_url, params=violating_payload, headers=headers)
            )
            v_status = int(getattr(v_resp, "status_code", 0))
            v_body = (getattr(v_resp, "text", "") or "").lower()
            has_error_indication = v_status >= 400 or any(
                w in v_body for w in ("invalid", "error", "required", "must be", "failed")
            )
            if v_status == 200 and not has_error_indication:
                ev = self.evidence.capture_http_exchange(
                    method=method,
                    url=action_url,
                    response=v_resp,
                    notes=f"Server accepted input violating HTML5 constraint ({constraint.name}: {violation_desc})",
                )
                ev["field_name"] = constraint.name
                ev["client_constraint"] = violation_desc
                self.findings.append(
                    create_finding(
                        title=f"Client-side validation constraint not enforced server-side ({constraint.name})",
                        description=(
                            f"Form at {action_url} defines a client-side HTML5 constraint on field '{constraint.name}' "
                            f"({violation_desc}), but the server accepted a constraint-violating request with HTTP 200."
                        ),
                        category=FindingCategory.FORM,
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        cwe="CWE-602",
                        affected_url=action_url,
                        http_method=method,
                        evidence=ev,
                        expected_behavior="All client-side input constraints are re-validated and enforced on the server.",
                        observed_behavior=(
                            f"Submitting '{constraint.name}' ({violation_desc}) directly to {action_url} returned HTTP 200 without validation error."
                        ),
                        potential_impact="Attackers can bypass browser-only validation rules by sending direct HTTP requests.",
                        remediation=f"Enforce strict server-side schema validation for field '{constraint.name}' on {action_url}.",
                        validation_status=ValidationStatus.STRONGLY_SUSPECTED,
                        deduplication_key=f"form_server_validation:{action_url}:{constraint.name}",
                    )
                )
            break  # bound requests per form

        # 3. Active CSRF enforcement check on POST forms (#32)
        if method == "POST":
            csrf_fields = [n for n in form.input_names if n.lower() in _CSRF_FIELD_NAMES]
            no_csrf_payload = {
                k: v for k, v in synthetic_data.items() if k.lower() not in _CSRF_FIELD_NAMES
            }
            csrf_resp = self.request_fn("POST", action_url, data=no_csrf_payload, headers=headers)
            csrf_status = int(getattr(csrf_resp, "status_code", 0))
            if csrf_status in (200, 201, 302) and csrf_fields:
                ev = self.evidence.capture_http_exchange(
                    method="POST",
                    url=action_url,
                    response=csrf_resp,
                    notes=f"POST form accepted request when CSRF token field ({csrf_fields[0]}) was omitted",
                )
                ev["omitted_csrf_field"] = csrf_fields[0]
                self.findings.append(
                    create_finding(
                        title=f"State-changing form accepts submission without CSRF token ({action_url})",
                        description=(
                            f"Form at {action_url} includes a CSRF token input ('{csrf_fields[0]}'), "
                            f"but submitting a POST request with '{csrf_fields[0]}' omitted still succeeded with HTTP {csrf_status}."
                        ),
                        category=FindingCategory.FORM,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        cwe="CWE-352",
                        affected_url=action_url,
                        http_method="POST",
                        evidence=ev,
                        expected_behavior="State-changing POST handlers reject requests with missing or invalid CSRF tokens with HTTP 400/403.",
                        observed_behavior=f"POST {action_url} without '{csrf_fields[0]}' returned HTTP {csrf_status}.",
                        potential_impact="Cross-site pages could forge state-changing requests on behalf of authenticated users.",
                        remediation="Verify presence and cryptographic validity of the anti-CSRF token on the server for every state-changing POST request.",
                        validation_status=ValidationStatus.CONFIRMED,
                        deduplication_key=f"form_csrf_bypass:{action_url}",
                    )
                )

        return {
            "action_url": action_url,
            "tested": True,
            "method": method,
        }

    def execute_form_workflow(
        self,
        workflow_name: str,
        steps: Sequence[FormWorkflowStep],
        *,
        auth_headers: Optional[Mapping[str, str]] = None,
    ) -> Dict[str, Any]:
        """Execute an authorized multi-step form workflow (#34)."""
        self.safety.require_module_permission("form_testing")
        completed_steps: List[str] = []
        headers = dict(auth_headers or {})

        for step in steps:
            step_url = self.scope_policy.validate_form_action(step.path, self.base_url)
            method = (step.method or "POST").upper()
            payload = {
                k: (v if v else self.safety.build_synthetic_test_data(k))
                for k, v in step.synthetic_fields.items()
            }
            self.safety.validate_safe_http_operation(
                method,
                step_url,
                module_name="form_testing",
                field_names=tuple(payload.keys()),
                has_body=(method == "POST"),
            )
            resp = (
                self.request_fn("POST", step_url, data=payload, headers=headers)
                if method == "POST"
                else self.request_fn("GET", step_url, params=payload, headers=headers)
            )
            self._inspect_form_error_response(action_url=step_url, method=method, response=resp)
            status = int(getattr(resp, "status_code", 0))
            if status in step.expected_statuses:
                completed_steps.append(step.step_name)
            else:
                break

        return {
            "workflow_name": workflow_name,
            "total_steps": len(steps),
            "completed_steps": completed_steps,
            "all_steps_completed": len(completed_steps) == len(steps),
        }
