import hashlib
import html
import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence

from evidence import compute_risk_priority
from findings import (
    Confidence,
    Finding,
    FindingCategory,
    Severity,
    ValidationStatus,
    classify_proof_of_weakness,
    classify_verification_tier,
)
from owasp import classify_company_policy_tags, classify_finding_owasp

SCANNER_NAME = "Pentestee"
SCANNER_VERSION = "2.3.0"
SARIF_SCHEMA_URI = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/"
    "sarif-2.1/schema/sarif-schema-2.1.0.json"
)
DEFAULT_ALL_REPORT_FORMATS = ("txt", "json", "sarif", "md")
VALID_REPORT_FORMATS = ("txt", "json", "sarif", "md", "html")


def default_coverage_summary() -> Dict[str, Any]:
    return {
        "pages_discovered_count": 0,
        "pages_discovered": [],
        "pages_inspected_count": 0,
        "pages_inspected": [],
        "pages_skipped_count": 0,
        "pages_skipped": [],
        "pages_rejected_by_scope_count": 0,
        "pages_rejected_by_scope": [],
        "pages_failed_count": 0,
        "pages_failed": [],
        "skipped_reasons": {},
        "resources_discovered_count": 0,
        "forms_discovered_count": 0,
        "js_files_analyzed_count": 0,
        "js_files_analyzed": [],
        "inline_scripts_analyzed_count": 0,
        "source_maps_analyzed_count": 0,
        "api_specs_discovered_count": 0,
        "api_specs_discovered": [],
        "api_routes_discovered_count": 0,
        "api_routes_tested_count": 0,
        "spa_routes_discovered_count": 0,
        "spa_routes_discovered": [],
        "application_type": "unknown",
        "inspection_mode": "static_and_http_get",
        "crawl_limits_reached": [],
        "skipped_external_urls_count": 0,
    }


def sort_findings(findings: Sequence[Finding]) -> List[Finding]:
    """Return findings ordered from highest severity/confidence to lowest."""
    return sorted(
        findings,
        key=lambda item: (
            -item.severity.rank(),
            -item.confidence.rank(),
            item.category.value,
            item.title,
            item.finding_id,
        ),
    )


def _sarif_level(severity: Severity) -> str:
    if severity in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def _sarif_rule_id(finding: Finding) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", finding.title.lower()).strip("-")[:48]
    base = f"PENTESTEE-{finding.category.value.upper()}-{slug}"
    digest = hashlib.sha256(f"{finding.category.value}:{finding.title}".encode("utf-8")).hexdigest()[:6]
    return f"{base}-{digest}"


def _md_cell(value: str) -> str:
    return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def build_scan_summary(
    *,
    structured_findings: Sequence[Finding],
    errors: Sequence[str],
    http_requests: int,
    active_checks_enabled: bool,
    resolved_addresses: Iterable[str] = (),
    duration_seconds: Optional[float] = None,
    aborted_reason: Optional[str] = None,
    authorization_ref: Optional[str] = None,
    assessor: Optional[str] = None,
    check_statuses: Optional[Dict[str, str]] = None,
    omitted_findings_count: int = 0,
    coverage: Optional[Dict[str, Any]] = None,
    scan_limitations: Optional[Sequence[str]] = None,
    correlation: Optional[Dict[str, Any]] = None,
    owasp_coverage: Optional[Dict[str, Any]] = None,
    baseline_diff: Optional[Dict[str, Any]] = None,
    profile: Optional[str] = None,
    lifecycle: Optional[Dict[str, Any]] = None,
    app_intelligence: Optional[Dict[str, Any]] = None,
    history: Optional[Dict[str, Any]] = None,
    attack_surface: Optional[Dict[str, Any]] = None,
    dns_security: Optional[Dict[str, Any]] = None,
    graphql_discovery: Optional[Dict[str, Any]] = None,
    advanced_tls: Optional[Dict[str, Any]] = None,
    remediation_verification: Optional[Dict[str, Any]] = None,
    historical_comparison: Optional[Dict[str, Any]] = None,
    audit_trail: Optional[Dict[str, Any]] = None,
    resource_metrics: Optional[Dict[str, Any]] = None,
    dependency_security: Optional[Dict[str, Any]] = None,
    selected_scan_mode: Optional[str] = None,
    selected_categories: Optional[Sequence[str]] = None,
    selected_modules: Optional[Sequence[str]] = None,
    approved_targets: Optional[Sequence[Any]] = None,
    discovered_unauthorized_assets: Optional[Sequence[Any]] = None,
    tests_executed: Optional[Sequence[Any]] = None,
    tests_skipped: Optional[Sequence[Dict[str, Any]]] = None,
    tests_failed: Optional[Sequence[Dict[str, Any]]] = None,
    module_outcomes: Optional[Sequence[Dict[str, Any]]] = None,
    test_prerequisites_not_supplied: Optional[Sequence[Dict[str, Any]]] = None,
    security_control_ledger: Optional[Sequence[Dict[str, Any]]] = None,
    cross_origin_boundaries: Optional[Dict[str, Any]] = None,
    tool_and_dependency_availability: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build an aggregate summary dictionary suitable for JSON, Markdown, HTML, and TXT reports."""
    severity_counts = {severity.value: 0 for severity in reversed(list(Severity))}
    validation_counts = {status.value: 0 for status in ValidationStatus}
    confidence_counts = {confidence.value: 0 for confidence in Confidence}
    category_counts = {category.value: 0 for category in FindingCategory}
    verification_tier_counts = {
        "confirmed": 0,
        "strongly_suspected": 0,
        "potential": 0,
        "informational": 0,
        "requires_manual_validation": 0,
    }
    proof_of_weakness_counts = {
        "Confirmed vulnerability": 0,
        "Reproducible weakness": 0,
        "Potential vulnerability": 0,
        "Informational observation": 0,
        "Inconclusive test": 0,
        "Not tested": 0,
    }
    risk_priorities: List[Dict[str, Any]] = []
    cwe_set = set()
    highest = None

    for finding in sort_findings(structured_findings):
        severity_counts[finding.severity.value] += 1
        validation_counts[finding.validation_status.value] += 1
        confidence_counts[finding.confidence.value] += 1
        category_counts[finding.category.value] += 1
        tier = classify_verification_tier(finding)
        verification_tier_counts[tier] = verification_tier_counts.get(tier, 0) + 1
        proof_label = classify_proof_of_weakness(finding)
        proof_of_weakness_counts[proof_label] = proof_of_weakness_counts.get(proof_label, 0) + 1
        prio = compute_risk_priority(finding)
        risk_priorities.append(
            {
                "finding_id": finding.finding_id,
                "title": finding.title,
                "category": finding.category.value,
                "severity": finding.severity.value,
                "verification_tier": tier,
                "proof_of_weakness": proof_label,
                **prio,
            }
        )
        if finding.cwe:
            cwe_set.add(finding.cwe)
        if highest is None or finding.severity.rank() > highest.rank():
            highest = finding.severity

    if test_prerequisites_not_supplied:
        proof_of_weakness_counts["Not tested"] += len(test_prerequisites_not_supplied)

    risk_priorities.sort(key=lambda item: (-float(item.get("score", 0.0)), item.get("finding_id", "")))

    merged_coverage = default_coverage_summary()
    if coverage:
        merged_coverage.update(coverage)

    checks_map = dict(check_statuses or {})
    computed_tests_executed = (
        list(tests_executed)
        if tests_executed is not None
        else [name for name, st in checks_map.items() if str(st).lower() in ("completed", "ran", "evaluated")]
    )
    computed_tests_failed = (
        list(tests_failed)
        if tests_failed is not None
        else [
            {"module": name, "status": str(st)}
            for name, st in checks_map.items()
            if str(st).lower() in ("error", "aborted")
        ]
    )
    computed_tests_skipped = (
        list(tests_skipped)
        if tests_skipped is not None
        else [
            {"module": name, "reason": f"Check status: {st}"}
            for name, st in checks_map.items()
            if str(st).lower() not in ("completed", "ran", "evaluated", "error", "aborted")
        ]
    )

    result: Dict[str, Any] = {
        "total_findings": len(structured_findings),
        "highest_severity": highest.value if highest else "None",
        "severity_counts": severity_counts,
        "confidence_counts": confidence_counts,
        "validation_counts": validation_counts,
        "verification_tier_counts": verification_tier_counts,
        "proof_of_weakness_counts": proof_of_weakness_counts,
        "category_counts": category_counts,
        "risk_priorities": risk_priorities[:50],
        "unique_cwes": sorted(cwe_set),
        "findings_truncated": omitted_findings_count > 0,
        "omitted_findings_count": omitted_findings_count,
        "error_count": len(errors),
        "http_requests": http_requests,
        "active_checks_enabled": active_checks_enabled,
        "resolved_addresses": sorted(set(resolved_addresses)),
        "duration_seconds": round(duration_seconds, 3) if duration_seconds is not None else None,
        "aborted_reason": aborted_reason,
        "authorization_ref": authorization_ref,
        "assessor": assessor,
        "profile": profile or "standard",
        "selected_scan_mode": selected_scan_mode or "standard",
        "selected_categories": list(selected_categories or []),
        "selected_modules": list(selected_modules or []),
        "approved_targets": list(approved_targets or []),
        "discovered_unauthorized_assets": list(discovered_unauthorized_assets or []),
        "tests_executed": computed_tests_executed,
        "tests_skipped": computed_tests_skipped,
        "tests_failed": computed_tests_failed,
        "module_outcomes": list(module_outcomes or []),
        "test_prerequisites_not_supplied": list(test_prerequisites_not_supplied or []),
        "checks": checks_map,
        "coverage": merged_coverage,
        "scan_limitations": list(scan_limitations or []),
    }
    if security_control_ledger is not None:
        result["security_control_ledger"] = list(security_control_ledger)
    if cross_origin_boundaries is not None:
        result["cross_origin_boundaries"] = cross_origin_boundaries
    if tool_and_dependency_availability is not None:
        result["tool_and_dependency_availability"] = tool_and_dependency_availability
    if correlation is not None:
        result["correlation"] = correlation
    if owasp_coverage is not None:
        result["owasp_coverage"] = owasp_coverage
    if baseline_diff is not None:
        result["baseline_diff"] = baseline_diff
    if lifecycle is not None:
        result["lifecycle"] = lifecycle
    if app_intelligence is not None:
        result["app_intelligence"] = app_intelligence
    if history is not None:
        result["history"] = history
    if attack_surface is not None:
        result["attack_surface"] = attack_surface
    if dns_security is not None:
        result["dns_security"] = dns_security
    if graphql_discovery is not None:
        result["graphql_discovery"] = graphql_discovery
    if advanced_tls is not None:
        result["advanced_tls"] = advanced_tls
    if remediation_verification is not None:
        result["remediation_verification"] = remediation_verification
    if historical_comparison is not None:
        result["historical_comparison"] = historical_comparison
    if audit_trail is not None:
        result["audit_trail"] = audit_trail
    if resource_metrics is not None:
        result["resource_metrics"] = resource_metrics
    if dependency_security is not None:
        result["dependency_security"] = dependency_security
    return result


def format_txt_header(
    *,
    target: str,
    active_checks_enabled: bool,
    allow_private: bool,
    resolved_addresses: Iterable[str],
    authorization_ref: Optional[str] = None,
    assessor: Optional[str] = None,
) -> str:
    """Format the opening header of the TXT scan report."""
    lines = [
        "=" * 60,
        f"{SCANNER_NAME.upper()} VULNERABILITY SCAN REPORT (v{SCANNER_VERSION})",
        f"Target: {target}",
        f"Date (UTC): {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        f"Active Checks: {'enabled' if active_checks_enabled else 'disabled'}",
        f"Private Addresses: {'allowed' if allow_private else 'blocked'}",
        f"Validated Addresses: {', '.join(sorted(set(resolved_addresses))) or 'unresolved'}",
    ]
    if authorization_ref:
        lines.append(f"Authorization Ref: {authorization_ref}")
    if assessor:
        lines.append(f"Assessor: {assessor}")
    lines.extend(["=" * 60, "", ""])
    return "\n".join(lines)


def format_txt_footer(
    *,
    report_findings: Sequence[str],
    structured_findings: Sequence[Finding],
    report_errors: Sequence[str],
    summary: Dict[str, Any],
) -> str:
    """Format the summary, coverage, correlation, baseline diff, structured findings, and errors for TXT output."""
    ordered = sort_findings(structured_findings)
    sev_counts = summary["severity_counts"]
    val_counts = summary.get("validation_counts") or {}
    cov = summary.get("coverage") or default_coverage_summary()
    lines: List[str] = [
        "",
        "=" * 60,
        "EXECUTIVE SUMMARY:",
        "=" * 60,
        (
            f"Total Structured Findings: {summary['total_findings']} "
            f"(Critical={sev_counts['Critical']}, High={sev_counts['High']}, "
            f"Medium={sev_counts['Medium']}, Low={sev_counts['Low']}, "
            f"Informational={sev_counts['Informational']})"
        ),
        (
            f"Validation Breakdown: observed={val_counts.get('observed', 0)}, "
            f"needs_review={val_counts.get('needs_review', 0)}, "
            f"unvalidated={val_counts.get('unvalidated', 0)}, "
            f"tool_reported={val_counts.get('tool_reported', 0)}"
        ),
        f"Highest Severity: {summary['highest_severity']}",
        f"HTTP Requests Used: {summary['http_requests']}",
        (
            f"Discovery Coverage: pages_discovered={cov['pages_discovered_count']}, "
            f"pages_inspected={cov['pages_inspected_count']}, "
            f"pages_skipped={cov.get('pages_skipped_count', 0)}, "
            f"pages_rejected_by_scope={cov.get('pages_rejected_by_scope_count', cov.get('skipped_external_urls_count', 0))}, "
            f"pages_failed={cov.get('pages_failed_count', 0)}, "
            f"resources={cov['resources_discovered_count']}, "
            f"forms={cov['forms_discovered_count']}, "
            f"js_files={cov['js_files_analyzed_count']}, "
            f"inline_scripts={cov['inline_scripts_analyzed_count']}, "
            f"source_maps={cov['source_maps_analyzed_count']}, "
            f"api_specs={cov['api_specs_discovered_count']}, "
            f"api_routes_untested={cov['api_routes_discovered_count']}, "
            f"api_routes_tested={cov.get('api_routes_tested_count', 0)}, "
            f"spa_routes_discovered={cov.get('spa_routes_discovered_count', 0)}, "
            f"application_type={cov.get('application_type', 'unknown')}, "
            f"inspection_mode={cov.get('inspection_mode', 'static_and_http_get')}"
        ),
    ]
    if summary.get("tests_failed"):
        failed_names = ", ".join(
            str(item.get("module_id") or item.get("module") or "unknown")
            for item in summary["tests_failed"]
        )
        lines.append(f"Failed Modules ({len(summary['tests_failed'])}): {failed_names}")
    if cov.get("crawl_limits_reached"):
        lines.append(f"Limits Reached: {', '.join(cov['crawl_limits_reached'])}")
    if summary.get("findings_truncated"):
        lines.append(
            f"Findings Truncated: yes ({summary.get('omitted_findings_count', 0)} lower-priority findings omitted/displaced at cap)"
        )
    if summary.get("duration_seconds") is not None:
        lines.append(f"Scan Duration: {summary['duration_seconds']:.2f}s")
    if summary.get("checks"):
        checks_text = ", ".join(f"{name}={state}" for name, state in summary["checks"].items())
        lines.append(f"Check Statuses: {checks_text}")
    if summary.get("aborted_reason"):
        lines.append(f"Scan Aborted Early: {summary['aborted_reason']}")
    if summary.get("profile"):
        lines.append(f"Scan Profile: {summary['profile']}")
    if summary.get("scan_limitations"):
        lines.append("Scan Limitations: " + "; ".join(summary["scan_limitations"]))

    lifecycle = summary.get("lifecycle")
    if lifecycle:
        lcounts = lifecycle.get("status_counts") or {}
        lines.extend(
            [
                "",
                "=" * 60,
                "FINDING LIFECYCLE & TRIAGE SUMMARY:",
                "=" * 60,
                (
                    f"Active={lifecycle.get('active_finding_count', 0)}, "
                    f"Detected={lcounts.get('detected', 0)}, "
                    f"NeedsReview={lcounts.get('needs_review', 0)}, "
                    f"Validated={lcounts.get('validated', 0)}, "
                    f"AcceptedRisk={lcounts.get('accepted_risk', 0)}, "
                    f"Reopened={lcounts.get('reopened', 0)}, "
                    f"Resolved={lcounts.get('resolved', 0)}"
                ),
            ]
        )
        if lifecycle.get("expired_acceptances"):
            lines.append(
                f"Warning: {len(lifecycle['expired_acceptances'])} risk acceptance(s) have expired and were reopened!"
            )

    history = summary.get("history")
    if history:
        lines.append(
            f"Scan History: runs={history.get('total_runs', 0)}, "
            f"trend={history.get('trend', 'unknown')}, "
            f"delta_findings={history.get('delta_total_findings', 0):+d}"
        )

    app_intel = summary.get("app_intelligence")
    if app_intel:
        techs = app_intel.get("technologies") or []
        tp = app_intel.get("third_party_inventory") or {}
        lines.extend(["", "=" * 60, "APPLICATION & DEPENDENCY INTELLIGENCE:", "=" * 60])
        if techs:
            tech_labels = [
                f"{t['name']}" + (f"/{t['version']}" if t.get("version") else "") + f" ({t['category']})"
                for t in techs[:15]
            ]
            lines.append("Observed Technologies (passive): " + ", ".join(tech_labels))
        else:
            lines.append("Observed Technologies (passive): none fingerprinted")
        sri_cov = tp.get("sri_coverage_percent")
        sri_text = f"{sri_cov:.1f}%" if isinstance(sri_cov, (int, float)) else "n/a"
        lines.append(
            f"Third-Party Origins: {tp.get('external_origin_count', 0)} external origin(s); "
            f"SRI Coverage: {tp.get('sri_protected_assets', 0)}/{tp.get('sri_external_assets', 0)} ({sri_text})"
        )
        rl_hdrs = app_intel.get("rate_limit_headers_observed") or []
        lines.append(
            "Rate-Limit Headers Observed: " + (", ".join(rl_hdrs) if rl_hdrs else "none observed")
        )
        if app_intel.get("header_inconsistencies"):
            hdr_names = [item["header"] for item in app_intel["header_inconsistencies"]]
            lines.append("Inconsistent Security Headers Across Pages: " + ", ".join(hdr_names))

    baseline_diff = summary.get("baseline_diff")
    if baseline_diff:
        counts = baseline_diff.get("counts") or {}
        lines.extend(
            [
                "",
                "=" * 60,
                "BASELINE COMPARISON:",
                "=" * 60,
                (
                    f"New={counts.get('new', 0)}, Resolved={counts.get('resolved', 0)}, "
                    f"Unchanged={counts.get('unchanged', 0)}, "
                    f"SeverityChanged={counts.get('severity_changed', 0)} "
                    f"(Escalated={counts.get('escalated', 0)}), "
                    f"Regressions={'YES' if baseline_diff.get('has_regressions') else 'NO'}"
                ),
            ]
        )
        if baseline_diff.get("target_mismatch"):
            lines.append(
                f"Warning: Baseline target ({baseline_diff.get('baseline_target')}) differs from current scan target."
            )
        for item in (baseline_diff.get("new_findings") or [])[:15]:
            lines.append(f"  [NEW] {item['severity']} | {item['title']} ({item.get('affected_url') or '-'})")
        for item in (baseline_diff.get("resolved_findings") or [])[:15]:
            lines.append(f"  [RESOLVED] {item['severity']} | {item['title']} ({item.get('affected_url') or '-'})")

    correlation = summary.get("correlation")
    if correlation and correlation.get("clusters"):
        lines.extend(["", "=" * 60, "CORRELATED ROOT-CAUSE CLUSTERS:", "=" * 60])
        for cluster in correlation["clusters"]:
            lines.append(
                f"- [{cluster['priority_severity']}] {cluster['title']} "
                f"({cluster['finding_count']} finding(s): observed={cluster['observed_count']}, "
                f"unvalidated/review={cluster['unvalidated_count']})"
            )
            lines.append(f"  Action: {cluster['remediation_summary']}")

    lines.extend(["", "=" * 60, "SUMMARY OF FINDINGS:", "=" * 60])
    if report_findings:
        for index, finding in enumerate(report_findings, 1):
            lines.append(f"{index}. {finding}")
    else:
        lines.append(
            "No findings recorded by the checks that ran; this is not proof of security."
        )

    lines.extend(["", "=" * 60, "STRUCTURED FINDINGS:", "=" * 60])
    if ordered:
        for finding in ordered:
            owasp_tags = classify_finding_owasp(finding)
            lines.append(
                f"{finding.finding_id} | {finding.severity.value} | "
                f"{finding.confidence.value} confidence | {finding.title}"
            )
            if finding.affected_url:
                method_prefix = f"{finding.http_method} " if finding.http_method else ""
                lines.append(f"Target: {method_prefix}{finding.affected_url}")
            lines.append(f"Description: {finding.description}")
            lines.append(f"Observed: {finding.observed_behavior}")
            lines.append(f"Expected: {finding.expected_behavior}")
            lines.append(f"Evidence: {dict(finding.evidence)}")
            lines.append(f"Impact: {finding.potential_impact}")
            lines.append(f"Remediation: {finding.remediation}")
            lines.append(
                f"Validation: {finding.validation_status.value}; "
                f"CWE: {finding.cwe or 'not assigned'}; "
                f"OWASP: {', '.join(owasp_tags) or 'not assigned'}"
            )
            lines.append("")
    else:
        lines.append("No structured findings were recorded.")

    lines.extend(["", "=" * 60, "ERRORS AND WARNINGS:", "=" * 60])
    if report_errors:
        for index, error in enumerate(report_errors, 1):
            lines.append(f"{index}. {error}")
    else:
        lines.append("No scan errors recorded.")

    lines.extend(["", "=" * 60, "END OF REPORT", "=" * 60, ""])
    return "\n".join(lines)


def build_json_report(
    *,
    target: str,
    report_findings: Sequence[str],
    structured_findings: Sequence[Finding],
    report_errors: Sequence[str],
    summary: Dict[str, Any],
    max_http_requests: int,
    max_scan_seconds: int,
) -> Dict[str, Any]:
    """Build the JSON report payload while preserving legacy keys."""
    ordered = sort_findings(structured_findings)
    finding_states = ((summary.get("lifecycle") or {}).get("finding_states") or {})
    serialized_findings: List[Dict[str, Any]] = []
    for finding in ordered:
        entry = finding.to_dict()
        entry["owasp_tags"] = list(classify_finding_owasp(finding))
        entry["company_policy_tags"] = list(classify_company_policy_tags(finding))
        entry["verification_tier"] = classify_verification_tier(finding)
        entry["proof_of_weakness"] = classify_proof_of_weakness(finding)
        entry["risk_priority"] = compute_risk_priority(finding)
        state = finding_states.get(finding.finding_id)
        if state:
            entry["lifecycle_status"] = state.get("status")
            entry["first_seen"] = state.get("first_seen")
            entry["run_count"] = state.get("run_count")
            if state.get("suppression"):
                entry["suppression"] = state["suppression"]
        serialized_findings.append(entry)

    return {
        "scanner_version": SCANNER_VERSION,
        "target": target,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "findings": list(report_findings),
        "structured_findings": serialized_findings,
        "errors": list(report_errors),
        "active_checks_enabled": summary["active_checks_enabled"],
        "http_requests": summary["http_requests"],
        "summary": summary,
        "limits": {
            "max_http_requests": max_http_requests,
            "max_scan_seconds": max_scan_seconds,
        },
    }


def build_sarif_report(
    *,
    target: str,
    structured_findings: Sequence[Finding],
    summary: Dict[str, Any],
) -> Dict[str, Any]:
    """Build a SARIF 2.1.0 document for CI/CD and security dashboard ingestion."""
    ordered = sort_findings(structured_findings)
    rules_by_id: Dict[str, Dict[str, Any]] = {}
    rule_indices: Dict[str, int] = {}
    results: List[Dict[str, Any]] = []

    for finding in ordered:
        rule_id = _sarif_rule_id(finding)
        owasp_tags = classify_finding_owasp(finding)
        if rule_id not in rules_by_id:
            tags = list(
                dict.fromkeys(
                    [tag for tag in ("security", finding.category.value, finding.cwe, *owasp_tags) if tag]
                )
            )
            rule_entry: Dict[str, Any] = {
                "id": rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.description},
                "help": {"text": finding.remediation},
                "defaultConfiguration": {"level": _sarif_level(finding.severity)},
                "properties": {
                    "category": finding.category.value,
                    "severity": finding.severity.value,
                    "cwe": finding.cwe,
                    "owasp": list(owasp_tags),
                    "tags": tags,
                },
            }
            if finding.references:
                rule_entry["helpUri"] = finding.references[0]
            rule_indices[rule_id] = len(rules_by_id)
            rules_by_id[rule_id] = rule_entry

        uri = finding.affected_url or target
        finding_states = ((summary.get("lifecycle") or {}).get("finding_states") or {})
        state = finding_states.get(finding.finding_id) or {}
        result_props: Dict[str, Any] = {
            "finding_id": finding.finding_id,
            "severity": finding.severity.value,
            "confidence": finding.confidence.value,
            "validation_status": finding.validation_status.value,
            "verification_tier": classify_verification_tier(finding),
            "cwe": finding.cwe,
            "owasp": list(owasp_tags),
            "company_policies": list(classify_company_policy_tags(finding)),
            "http_method": finding.http_method,
            "evidence": dict(finding.evidence),
            "expected_behavior": finding.expected_behavior,
            "potential_impact": finding.potential_impact,
            "remediation": finding.remediation,
        }
        if state.get("status"):
            result_props["lifecycle_status"] = state["status"]
        sarif_result: Dict[str, Any] = {
            "ruleId": rule_id,
            "ruleIndex": rule_indices[rule_id],
            "level": _sarif_level(finding.severity),
            "message": {
                "text": f"{finding.title}: {finding.observed_behavior}",
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": uri},
                    }
                }
            ],
            "partialFingerprints": {
                "findingId": finding.finding_id,
            },
            "properties": result_props,
        }
        if state.get("status") == "accepted_risk" and state.get("suppression"):
            supp = state["suppression"]
            justification = supp.get("reason") or "Accepted risk via triage ledger"
            if supp.get("approved_by"):
                justification += f" (approved by {supp['approved_by']})"
            if supp.get("expires_at"):
                justification += f" [expires {supp['expires_at']}]"
            sarif_result["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": justification[:500],
                }
            ]
        results.append(sarif_result)

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": SCANNER_NAME,
                        "version": SCANNER_VERSION,
                        "semanticVersion": SCANNER_VERSION,
                        "informationUri": "https://owasp.org/",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": summary.get("aborted_reason") is None,
                        "properties": {
                            "target": target,
                            "summary": summary,
                        },
                    }
                ],
                "results": results,
            }
        ],
    }


def build_markdown_report(
    *,
    target: str,
    structured_findings: Sequence[Finding],
    report_errors: Sequence[str],
    summary: Dict[str, Any],
) -> str:
    """Build a human-readable Markdown report suitable for issue trackers and reviews."""
    ordered = sort_findings(structured_findings)
    sev_counts = summary["severity_counts"]
    cov = summary.get("coverage") or default_coverage_summary()
    lines: List[str] = [
        f"# {SCANNER_NAME} Security Assessment Report",
        "",
        f"- **Target:** `{target}`",
        f"- **Generated (UTC):** `{datetime.now(timezone.utc).isoformat(timespec='seconds')}`",
        f"- **Scanner Version:** `{SCANNER_VERSION}`",
        f"- **Active Checks:** `{'enabled' if summary['active_checks_enabled'] else 'disabled'}`",
        f"- **HTTP Requests:** `{summary['http_requests']}`",
        f"- **Validated IPs:** `{', '.join(summary['resolved_addresses']) or 'none'}`",
    ]
    if summary.get("profile"):
        lines.append(f"- **Scan Profile:** `{summary['profile']}`")
    if summary.get("duration_seconds") is not None:
        lines.append(f"- **Duration:** `{summary['duration_seconds']:.2f}s`")
    if summary.get("authorization_ref"):
        lines.append(f"- **Authorization Reference:** `{summary['authorization_ref']}`")
    if summary.get("assessor"):
        lines.append(f"- **Assessor:** `{summary['assessor']}`")
    if summary.get("aborted_reason"):
        lines.append(f"- **Stopped Early:** `{summary['aborted_reason']}`")
    if summary.get("findings_truncated"):
        lines.append(
            f"- **Findings Truncated:** `true` (`{summary.get('omitted_findings_count', 0)}` omitted/displaced at cap)"
        )

    lines.extend(
        [
            "",
            "## Severity Summary",
            "",
            "| Critical | High | Medium | Low | Informational | Total |",
            "| ---: | ---: | ---: | ---: | ---: | ---: |",
            (
                f"| {sev_counts['Critical']} | {sev_counts['High']} | "
                f"{sev_counts['Medium']} | {sev_counts['Low']} | "
                f"{sev_counts['Informational']} | {summary['total_findings']} |"
            ),
            "",
            "## Scan Coverage & Discovery Summary",
            "",
            "| Metric | Count |",
            "| --- | ---: |",
            f"| Pages discovered | {cov['pages_discovered_count']} |",
            f"| Pages actually inspected | {cov['pages_inspected_count']} |",
            f"| Pages skipped | {cov.get('pages_skipped_count', 0)} |",
            f"| Pages rejected by scope | {cov.get('pages_rejected_by_scope_count', cov.get('skipped_external_urls_count', 0))} |",
            f"| Pages failed to load | {cov.get('pages_failed_count', 0)} |",
            f"| Resources discovered | {cov['resources_discovered_count']} |",
            f"| HTML forms discovered (never submitted) | {cov['forms_discovered_count']} |",
            f"| External JS files analyzed | {cov['js_files_analyzed_count']} |",
            f"| Inline scripts analyzed | {cov['inline_scripts_analyzed_count']} |",
            f"| Source maps analyzed | {cov['source_maps_analyzed_count']} |",
            f"| API specifications discovered & parsed | {cov['api_specs_discovered_count']} |",
            f"| API routes discovered (not invoked) | {cov['api_routes_discovered_count']} |",
            f"| API routes actively tested | {cov.get('api_routes_tested_count', 0)} |",
            f"| SPA client-side routes discovered (static JS/DOM) | {cov.get('spa_routes_discovered_count', 0)} |",
            f"| Detected application architecture | {cov.get('application_type', 'unknown')} |",
            f"| Inspection mode | {cov.get('inspection_mode', 'static_and_http_get')} |",
            f"| External links skipped out of scope | {cov['skipped_external_urls_count']} |",
            f"| Modules completed | {len(summary.get('tests_executed') or ())} |",
            f"| Modules skipped | {len(summary.get('tests_skipped') or ())} |",
            f"| Modules failed | {len(summary.get('tests_failed') or ())} |",
        ]
    )

    if cov.get("crawl_limits_reached"):
        lines.extend(["", "**Crawl & Analysis Limits Reached:** " + ", ".join(cov["crawl_limits_reached"])])

    outcomes = summary.get("module_outcomes") or []
    if outcomes:
        lines.extend(
            [
                "",
                "## Module Execution Outcomes",
                "",
                "| Module | Outcome | Findings | Detail |",
                "| --- | --- | ---: | --- |",
            ]
        )
        for item in outcomes:
            lines.append(
                f"| `{item.get('module_id', '')}` | {item.get('outcome', '')} | {item.get('findings_count', 0)} | {str(item.get('detail', '')).replace('|', '/')} |"
            )

    lifecycle = summary.get("lifecycle")
    if lifecycle:
        lcounts = lifecycle.get("status_counts") or {}
        lines.extend(
            [
                "",
                "## Finding Lifecycle & Triage Status",
                "",
                "| Active | Detected | Needs Review | Validated | Accepted Risk | Reopened | Resolved |",
                "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
                (
                    f"| {lifecycle.get('active_finding_count', 0)} | {lcounts.get('detected', 0)} | "
                    f"{lcounts.get('needs_review', 0)} | {lcounts.get('validated', 0)} | "
                    f"{lcounts.get('accepted_risk', 0)} | {lcounts.get('reopened', 0)} | "
                    f"{lcounts.get('resolved', 0)} |"
                ),
            ]
        )
        if lifecycle.get("expired_acceptances"):
            lines.append(
                f"\n> **Warning:** `{len(lifecycle['expired_acceptances'])}` risk acceptance(s) expired and were automatically reopened."
            )

    history = summary.get("history")
    if history:
        lines.extend(
            [
                "",
                "## Scan History & Trend",
                "",
                f"- **Recorded Runs:** `{history.get('total_runs', 0)}` | "
                f"**Trend:** `{history.get('trend', 'unknown')}` | "
                f"**Delta vs Prior Run:** `{history.get('delta_total_findings', 0):+d}`",
            ]
        )

    app_intel = summary.get("app_intelligence")
    if app_intel:
        lines.extend(["", "## Application & Third-Party Intelligence (Passive)", ""])
        techs = app_intel.get("technologies") or []
        if techs:
            lines.extend(["| Technology | Category | Version | Confidence | Evidence |", "| --- | --- | --- | --- | --- |"])
            for tech in techs[:15]:
                lines.append(
                    f"| {_md_cell(tech['name'])} | `{_md_cell(tech['category'])}` | "
                    f"`{_md_cell(tech.get('version') or '-')}` | {_md_cell(tech['confidence'])} | "
                    f"`{_md_cell(', '.join(tech.get('evidence') or []))}` |"
                )
        else:
            lines.append("- No server/framework technologies were fingerprinted from passive responses.")

        tp = app_intel.get("third_party_inventory") or {}
        sri_cov = tp.get("sri_coverage_percent")
        sri_text = f"{sri_cov:.1f}%" if isinstance(sri_cov, (int, float)) else "n/a"
        lines.append(
            f"\n- **Third-Party External Origins:** `{tp.get('external_origin_count', 0)}` | "
            f"**SRI Coverage:** `{tp.get('sri_protected_assets', 0)}/{tp.get('sri_external_assets', 0)}` (`{sri_text}`)"
        )
        rl_hdrs = app_intel.get("rate_limit_headers_observed") or []
        lines.append(
            "- **Rate-Limit Headers Observed:** "
            + (", ".join(f"`{_md_cell(h)}`" for h in rl_hdrs) if rl_hdrs else "`none observed`")
        )
        if tp.get("origins"):
            lines.extend(["", "| External Origin | Resource Types | Assets | SRI Protected | SRI Missing |", "| --- | --- | ---: | ---: | ---: |"])
            for origin in tp["origins"][:15]:
                lines.append(
                    f"| `{_md_cell(origin['origin'])}` | `{_md_cell(', '.join(origin['resource_types']))}` | "
                    f"{origin['asset_count']} | {origin['sri_protected_count']} | {origin['sri_missing_count']} |"
                )

    baseline_diff = summary.get("baseline_diff")
    if baseline_diff:
        counts = baseline_diff.get("counts") or {}
        lines.extend(
            [
                "",
                "## Baseline Comparison",
                "",
                "| New | Resolved | Unchanged | Severity Changed | Escalated | Regressions |",
                "| ---: | ---: | ---: | ---: | ---: | --- |",
                (
                    f"| {counts.get('new', 0)} | {counts.get('resolved', 0)} | "
                    f"{counts.get('unchanged', 0)} | {counts.get('severity_changed', 0)} | "
                    f"{counts.get('escalated', 0)} | "
                    f"{'`YES`' if baseline_diff.get('has_regressions') else '`NO`'} |"
                ),
            ]
        )
        if baseline_diff.get("target_mismatch"):
            lines.append(
                f"\n> **Warning:** Baseline target (`{baseline_diff.get('baseline_target')}`) differs from current scan target."
            )
        if baseline_diff.get("new_findings"):
            lines.extend(["", "### New Findings Since Baseline", ""])
            for item in baseline_diff["new_findings"][:20]:
                lines.append(
                    f"- **{_md_cell(item['severity'])}** `{_md_cell(item['finding_id'])}` — "
                    f"{_md_cell(item['title'])} (`{_md_cell(item.get('affected_url') or '-')}`)"
                )
        if baseline_diff.get("resolved_findings"):
            lines.extend(["", "### Resolved Findings Since Baseline", ""])
            for item in baseline_diff["resolved_findings"][:20]:
                lines.append(
                    f"- **{_md_cell(item['severity'])}** `{_md_cell(item['finding_id'])}` — "
                    f"{_md_cell(item['title'])}"
                )

    correlation = summary.get("correlation")
    if correlation and correlation.get("clusters"):
        lines.extend(["", "## Correlated Root-Cause Clusters & Remediation Priorities", ""])
        for cluster in correlation["clusters"]:
            lines.extend(
                [
                    f"### [{cluster['priority_severity']}] {cluster['title']} (`{cluster['cluster_id']}`)",
                    "",
                    f"- **Related Findings:** {cluster['finding_count']} "
                    f"(observed: `{cluster['observed_count']}`, needs review/unvalidated: `{cluster['unvalidated_count']}`)",
                    f"- **Root Cause:** {cluster['root_cause']}",
                    f"- **Priority Action:** {cluster['remediation_summary']}",
                    "",
                ]
            )
        if correlation.get("js_undocumented_api_routes"):
            routes = ", ".join(f"`{_md_cell(r)}`" for r in correlation["js_undocumented_api_routes"][:15])
            lines.append(f"- **JS Routes Not Present in Discovered OpenAPI Spec(s):** {routes}")

    lines.extend(["", "## Findings", ""])

    if not ordered:
        lines.append("No findings recorded by the checks that ran; this is not proof of security.")
    else:
        lines.extend(
            [
                "| ID | Severity | Confidence | Category | CWE | OWASP | Title | Validation |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for finding in ordered:
            owasp_tags = ", ".join(classify_finding_owasp(finding)[:2]) or "-"
            lines.append(
                f"| `{_md_cell(finding.finding_id)}` | {_md_cell(finding.severity.value)} | "
                f"{_md_cell(finding.confidence.value)} | `{_md_cell(finding.category.value)}` | "
                f"{_md_cell(finding.cwe or '-')} | `{_md_cell(owasp_tags)}` | "
                f"{_md_cell(finding.title)} | `{_md_cell(finding.validation_status.value)}` |"
            )

        lines.append("")
        for finding in ordered:
            owasp_tags = classify_finding_owasp(finding)
            lines.extend(
                [
                    f"### {finding.finding_id} — {finding.title}",
                    "",
                    f"- **Severity / Confidence:** {finding.severity.value} / {finding.confidence.value}",
                    f"- **Validation:** `{finding.validation_status.value}`"
                    + (f" | **CWE:** `{finding.cwe}`" if finding.cwe else "")
                    + (f" | **OWASP:** `{', '.join(owasp_tags)}`" if owasp_tags else ""),
                ]
            )
            if finding.affected_url:
                method = f"`{finding.http_method}` " if finding.http_method else ""
                lines.append(f"- **Affected Target:** {method}`{finding.affected_url}`")
            lines.extend(
                [
                    f"- **Observed:** {finding.observed_behavior}",
                    f"- **Expected:** {finding.expected_behavior}",
                    f"- **Impact:** {finding.potential_impact}",
                    f"- **Remediation:** {finding.remediation}",
                    f"- **Evidence:** `{dict(finding.evidence)}`",
                    "",
                ]
            )

    owasp_cov = summary.get("owasp_coverage")
    if owasp_cov and owasp_cov.get("entries"):
        lines.extend(
            [
                "",
                "## OWASP Coverage Matrix",
                "",
                f"> {owasp_cov.get('disclaimer', '')}",
                "",
                "| Standard | Code | Category | Automation Status | Findings |",
                "| --- | --- | --- | --- | ---: |",
            ]
        )
        for row in owasp_cov["entries"]:
            lines.append(
                f"| {_md_cell(row['standard'])} | `{_md_cell(row['code'])}` | "
                f"{_md_cell(row['name'])} | `{_md_cell(row['status'])}` | {row.get('findings_count', 0)} |"
            )

    if summary.get("checks"):
        lines.extend(["", "## Check Execution Status", "", "| Check | Status |", "| --- | --- |"])
        for check_name, status in summary["checks"].items():
            lines.append(f"| `{_md_cell(check_name)}` | `{_md_cell(status)}` |")

    if summary.get("scan_limitations"):
        lines.extend(["", "## Scan Limitations", ""])
        for note in summary["scan_limitations"]:
            lines.append(f"- {note}")

    lines.extend(["", "## Errors and Warnings", ""])
    if report_errors:
        for error in report_errors:
            lines.append(f"- {error}")
    else:
        lines.append("No scan errors recorded.")
    lines.append("")
    return "\n".join(lines)


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""), quote=True)


def build_html_report(
    *,
    target: str,
    structured_findings: Sequence[Finding],
    report_errors: Sequence[str],
    summary: Dict[str, Any],
) -> str:
    """Build a 100% self-contained, offline HTML5 security assessment report (#117).

    Contains inline CSS only, zero external CDN/font/script requests, and strict
    HTML escaping on all target data, evidence, and finding metadata.
    """
    ordered = sort_findings(structured_findings)
    sev_counts = summary.get("severity_counts") or {}
    tier_counts = summary.get("verification_tier_counts") or {}
    cov = summary.get("coverage") or default_coverage_summary()
    generated_utc = datetime.now(timezone.utc).isoformat(timespec="seconds")

    sev_color = {
        "Critical": "#dc2626",
        "High": "#ea580c",
        "Medium": "#d97706",
        "Low": "#2563eb",
        "Informational": "#475569",
    }

    finding_rows_html: List[str] = []
    finding_cards_html: List[str] = []

    for finding in ordered:
        sev = finding.severity.value
        badge_bg = sev_color.get(sev, "#475569")
        tier = classify_verification_tier(finding)
        prio = compute_risk_priority(finding)
        owasp_tags = ", ".join(classify_finding_owasp(finding)) or "None"
        policy_tags = ", ".join(classify_company_policy_tags(finding)) or "None"

        finding_rows_html.append(
            "<tr>"
            f"<td><code>{_esc(finding.finding_id)}</code></td>"
            f"<td><span class='badge' style='background:{badge_bg}'>{_esc(sev)}</span></td>"
            f"<td>{_esc(finding.confidence.value)}</td>"
            f"<td><code>{_esc(tier)}</code></td>"
            f"<td><strong>{_esc(prio['score'])}</strong> (<code>{_esc(prio['priority_band'])}</code>)</td>"
            f"<td><code>{_esc(finding.category.value)}</code></td>"
            f"<td>{_esc(finding.title)}</td>"
            "</tr>"
        )

        evidence_str = ", ".join(f"{k}={v}" for k, v in dict(finding.evidence).items())
        finding_cards_html.append(
            "<div class='card'>"
            "<div class='card-header'>"
            f"<span class='badge' style='background:{badge_bg}'>{_esc(sev)}</span> "
            f"<strong>{_esc(finding.finding_id)} — {_esc(finding.title)}</strong>"
            f"<span class='tier-pill'>{_esc(tier)} | Priority {_esc(prio['priority_band'])} ({_esc(prio['score'])})</span>"
            "</div>"
            "<div class='card-body'>"
            f"<p><strong>Category:</strong> <code>{_esc(finding.category.value)}</code> | "
            f"<strong>Confidence:</strong> {_esc(finding.confidence.value)} | "
            f"<strong>Validation:</strong> <code>{_esc(finding.validation_status.value)}</code> | "
            f"<strong>CWE:</strong> <code>{_esc(finding.cwe or 'N/A')}</code></p>"
            f"<p><strong>OWASP Standards:</strong> <code>{_esc(owasp_tags)}</code> | "
            f"<strong>Company Policies:</strong> <code>{_esc(policy_tags)}</code></p>"
            + (
                f"<p><strong>Target Endpoint:</strong> <code>{_esc(finding.http_method or 'GET')} {_esc(finding.affected_url)}</code></p>"
                if finding.affected_url
                else ""
            )
            + f"<p><strong>Description:</strong> {_esc(finding.description)}</p>"
            f"<p><strong>Observed Behavior:</strong> {_esc(finding.observed_behavior)}</p>"
            f"<p><strong>Expected Behavior:</strong> {_esc(finding.expected_behavior)}</p>"
            f"<p><strong>Potential Impact:</strong> {_esc(finding.potential_impact)}</p>"
            f"<p><strong>Remediation:</strong> {_esc(finding.remediation)}</p>"
            f"<pre class='evidence-box'>{_esc(evidence_str)}</pre>"
            "</div></div>"
        )

    remediation_html = ""
    rem_ver = summary.get("remediation_verification")
    if isinstance(rem_ver, dict):
        remediation_html = (
            "<section><h2>Remediation Verification Summary</h2>"
            "<p>"
            f"Checked: <strong>{_esc(rem_ver.get('total_checked', 0))}</strong> | "
            f"Verified Fixed: <strong>{_esc(rem_ver.get('verified_fixed_count', 0))}</strong> | "
            f"Partially Mitigated: <strong>{_esc(rem_ver.get('partially_mitigated_count', 0))}</strong> | "
            f"Still Present: <strong>{_esc(rem_ver.get('still_present_count', 0))}</strong> | "
            f"Regressed: <strong>{_esc(rem_ver.get('regressed_count', 0))}</strong> | "
            f"Remediation Rate: <strong>{_esc(rem_ver.get('remediation_rate_percent', 100.0))}%</strong>"
            "</p></section>"
        )

    errors_html = (
        "<ul>" + "".join(f"<li>{_esc(err)}</li>" for err in report_errors) + "</ul>"
        if report_errors
        else "<p>No scan errors recorded.</p>"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
<title>{_esc(SCANNER_NAME)} Security Assessment Report — {_esc(target)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; line-height: 1.5; }}
  .container {{ max-width: 1180px; margin: 0 auto; }}
  header {{ border-bottom: 2px solid #1e293b; padding-bottom: 16px; margin-bottom: 24px; }}
  h1 {{ color: #38bdf8; margin: 0 0 8px 0; font-size: 26px; }}
  h2 {{ color: #f8fafc; border-bottom: 1px solid #334155; padding-bottom: 8px; margin-top: 28px; font-size: 19px; }}
  .meta-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; background: #1e293b; padding: 16px; border-radius: 8px; }}
  .sev-grid {{ display: grid; grid-template-columns: repeat(6, 1fr); gap: 10px; margin-top: 14px; }}
  .sev-box {{ background: #1e293b; padding: 12px; border-radius: 6px; text-align: center; border-top: 4px solid #475569; }}
  .sev-box strong {{ display: block; font-size: 22px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 12px; background: #1e293b; border-radius: 6px; overflow: hidden; }}
  th, td {{ padding: 10px 12px; text-align: left; border-bottom: 1px solid #334155; font-size: 13.5px; }}
  th {{ background: #0f172a; color: #94a3b8; font-weight: 600; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px; color: #fff; font-weight: 600; font-size: 12px; }}
  .tier-pill {{ float: right; font-size: 12px; color: #94a3b8; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 8px; margin-bottom: 16px; overflow: hidden; }}
  .card-header {{ background: #0f172a; padding: 12px 16px; border-bottom: 1px solid #334155; }}
  .card-body {{ padding: 14px 16px; font-size: 14px; }}
  .card-body p {{ margin: 6px 0; }}
  .evidence-box {{ background: #020617; color: #38bdf8; padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 12.5px; margin-top: 8px; }}
  code {{ background: #020617; padding: 2px 5px; border-radius: 4px; color: #7dd3fc; font-size: 12.5px; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>SCAN CRAWL ({_esc(SCANNER_NAME)} v{_esc(SCANNER_VERSION)}) — Offline Security Assessment Report</h1>
    <div class="meta-grid">
      <div><strong>Target:</strong> <code>{_esc(target)}</code></div>
      <div><strong>Generated (UTC):</strong> <code>{_esc(generated_utc)}</code></div>
      <div><strong>Profile:</strong> <code>{_esc(summary.get('profile', 'standard'))}</code></div>
      <div><strong>Active Checks:</strong> <code>{'enabled' if summary.get('active_checks_enabled') else 'disabled'}</code></div>
      <div><strong>HTTP Requests:</strong> <code>{_esc(summary.get('http_requests', 0))}</code></div>
      <div><strong>Validated IPs:</strong> <code>{_esc(', '.join(summary.get('resolved_addresses') or []) or 'none')}</code></div>
    </div>
  </header>

  <section>
    <h2>Executive Severity & Verification Summary</h2>
    <div class="sev-grid">
      <div class="sev-box" style="border-color:#dc2626"><span>Critical</span><strong>{_esc(sev_counts.get('Critical', 0))}</strong></div>
      <div class="sev-box" style="border-color:#ea580c"><span>High</span><strong>{_esc(sev_counts.get('High', 0))}</strong></div>
      <div class="sev-box" style="border-color:#d97706"><span>Medium</span><strong>{_esc(sev_counts.get('Medium', 0))}</strong></div>
      <div class="sev-box" style="border-color:#2563eb"><span>Low</span><strong>{_esc(sev_counts.get('Low', 0))}</strong></div>
      <div class="sev-box" style="border-color:#475569"><span>Info</span><strong>{_esc(sev_counts.get('Informational', 0))}</strong></div>
      <div class="sev-box" style="border-color:#38bdf8"><span>Total</span><strong>{_esc(summary.get('total_findings', 0))}</strong></div>
    </div>
    <p style="margin-top:12px;">
      <strong>Verification Tiers:</strong>
      Confirmed: <code>{_esc(tier_counts.get('confirmed', 0))}</code> |
      Strongly Suspected: <code>{_esc(tier_counts.get('strongly_suspected', 0))}</code> |
      Potential: <code>{_esc(tier_counts.get('potential', 0))}</code> |
      Informational: <code>{_esc(tier_counts.get('informational', 0))}</code> |
      Requires Manual Validation: <code>{_esc(tier_counts.get('requires_manual_validation', 0))}</code>
    </p>
  </section>

  <section>
    <h2>Attack-Surface & Discovery Coverage</h2>
    <table>
      <thead>
        <tr>
          <th>Pages Discovered</th>
          <th>Pages Inspected</th>
          <th>Pages Skipped</th>
          <th>Scope Rejected</th>
          <th>Pages Failed</th>
          <th>Forms</th>
          <th>JS Files</th>
          <th>Source Maps</th>
          <th>API Specs</th>
          <th>API Routes</th>
          <th>Modules Failed</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td>{_esc(cov.get('pages_discovered_count', 0))}</td>
          <td>{_esc(cov.get('pages_inspected_count', 0))}</td>
          <td>{_esc(cov.get('pages_skipped_count', 0))}</td>
          <td>{_esc(cov.get('pages_rejected_by_scope_count', cov.get('skipped_external_urls_count', 0)))}</td>
          <td>{_esc(cov.get('pages_failed_count', 0))}</td>
          <td>{_esc(cov.get('forms_discovered_count', 0))}</td>
          <td>{_esc(cov.get('js_files_analyzed_count', 0))}</td>
          <td>{_esc(cov.get('source_maps_analyzed_count', 0))}</td>
          <td>{_esc(cov.get('api_specs_discovered_count', 0))}</td>
          <td>{_esc(cov.get('api_routes_discovered_count', 0))}</td>
          <td>{_esc(len(summary.get('tests_failed') or ()))}</td>
        </tr>
      </tbody>
    </table>
  </section>

  {remediation_html}

  <section>
    <h2>Prioritized Findings Overview</h2>
    {("<table><thead><tr><th>ID</th><th>Severity</th><th>Confidence</th><th>Verification Tier</th><th>Risk Score</th><th>Category</th><th>Title</th></tr></thead><tbody>" + "".join(finding_rows_html) + "</tbody></table>") if finding_rows_html else "<p>No findings recorded by the checks that ran.</p>"}
  </section>

  <section>
    <h2>Detailed Finding Evidence & Remediation</h2>
    {"".join(finding_cards_html) if finding_cards_html else "<p>No structured findings were recorded.</p>"}
  </section>

  <section>
    <h2>Errors and Warnings</h2>
    {errors_html}
  </section>
</div>
</body>
</html>
"""

