from datetime import datetime, timezone
import json
import os
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from findings import Finding, Severity
from reporting import SCANNER_VERSION, sort_findings

BASELINE_SCHEMA_VERSION = "1.0"
MAX_BASELINE_FILE_BYTES = 5 * 1024 * 1024

_SEVERITY_RANK = {sev.value: sev.rank() for sev in Severity}


def _baseline_finding_entry(finding: Finding) -> Dict[str, Any]:
    """
    Serialize ONLY sanitized finding metadata for baseline comparison.
    Deliberately excludes raw evidence blobs, response snippets, and credentials.
    """
    return {
        "finding_id": finding.finding_id,
        "title": finding.title,
        "category": finding.category.value,
        "severity": finding.severity.value,
        "confidence": finding.confidence.value,
        "cwe": finding.cwe,
        "affected_url": finding.affected_url,
        "http_method": finding.http_method,
        "validation_status": finding.validation_status.value,
    }


def build_baseline_snapshot(
    *,
    target: str,
    structured_findings: Sequence[Finding],
    summary: Mapping[str, Any],
) -> Dict[str, Any]:
    """Create a sanitized baseline JSON structure safe to commit or archive in CI."""
    ordered = sort_findings(structured_findings)
    coverage = summary.get("coverage") or {}
    return {
        "schema_version": BASELINE_SCHEMA_VERSION,
        "scanner_version": SCANNER_VERSION,
        "target": target,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "active_checks_enabled": bool(summary.get("active_checks_enabled", False)),
        "coverage_counts": {
            "pages_inspected_count": int(coverage.get("pages_inspected_count", 0)),
            "js_files_analyzed_count": int(coverage.get("js_files_analyzed_count", 0)),
            "api_specs_discovered_count": int(coverage.get("api_specs_discovered_count", 0)),
        },
        "findings": [_baseline_finding_entry(finding) for finding in ordered],
    }


def save_baseline(
    path: str,
    *,
    target: str,
    structured_findings: Sequence[Finding],
    summary: Mapping[str, Any],
) -> Dict[str, Any]:
    """Write a sanitized baseline JSON file to disk and return the written snapshot."""
    snapshot = build_baseline_snapshot(
        target=target,
        structured_findings=structured_findings,
        summary=summary,
    )
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(snapshot, handle, indent=2)
    return snapshot


def load_baseline(path: str) -> Dict[str, Any]:
    """Load and validate a sanitized baseline JSON file."""
    if not path or not os.path.isfile(path):
        raise ValueError(f"Baseline file does not exist: {path}")
    file_size = os.path.getsize(path)
    if file_size > MAX_BASELINE_FILE_BYTES:
        raise ValueError(
            f"Baseline file exceeds maximum allowed size ({MAX_BASELINE_FILE_BYTES} bytes)."
        )
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        raise ValueError(f"Could not parse baseline JSON: {error}") from error

    if not isinstance(data, dict):
        raise ValueError("Baseline file must contain a JSON object.")
    findings = data.get("findings")
    if not isinstance(findings, list):
        raise ValueError("Baseline file is missing a valid 'findings' list.")
    for item in findings:
        if not isinstance(item, dict) or not isinstance(item.get("finding_id"), str):
            raise ValueError("Baseline finding entry is missing a valid 'finding_id'.")
        if item.get("severity") not in _SEVERITY_RANK:
            raise ValueError(f"Baseline finding has unsupported severity: {item.get('severity')!r}")
    return data


def _fallback_signature(entry: Mapping[str, Any]) -> Tuple[str, str, str, str]:
    return (
        str(entry.get("category") or ""),
        str(entry.get("title") or "").strip(),
        str(entry.get("affected_url") or ""),
        str(entry.get("http_method") or "").upper(),
    )


def compare_with_baseline(
    *,
    current_findings: Sequence[Finding],
    baseline_data: Mapping[str, Any],
    current_target: str,
) -> Dict[str, Any]:
    """
    Compare current scan findings against a prior sanitized baseline snapshot.
    Returns deterministic lists of new, resolved, unchanged, and severity-changed findings.
    """
    baseline_entries = baseline_data.get("findings") or []
    base_by_id: Dict[str, Dict[str, Any]] = {}
    base_by_sig: Dict[Tuple[str, str, str, str], List[Dict[str, Any]]] = {}
    for entry in baseline_entries:
        fid = entry["finding_id"]
        entry_copy = dict(entry)
        base_by_id[fid] = entry_copy
        base_by_sig.setdefault(_fallback_signature(entry_copy), []).append(entry_copy)

    matched_base_ids = set()
    new_findings: List[Dict[str, Any]] = []
    unchanged_findings: List[Dict[str, Any]] = []
    severity_changed: List[Dict[str, Any]] = []

    ordered_current = sort_findings(current_findings)
    pending_fallback: List[Tuple[Finding, Dict[str, Any]]] = []

    # First pass: exact finding_id matches so fallback never steals an exact match.
    for finding in ordered_current:
        cur_entry = _baseline_finding_entry(finding)
        prior = base_by_id.get(finding.finding_id)
        if prior is None or prior["finding_id"] in matched_base_ids:
            pending_fallback.append((finding, cur_entry))
            continue
        matched_base_ids.add(prior["finding_id"])
        old_sev = prior["severity"]
        new_sev = cur_entry["severity"]
        if old_sev != new_sev:
            direction = (
                "escalated"
                if _SEVERITY_RANK.get(new_sev, 0) > _SEVERITY_RANK.get(old_sev, 0)
                else "reduced"
            )
            severity_changed.append(
                {
                    **cur_entry,
                    "previous_severity": old_sev,
                    "direction": direction,
                }
            )
        else:
            unchanged_findings.append(cur_entry)

    # Second pass: deterministic fallback signature matching for remaining findings.
    for _finding, cur_entry in pending_fallback:
        candidates = base_by_sig.get(_fallback_signature(cur_entry)) or []
        prior = next(
            (cand for cand in candidates if cand["finding_id"] not in matched_base_ids),
            None,
        )
        if prior is None:
            new_findings.append(cur_entry)
            continue

        matched_base_ids.add(prior["finding_id"])
        old_sev = prior["severity"]
        new_sev = cur_entry["severity"]
        if old_sev != new_sev:
            direction = (
                "escalated"
                if _SEVERITY_RANK.get(new_sev, 0) > _SEVERITY_RANK.get(old_sev, 0)
                else "reduced"
            )
            severity_changed.append(
                {
                    **cur_entry,
                    "previous_severity": old_sev,
                    "direction": direction,
                }
            )
        else:
            unchanged_findings.append(cur_entry)

    resolved_findings = [
        dict(entry)
        for entry in baseline_entries
        if entry["finding_id"] not in matched_base_ids
    ]

    escalated_count = sum(1 for item in severity_changed if item["direction"] == "escalated")
    baseline_target = str(baseline_data.get("target") or "")
    target_mismatch = bool(baseline_target and baseline_target != current_target)

    return {
        "baseline_target": baseline_target,
        "baseline_generated_at": baseline_data.get("generated_at"),
        "target_mismatch": target_mismatch,
        "counts": {
            "new": len(new_findings),
            "resolved": len(resolved_findings),
            "unchanged": len(unchanged_findings),
            "severity_changed": len(severity_changed),
            "escalated": escalated_count,
        },
        "has_regressions": len(new_findings) > 0 or escalated_count > 0,
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "severity_changed": severity_changed,
        "unchanged_findings": unchanged_findings,
    }
