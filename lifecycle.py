from datetime import datetime, timezone
from enum import Enum
import json
import os
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from findings import Finding, Severity, ValidationStatus
from reporting import SCANNER_VERSION, sort_findings

LIFECYCLE_SCHEMA_VERSION = "1.0"
MAX_TRIAGE_FILE_BYTES = 2 * 1024 * 1024
MAX_HISTORY_FILE_BYTES = 5 * 1024 * 1024
MAX_HISTORY_RUNS = 50


class LifecycleStatus(str, Enum):
    DETECTED = "detected"
    NEEDS_REVIEW = "needs_review"
    VALIDATED = "validated"
    ACCEPTED_RISK = "accepted_risk"
    RESOLVED = "resolved"
    REOPENED = "reopened"


VALID_TRIAGE_STATUSES = frozenset(
    {
        LifecycleStatus.NEEDS_REVIEW.value,
        LifecycleStatus.VALIDATED.value,
        LifecycleStatus.ACCEPTED_RISK.value,
    }
)


def _parse_iso_utc(raw: str) -> datetime:
    cleaned = raw.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    parsed = datetime.fromisoformat(cleaned)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _sanitize_history_filename(target_key: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", (target_key or "target").strip())[:80] or "target"
    return f"history_{safe}.json"


def load_triage_ledger(path: str) -> Dict[str, Dict[str, Any]]:
    """
    Load and validate a local JSON finding triage / risk-acceptance ledger.

    Supported format:
    {
      "entries": [
        {
          "finding_id": "FND-...",
          "status": "accepted_risk" | "validated" | "needs_review",
          "reason": "Mitigated by upstream WAF / compensating control",
          "approved_by": "security-lead@example.org",
          "ticket": "SEC-142",
          "expires_at": "2027-01-01T00:00:00Z"
        }
      ]
    }
    """
    if not path or not os.path.isfile(path):
        raise ValueError(f"Triage file does not exist: {path}")
    if os.path.getsize(path) > MAX_TRIAGE_FILE_BYTES:
        raise ValueError(
            f"Triage file exceeds maximum allowed size ({MAX_TRIAGE_FILE_BYTES} bytes)."
        )
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        raise ValueError(f"Could not parse triage JSON: {error}") from error

    if not isinstance(data, dict):
        raise ValueError("Triage file must contain a JSON object.")
    entries = data.get("entries")
    if not isinstance(entries, list):
        raise ValueError("Triage file must contain an 'entries' list.")

    by_id: Dict[str, Dict[str, Any]] = {}
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValueError(f"Triage entry #{index} must be a JSON object.")
        fid = entry.get("finding_id")
        if not isinstance(fid, str) or not fid.strip():
            raise ValueError(f"Triage entry #{index} is missing a valid 'finding_id'.")
        status = str(entry.get("status") or "").strip().lower()
        if status not in VALID_TRIAGE_STATUSES:
            raise ValueError(
                f"Triage entry {fid!r} has unsupported status {status!r}; "
                f"expected one of {sorted(VALID_TRIAGE_STATUSES)}."
            )
        reason = str(entry.get("reason") or "").strip()
        if status == LifecycleStatus.ACCEPTED_RISK.value and not reason:
            raise ValueError(
                f"Triage entry {fid!r} with status 'accepted_risk' requires a non-empty 'reason'."
            )
        expires_at = entry.get("expires_at")
        parsed_expires: Optional[str] = None
        if expires_at is not None:
            if not isinstance(expires_at, str) or not expires_at.strip():
                raise ValueError(f"Triage entry {fid!r} has invalid 'expires_at'.")
            try:
                parsed_expires = _parse_iso_utc(expires_at).isoformat(timespec="seconds")
            except ValueError as err:
                raise ValueError(
                    f"Triage entry {fid!r} has invalid ISO-8601 'expires_at': {expires_at!r}"
                ) from err

        by_id[fid.strip()] = {
            "finding_id": fid.strip(),
            "status": status,
            "reason": reason[:400],
            "approved_by": str(entry.get("approved_by") or "").strip()[:128] or None,
            "ticket": str(entry.get("ticket") or "").strip()[:64] or None,
            "expires_at": parsed_expires,
        }
    return by_id


def load_scan_history(history_dir: str, target_key: str) -> Dict[str, Any]:
    """Load an existing sanitized per-target scan history file, or return an empty ledger."""
    history_path = os.path.join(history_dir, _sanitize_history_filename(target_key))
    if not os.path.isfile(history_path):
        return {
            "schema_version": LIFECYCLE_SCHEMA_VERSION,
            "target_key": target_key,
            "runs": [],
            "finding_index": {},
        }
    if os.path.getsize(history_path) > MAX_HISTORY_FILE_BYTES:
        raise ValueError(
            f"Scan history file exceeds maximum allowed size ({MAX_HISTORY_FILE_BYTES} bytes)."
        )
    try:
        with open(history_path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        raise ValueError(f"Could not parse scan history JSON: {error}") from error
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        raise ValueError("Scan history file has an invalid structure.")
    if not isinstance(data.get("finding_index"), dict):
        data["finding_index"] = {}
    return data


def _default_automated_status(finding: Finding) -> LifecycleStatus:
    if finding.validation_status in (
        ValidationStatus.NEEDS_REVIEW,
        ValidationStatus.UNVALIDATED,
        ValidationStatus.TOOL_REPORTED,
    ):
        return LifecycleStatus.NEEDS_REVIEW
    return LifecycleStatus.DETECTED


def evaluate_finding_lifecycle(
    *,
    structured_findings: Sequence[Finding],
    triage_entries: Optional[Mapping[str, Mapping[str, Any]]] = None,
    history_data: Optional[Mapping[str, Any]] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Assign professional lifecycle states to every finding, detect resolved and
    reopened findings across scan history, and enforce risk-acceptance expiry dates.
    """
    current_time = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    now_iso = current_time.isoformat(timespec="seconds")
    triage = triage_entries or {}
    prior_index = dict((history_data or {}).get("finding_index") or {})
    ordered = sort_findings(structured_findings)

    finding_states: Dict[str, Dict[str, Any]] = {}
    status_counts: Dict[str, int] = {state.value: 0 for state in LifecycleStatus}
    active_finding_ids: List[str] = []
    accepted_risk_ids: List[str] = []
    expired_acceptances: List[Dict[str, Any]] = []
    reopened_findings: List[Dict[str, Any]] = []
    newly_detected_ids: List[str] = []

    current_ids = set()
    for finding in ordered:
        fid = finding.finding_id
        current_ids.add(fid)
        prior_meta = prior_index.get(fid) if isinstance(prior_index.get(fid), dict) else None
        triage_meta = triage.get(fid)

        first_seen = (prior_meta or {}).get("first_seen") or now_iso
        run_count = int((prior_meta or {}).get("run_count", 0)) + 1
        was_previously_resolved = (
            prior_meta is not None and prior_meta.get("last_status") == LifecycleStatus.RESOLVED.value
        )

        lifecycle_status = _default_automated_status(finding)
        expired_acceptance = False
        suppression: Optional[Dict[str, Any]] = None
        triage_record: Optional[Dict[str, Any]] = None

        if triage_meta is not None:
            t_status = str(triage_meta.get("status") or "").lower()
            triage_record = {
                "status": t_status,
                "reason": triage_meta.get("reason") or "",
                "approved_by": triage_meta.get("approved_by"),
                "ticket": triage_meta.get("ticket"),
                "expires_at": triage_meta.get("expires_at"),
            }
            if t_status == LifecycleStatus.ACCEPTED_RISK.value:
                expires_str = triage_meta.get("expires_at")
                is_expired = False
                if expires_str:
                    try:
                        is_expired = _parse_iso_utc(str(expires_str)) < current_time
                    except ValueError:
                        is_expired = True
                if is_expired:
                    expired_acceptance = True
                    lifecycle_status = LifecycleStatus.REOPENED
                    expired_acceptances.append(
                        {
                            "finding_id": fid,
                            "title": finding.title,
                            "severity": finding.severity.value,
                            "expires_at": expires_str,
                            "approved_by": triage_meta.get("approved_by"),
                            "reason": triage_meta.get("reason") or "",
                        }
                    )
                else:
                    lifecycle_status = LifecycleStatus.ACCEPTED_RISK
                    accepted_risk_ids.append(fid)
                    suppression = {
                        "reason": triage_meta.get("reason") or "Accepted risk",
                        "approved_by": triage_meta.get("approved_by"),
                        "ticket": triage_meta.get("ticket"),
                        "expires_at": expires_str,
                    }
            elif t_status == LifecycleStatus.VALIDATED.value:
                lifecycle_status = LifecycleStatus.VALIDATED
            elif t_status == LifecycleStatus.NEEDS_REVIEW.value:
                lifecycle_status = LifecycleStatus.NEEDS_REVIEW

        if was_previously_resolved and lifecycle_status != LifecycleStatus.ACCEPTED_RISK:
            lifecycle_status = LifecycleStatus.REOPENED

        if lifecycle_status == LifecycleStatus.REOPENED:
            reopened_findings.append(
                {
                    "finding_id": fid,
                    "title": finding.title,
                    "severity": finding.severity.value,
                    "affected_url": finding.affected_url,
                    "reason": (
                        "risk_acceptance_expired"
                        if expired_acceptance
                        else "previously_resolved_reappeared"
                    ),
                }
            )

        if prior_meta is None:
            newly_detected_ids.append(fid)

        if lifecycle_status != LifecycleStatus.ACCEPTED_RISK:
            active_finding_ids.append(fid)

        status_counts[lifecycle_status.value] += 1
        finding_states[fid] = {
            "status": lifecycle_status.value,
            "first_seen": first_seen,
            "last_seen": now_iso,
            "run_count": run_count,
            "is_new_in_history": prior_meta is None,
            "expired_acceptance": expired_acceptance,
            "suppression": suppression,
            "triage": triage_record,
        }

    resolved_findings: List[Dict[str, Any]] = []
    for fid, prior_meta in prior_index.items():
        if not isinstance(prior_meta, dict) or fid in current_ids:
            continue
        if prior_meta.get("last_status") != LifecycleStatus.RESOLVED.value:
            resolved_findings.append(
                {
                    "finding_id": fid,
                    "title": prior_meta.get("title") or "Prior finding",
                    "severity": prior_meta.get("severity") or Severity.INFORMATIONAL.value,
                    "affected_url": prior_meta.get("affected_url"),
                    "first_seen": prior_meta.get("first_seen"),
                    "last_seen": prior_meta.get("last_seen"),
                }
            )
            status_counts[LifecycleStatus.RESOLVED.value] += 1

    return {
        "schema_version": LIFECYCLE_SCHEMA_VERSION,
        "evaluated_at": now_iso,
        "status_counts": status_counts,
        "active_finding_count": len(active_finding_ids),
        "accepted_risk_count": len(accepted_risk_ids),
        "accepted_risk_ids": accepted_risk_ids,
        "newly_detected_count": len(newly_detected_ids),
        "reopened_count": len(reopened_findings),
        "resolved_count": len(resolved_findings),
        "expired_acceptances_count": len(expired_acceptances),
        "expired_acceptances": expired_acceptances,
        "reopened_findings": reopened_findings,
        "resolved_findings": resolved_findings[:50],
        "finding_states": finding_states,
    }


def record_scan_history(
    *,
    history_dir: str,
    target_key: str,
    target_url: str,
    structured_findings: Sequence[Finding],
    lifecycle_summary: Mapping[str, Any],
    summary: Mapping[str, Any],
) -> Dict[str, Any]:
    """
    Append a sanitized run entry to the local per-target scan history ledger
    (never stores raw evidence, query strings, or secrets) and return trend metadata.
    """
    os.makedirs(history_dir, exist_ok=True)
    history = load_scan_history(history_dir, target_key)
    runs: List[Dict[str, Any]] = list(history.get("runs") or [])
    finding_index: Dict[str, Dict[str, Any]] = dict(history.get("finding_index") or {})

    now_iso = str(
        lifecycle_summary.get("evaluated_at")
        or datetime.now(timezone.utc).isoformat(timespec="seconds")
    )
    states = lifecycle_summary.get("finding_states") or {}
    current_ids = set()
    for finding in sort_findings(structured_findings):
        fid = finding.finding_id
        current_ids.add(fid)
        state_meta = states.get(fid) or {}
        prior = finding_index.get(fid) or {}
        finding_index[fid] = {
            "finding_id": fid,
            "title": finding.title,
            "category": finding.category.value,
            "severity": finding.severity.value,
            "affected_url": finding.affected_url,
            "first_seen": state_meta.get("first_seen") or prior.get("first_seen") or now_iso,
            "last_seen": now_iso,
            "run_count": int(state_meta.get("run_count", int(prior.get("run_count", 0)) + 1)),
            "last_status": state_meta.get("status") or LifecycleStatus.DETECTED.value,
        }

    for fid, prior in list(finding_index.items()):
        if fid not in current_ids and isinstance(prior, dict):
            prior["last_status"] = LifecycleStatus.RESOLVED.value
            prior["resolved_at"] = prior.get("resolved_at") or now_iso

    sev_counts = dict(summary.get("severity_counts") or {})
    run_record = {
        "timestamp": now_iso,
        "scanner_version": SCANNER_VERSION,
        "target": target_url,
        "profile": summary.get("profile") or "standard",
        "total_findings": int(summary.get("total_findings", len(structured_findings))),
        "active_findings": int(lifecycle_summary.get("active_finding_count", len(structured_findings))),
        "accepted_risk": int(lifecycle_summary.get("accepted_risk_count", 0)),
        "reopened": int(lifecycle_summary.get("reopened_count", 0)),
        "resolved": int(lifecycle_summary.get("resolved_count", 0)),
        "severity_counts": sev_counts,
        "http_requests": int(summary.get("http_requests", 0)),
    }
    runs.append(run_record)
    if len(runs) > MAX_HISTORY_RUNS:
        runs = runs[-MAX_HISTORY_RUNS:]

    previous_run = runs[-2] if len(runs) >= 2 else None
    delta_total = (
        run_record["total_findings"] - int(previous_run.get("total_findings", 0))
        if previous_run is not None
        else 0
    )
    trend = (
        "first_run"
        if previous_run is None
        else ("improved" if delta_total < 0 else ("regressed" if delta_total > 0 else "stable"))
    )

    updated = {
        "schema_version": LIFECYCLE_SCHEMA_VERSION,
        "target_key": target_key,
        "target": target_url,
        "updated_at": now_iso,
        "runs": runs,
        "finding_index": finding_index,
    }
    history_path = os.path.join(history_dir, _sanitize_history_filename(target_key))
    with open(history_path, "w", encoding="utf-8") as handle:
        json.dump(updated, handle, indent=2)

    central_meta = _update_central_history_index(
        history_dir=history_dir,
        target_key=target_key,
        target_url=target_url,
        history_file=history_path,
        run_record=run_record,
        total_runs=len(runs),
        trend=trend,
    )

    return {
        "history_file": history_path,
        "central_index_file": central_meta.get("central_index_file"),
        "total_runs": len(runs),
        "previous_run_at": previous_run.get("timestamp") if previous_run else None,
        "delta_total_findings": delta_total,
        "trend": trend,
        "recent_runs": runs[-5:],
    }


def _update_central_history_index(
    *,
    history_dir: str,
    target_key: str,
    target_url: str,
    history_file: str,
    run_record: Mapping[str, Any],
    total_runs: int,
    trend: str,
) -> Dict[str, Any]:
    """Maintain a centralized scan history index across all assessed targets (#122)."""
    os.makedirs(history_dir, exist_ok=True)
    index_path = os.path.join(history_dir, "central_history_index.json")
    index_data: Dict[str, Any] = {
        "schema_version": LIFECYCLE_SCHEMA_VERSION,
        "updated_at": run_record.get("timestamp"),
        "targets": {},
        "recent_assessments": [],
    }
    if os.path.isfile(index_path) and os.path.getsize(index_path) <= MAX_HISTORY_FILE_BYTES:
        try:
            with open(index_path, "r", encoding="utf-8") as handle:
                loaded = json.load(handle)
            if isinstance(loaded, dict):
                index_data["targets"] = dict(loaded.get("targets") or {})
                index_data["recent_assessments"] = list(loaded.get("recent_assessments") or [])
        except Exception:
            pass

    index_data["updated_at"] = run_record.get("timestamp")
    index_data["targets"][target_key] = {
        "target_key": target_key,
        "target_url": target_url,
        "history_file": os.path.basename(history_file),
        "last_assessed_at": run_record.get("timestamp"),
        "total_runs": total_runs,
        "latest_total_findings": run_record.get("total_findings", 0),
        "latest_active_findings": run_record.get("active_findings", 0),
        "latest_resolved_findings": run_record.get("resolved", 0),
        "trend": trend,
    }
    assessment_entry = {
        "timestamp": run_record.get("timestamp"),
        "target_key": target_key,
        "target_url": target_url,
        "profile": run_record.get("profile"),
        "total_findings": run_record.get("total_findings", 0),
        "active_findings": run_record.get("active_findings", 0),
        "resolved": run_record.get("resolved", 0),
        "reopened": run_record.get("reopened", 0),
        "trend": trend,
    }
    recent = list(index_data["recent_assessments"])
    recent.append(assessment_entry)
    index_data["recent_assessments"] = recent[-100:]

    with open(index_path, "w", encoding="utf-8") as handle:
        json.dump(index_data, handle, indent=2)

    return {
        "central_index_file": index_path,
        "tracked_targets": len(index_data["targets"]),
    }


def load_central_scan_history(history_dir: str) -> Dict[str, Any]:
    """Load the centralized scan history index across all targets (#122)."""
    index_path = os.path.join(history_dir, "central_history_index.json")
    if not os.path.isfile(index_path):
        return {
            "schema_version": LIFECYCLE_SCHEMA_VERSION,
            "updated_at": None,
            "targets": {},
            "recent_assessments": [],
        }
    with open(index_path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("Central scan history index has an invalid structure.")
    return data


def verify_remediation(
    *,
    prior_findings: Sequence[Mapping[str, Any]],
    current_findings: Sequence[Finding],
    target_finding_ids: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Verify whether previously reported findings have been fixed (#119).

    Compares prior findings (from a baseline report or scan history index) against
    the current assessment's findings and classifies each item as:
    - `verified_fixed`: finding ID and title+category+target signature no longer present
    - `partially_mitigated`: same title+target present with reduced severity
    - `still_present`: finding ID or identical severity signature still present
    - `regressed`: finding was previously marked resolved or lower severity and is now higher severity
    """
    current_by_id: Dict[str, Finding] = {f.finding_id: f for f in current_findings}
    current_by_sig: Dict[Tuple[str, str, str], Finding] = {
        (f.category.value, f.title.strip().lower(), (f.affected_url or "").strip().lower()): f
        for f in current_findings
    }
    filter_ids = set(target_finding_ids) if target_finding_ids else None

    severity_rank = {
        Severity.CRITICAL.value: 5,
        Severity.HIGH.value: 4,
        Severity.MEDIUM.value: 3,
        Severity.LOW.value: 2,
        Severity.INFORMATIONAL.value: 1,
        "info": 1,
    }

    verified_fixed: List[Dict[str, Any]] = []
    partially_mitigated: List[Dict[str, Any]] = []
    still_present: List[Dict[str, Any]] = []
    regressed: List[Dict[str, Any]] = []

    for item in prior_findings:
        if not isinstance(item, Mapping):
            continue
        fid = str(item.get("finding_id") or "").strip()
        if filter_ids is not None and fid not in filter_ids:
            continue
        title = str(item.get("title") or "Prior finding").strip()
        category = str(item.get("category") or "configuration").strip().lower()
        affected_url = str(item.get("affected_url") or item.get("target") or "").strip()
        prior_sev = str(item.get("severity") or Severity.INFORMATIONAL.value).strip().lower()
        prior_status = str(item.get("last_status") or item.get("status") or "detected").strip().lower()

        matched = current_by_id.get(fid)
        if matched is None:
            matched = current_by_sig.get((category, title.lower(), affected_url.lower()))

        if matched is None:
            verified_fixed.append(
                {
                    "finding_id": fid,
                    "title": title,
                    "category": category,
                    "previous_severity": prior_sev,
                    "affected_url": affected_url,
                    "verification_result": "verified_fixed",
                }
            )
            continue

        curr_sev = matched.severity.value.lower()
        prior_rank = severity_rank.get(prior_sev, 1)
        curr_rank = severity_rank.get(curr_sev, 1)

        if prior_status == LifecycleStatus.RESOLVED.value or curr_rank > prior_rank:
            regressed.append(
                {
                    "finding_id": matched.finding_id,
                    "title": matched.title,
                    "category": matched.category.value,
                    "previous_severity": prior_sev,
                    "current_severity": curr_sev,
                    "affected_url": matched.affected_url,
                    "verification_result": "regressed",
                }
            )
        elif curr_rank < prior_rank:
            partially_mitigated.append(
                {
                    "finding_id": matched.finding_id,
                    "title": matched.title,
                    "category": matched.category.value,
                    "previous_severity": prior_sev,
                    "current_severity": curr_sev,
                    "affected_url": matched.affected_url,
                    "verification_result": "partially_mitigated",
                }
            )
        else:
            still_present.append(
                {
                    "finding_id": matched.finding_id,
                    "title": matched.title,
                    "category": matched.category.value,
                    "severity": curr_sev,
                    "affected_url": matched.affected_url,
                    "verification_result": "still_present",
                }
            )

    total_checked = (
        len(verified_fixed)
        + len(partially_mitigated)
        + len(still_present)
        + len(regressed)
    )
    remediation_rate = (
        round((len(verified_fixed) / total_checked) * 100.0, 1)
        if total_checked > 0
        else 100.0
    )

    return {
        "total_checked": total_checked,
        "verified_fixed_count": len(verified_fixed),
        "partially_mitigated_count": len(partially_mitigated),
        "still_present_count": len(still_present),
        "regressed_count": len(regressed),
        "remediation_rate_percent": remediation_rate,
        "verified_fixed": verified_fixed,
        "partially_mitigated": partially_mitigated,
        "still_present": still_present,
        "regressed": regressed,
    }


def compare_historical_runs(history_data: Mapping[str, Any]) -> Dict[str, Any]:
    """Compare security posture across historical scan runs for a target (#120)."""
    runs = list(history_data.get("runs") or [])
    if not runs:
        return {
            "total_runs": 0,
            "posture_trajectory": "no_history",
            "first_run": None,
            "latest_run": None,
            "net_delta_findings": 0,
            "severity_deltas": {},
        }
    first = runs[0]
    latest = runs[-1]
    previous = runs[-2] if len(runs) >= 2 else first

    first_total = int(first.get("total_findings", 0))
    latest_total = int(latest.get("total_findings", 0))
    prev_total = int(previous.get("total_findings", 0))
    net_delta = latest_total - first_total
    step_delta = latest_total - prev_total

    first_sev = dict(first.get("severity_counts") or {})
    latest_sev = dict(latest.get("severity_counts") or {})
    all_keys = sorted(set(first_sev.keys()) | set(latest_sev.keys()))
    severity_deltas = {
        key: int(latest_sev.get(key, 0)) - int(first_sev.get(key, 0))
        for key in all_keys
    }

    if len(runs) == 1:
        trajectory = "baseline_established"
    elif latest_total < prev_total:
        trajectory = "improving"
    elif latest_total > prev_total:
        trajectory = "degrading"
    else:
        trajectory = "stable"

    return {
        "total_runs": len(runs),
        "posture_trajectory": trajectory,
        "first_run_timestamp": first.get("timestamp"),
        "previous_run_timestamp": previous.get("timestamp") if len(runs) >= 2 else None,
        "latest_run_timestamp": latest.get("timestamp"),
        "net_delta_since_first": net_delta,
        "delta_since_previous": step_delta,
        "severity_deltas_since_first": severity_deltas,
    }

