from dataclasses import dataclass
import hashlib
from typing import Any, Dict, List, Optional, Sequence, Tuple

from findings import Finding, FindingCategory, Severity, ValidationStatus


@dataclass(frozen=True)
class CorrelationCluster:
    cluster_id: str
    title: str
    root_cause: str
    priority_severity: str
    finding_ids: Tuple[str, ...]
    observed_count: int
    unvalidated_count: int
    affected_urls: Tuple[str, ...]
    remediation_summary: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "cluster_id": self.cluster_id,
            "title": self.title,
            "root_cause": self.root_cause,
            "priority_severity": self.priority_severity,
            "finding_ids": list(self.finding_ids),
            "finding_count": len(self.finding_ids),
            "observed_count": self.observed_count,
            "unvalidated_count": self.unvalidated_count,
            "affected_urls": list(self.affected_urls),
            "remediation_summary": self.remediation_summary,
        }


def _highest_severity(findings: Sequence[Finding]) -> Severity:
    return max(findings, key=lambda item: item.severity.rank()).severity


def _make_cluster(
    *,
    key: str,
    title: str,
    root_cause: str,
    matched: Sequence[Finding],
    remediation_summary: str,
) -> CorrelationCluster:
    finding_ids = tuple(dict.fromkeys(f.finding_id for f in matched))
    observed_count = sum(1 for f in matched if f.validation_status == ValidationStatus.OBSERVED)
    unvalidated_count = len(matched) - observed_count
    affected_urls = tuple(
        dict.fromkeys(f.affected_url for f in matched if f.affected_url)
    )[:15]
    digest = hashlib.sha256(f"{key}:{','.join(sorted(finding_ids))}".encode("utf-8")).hexdigest()[:12]
    return CorrelationCluster(
        cluster_id=f"CORR-{digest}",
        title=title,
        root_cause=root_cause,
        priority_severity=_highest_severity(matched).value,
        finding_ids=finding_ids,
        observed_count=observed_count,
        unvalidated_count=unvalidated_count,
        affected_urls=affected_urls,
        remediation_summary=remediation_summary,
    )


def correlate_findings(
    findings: Sequence[Finding],
    *,
    js_api_routes: Sequence[str] = (),
    api_spec_routes: Sequence[str] = (),
) -> Dict[str, Any]:
    """
    Correlate related findings into root-cause remediation clusters without
    altering individual findings or exaggerating unvalidated heuristics.
    """
    if not findings:
        return {
            "clusters": [],
            "remediation_priorities": [],
            "js_to_api_spec_overlap": [],
            "js_undocumented_api_routes": [],
        }

    clusters: List[CorrelationCluster] = []

    # 1. Transport & Credential Exposure Chain
    transport_hits = [
        f
        for f in findings
        if f.category in (FindingCategory.TLS, FindingCategory.MIXED_CONTENT)
        or (f.category == FindingCategory.COOKIE and "secure" in f.title.lower())
        or (
            f.category in (FindingCategory.CONFIGURATION, FindingCategory.DISCOVERY)
            and any(tok in f.title.lower() for tok in ("hsts", "cleartext", "http://", "https", "password"))
        )
    ]
    if len(transport_hits) >= 2:
        clusters.append(
            _make_cluster(
                key="transport-security",
                title="Transport Encryption & Cleartext Credential Exposure",
                root_cause=(
                    "Multiple transport-layer weaknesses (cleartext HTTP, TLS configuration, HSTS, "
                    "mixed content, or insecure cookies/forms) compound the risk of passive interception."
                ),
                matched=transport_hits,
                remediation_summary=(
                    "Enforce HTTPS across all endpoints, configure TLS 1.2+/1.3 with strong ciphers, "
                    "enable HSTS, eliminate mixed content, and mark all session cookies Secure."
                ),
            )
        )

    # 2. Client-Side Script Injection & Integrity Surface
    client_script_hits = [
        f
        for f in findings
        if any(
            tok in f.title.lower()
            for tok in (
                "content-security-policy",
                "csp",
                "subresource integrity",
                "sri",
                "unsafe-inline",
                "unsafe-eval",
                "client-side",
                "postmessage",
                "dom sink",
            )
        )
    ]
    if len(client_script_hits) >= 2:
        clusters.append(
            _make_cluster(
                key="client-script-hardening",
                title="Client-Side Script Injection & Supply-Chain Integrity Surface",
                root_cause=(
                    "Weak or absent Content-Security-Policy combined with missing Subresource Integrity (SRI) "
                    "or risky client-side JavaScript sinks weakens defense-in-depth against XSS and supply-chain tampering."
                ),
                matched=client_script_hits,
                remediation_summary=(
                    "Adopt a strict nonce- or hash-based Content-Security-Policy without unsafe-inline/unsafe-eval, "
                    "add SRI hashes to all third-party assets, and review flagged client-side DOM/postMessage sinks."
                ),
            )
        )

    # 3. API Attack Surface & Specification Exposure
    api_hits = [
        f
        for f in findings
        if any(
            tok in f.title.lower()
            for tok in ("openapi", "swagger", "api specification", "api endpoint", "oauth", "api version")
        )
    ]
    if len(api_hits) >= 2:
        clusters.append(
            _make_cluster(
                key="api-surface-exposure",
                title="API Specification Exposure & Authentication Design Gaps",
                root_cause=(
                    "Publicly accessible API documentation combined with unauthenticated/weakly authenticated "
                    "or inconsistent security scheme definitions enlarges the documented API attack surface."
                ),
                matched=api_hits,
                remediation_summary=(
                    "Restrict OpenAPI/Swagger specifications to authorized networks if not intended to be public, "
                    "audit all endpoints allowing anonymous access, eliminate query-string API keys and deprecated "
                    "OAuth2 flows, and ensure every referenced security scheme is properly defined."
                ),
            )
        )

    # 4. Source Code & Secret Leakage Chain
    leak_hits = [
        f
        for f in findings
        if f.category == FindingCategory.SECRET
        or any(
            tok in f.title.lower()
            for tok in ("source map", "debug", "internal endpoint", "information disclosure")
        )
    ]
    if len(leak_hits) >= 2:
        clusters.append(
            _make_cluster(
                key="source-secret-leakage",
                title="Client-Side Source, Debug, and Secret Leakage Surface",
                root_cause=(
                    "Publicly exposed source maps, debug/internal environment references, or unvalidated "
                    "secret-like patterns in client bundles reveal internal implementation details."
                ),
                matched=leak_hits,
                remediation_summary=(
                    "Disable public source map deployment in production, strip development/debug flags and internal "
                    "URLs from client builds, and manually verify and rotate any real credentials found."
                ),
            )
        )

    # 5. Cross-Origin & Session Boundary Hardening
    session_cors_hits = [
        f
        for f in findings
        if f.category in (FindingCategory.CORS, FindingCategory.COOKIE)
        or any(tok in f.title.lower() for tok in ("csrf", "clickjacking", "x-frame-options", "frame-ancestors"))
    ]
    if len(session_cors_hits) >= 2:
        clusters.append(
            _make_cluster(
                key="cross-origin-session",
                title="Cross-Origin Access & Session Boundary Controls",
                root_cause=(
                    "Permissive CORS headers, missing session cookie protections (HttpOnly/SameSite), "
                    "missing clickjacking headers, or forms lacking CSRF hints weaken browser isolation."
                ),
                matched=session_cors_hits,
                remediation_summary=(
                    "Allowlist trusted CORS origins explicitly (never reflect untrusted origins with credentials), "
                    "set HttpOnly and SameSite on session cookies, enforce frame-ancestors/X-Frame-Options, "
                    "and verify server-side CSRF validation on all state-changing forms."
                ),
            )
        )

    # Cross-correlate JS-discovered API routes with OpenAPI-documented routes (strictly static)
    normalized_spec = {r.strip().rstrip("/") or "/" for r in api_spec_routes if isinstance(r, str) and r.strip()}
    normalized_js = [r.strip().rstrip("/") or "/" for r in js_api_routes if isinstance(r, str) and r.strip()]
    overlap = sorted({r for r in normalized_js if r in normalized_spec})[:25]
    undocumented = sorted(
        {
            r
            for r in normalized_js
            if r not in normalized_spec
            and normalized_spec  # only report undocumented routes when at least one spec was discovered
        }
    )[:25]

    severity_rank = {s.value: s.rank() for s in Severity}
    clusters.sort(
        key=lambda c: (-severity_rank.get(c.priority_severity, 0), -len(c.finding_ids), c.title)
    )

    remediation_priorities: List[Dict[str, Any]] = []
    clustered_ids = set()
    for cluster in clusters:
        clustered_ids.update(cluster.finding_ids)
        remediation_priorities.append(
            {
                "priority": cluster.priority_severity,
                "type": "correlated_cluster",
                "title": cluster.title,
                "finding_count": len(cluster.finding_ids),
                "observed_count": cluster.observed_count,
                "unvalidated_count": cluster.unvalidated_count,
                "action": cluster.remediation_summary,
            }
        )

    # Add top standalone High/Critical findings not already represented in a cluster
    for finding in sorted(findings, key=lambda f: (-f.severity.rank(), -f.confidence.rank(), f.title)):
        if finding.finding_id in clustered_ids:
            continue
        if finding.severity in (Severity.CRITICAL, Severity.HIGH):
            remediation_priorities.append(
                {
                    "priority": finding.severity.value,
                    "type": "standalone_finding",
                    "title": finding.title,
                    "finding_count": 1,
                    "observed_count": 1 if finding.validation_status == ValidationStatus.OBSERVED else 0,
                    "unvalidated_count": 0 if finding.validation_status == ValidationStatus.OBSERVED else 1,
                    "action": finding.remediation,
                }
            )
        if len(remediation_priorities) >= 10:
            break

    return {
        "clusters": [c.to_dict() for c in clusters],
        "remediation_priorities": remediation_priorities[:10],
        "js_to_api_spec_overlap": overlap,
        "js_undocumented_api_routes": undocumented,
    }
