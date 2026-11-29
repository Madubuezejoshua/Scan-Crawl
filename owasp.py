from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Sequence, Tuple

from findings import Finding, FindingCategory


@dataclass(frozen=True)
class OWASPCoverageEntry:
    standard: str
    code: str
    name: str
    status: str  # "implemented" | "partial" | "manual_only" | "not_tested_in_mode" | "unsafe_to_automate"
    automated_checks: Tuple[str, ...]
    notes: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "standard": self.standard,
            "code": self.code,
            "name": self.name,
            "status": self.status,
            "automated_checks": list(self.automated_checks),
            "notes": self.notes,
        }


def classify_finding_owasp(finding: Finding) -> Tuple[str, ...]:
    """Return applicable OWASP Top 10 (2021) and OWASP API Security (2023) tags for a finding."""
    tags: List[str] = []
    title_l = finding.title.lower()
    cat = finding.category
    cwe = (finding.cwe or "").upper()

    if cat == FindingCategory.TLS or cat == FindingCategory.MIXED_CONTENT:
        tags.append("OWASP-A02:2021")
        tags.append("OWASP-ASVS-V9")
    elif cat == FindingCategory.COOKIE:
        tags.append("OWASP-A05:2021")
        tags.append("OWASP-A07:2021")
        tags.append("OWASP-ASVS-V3")
    elif cat == FindingCategory.CORS:
        tags.append("OWASP-A01:2021")
        tags.append("OWASP-A05:2021")
        tags.append("OWASP-API8:2023")
    elif cat == FindingCategory.SECRET:
        tags.append("OWASP-A02:2021")
        tags.append("OWASP-A05:2021")
        tags.append("OWASP-A07:2021")
    elif cat == FindingCategory.INJECTION:
        tags.append("OWASP-A03:2021")
        tags.append("OWASP-ASVS-V5")
    elif cat == FindingCategory.DIRECTORY:
        tags.append("OWASP-A01:2021")
        tags.append("OWASP-A05:2021")
    elif cat == FindingCategory.AUTHENTICATION:
        tags.append("OWASP-A07:2021")
        tags.append("OWASP-API2:2023")
        tags.append("OWASP-ASVS-V2")
        tags.append("OWASP-ASVS-V3")
    elif cat == FindingCategory.MFA:
        tags.append("OWASP-A07:2021")
        tags.append("OWASP-API2:2023")
        tags.append("OWASP-ASVS-V2")
    elif cat == FindingCategory.AUTHORIZATION:
        tags.append("OWASP-A01:2021")
        tags.append("OWASP-API1:2023")
        tags.append("OWASP-API5:2023")
        tags.append("OWASP-ASVS-V4")
    elif cat == FindingCategory.BUSINESS_LOGIC:
        tags.append("OWASP-A04:2021")
        tags.append("OWASP-A01:2021")
        tags.append("OWASP-API6:2023")
        tags.append("OWASP-ASVS-V11")
    elif cat == FindingCategory.API:
        tags.append("OWASP-API8:2023")
        tags.append("OWASP-API9:2023")
        tags.append("OWASP-ASVS-V13")
        if any(tok in title_l for tok in ("unauthenticated", "token", "auth")):
            tags.append("OWASP-API2:2023")
            tags.append("OWASP-A07:2021")
        if any(tok in title_l for tok in ("role", "bfla", "bola", "method")):
            tags.append("OWASP-API5:2023")
            tags.append("OWASP-A01:2021")
        if "rate" in title_l:
            tags.append("OWASP-API4:2023")
    elif cat == FindingCategory.GRAPHQL:
        tags.append("OWASP-A05:2021")
        tags.append("OWASP-API8:2023")
        tags.append("OWASP-API9:2023")
        tags.append("OWASP-ASVS-V13")
    elif cat == FindingCategory.CLIENT_SIDE:
        tags.append("OWASP-A03:2021")
        tags.append("OWASP-A05:2021")
        tags.append("OWASP-ASVS-V5")
    elif cat == FindingCategory.FORM:
        tags.append("OWASP-A03:2021")
        tags.append("OWASP-A04:2021")
        tags.append("OWASP-ASVS-V5")
        if "csrf" in title_l:
            tags.append("OWASP-A01:2021")
            tags.append("OWASP-ASVS-V4")
    elif cat == FindingCategory.DNS:
        tags.append("OWASP-A05:2021")
        tags.append("OWASP-ASVS-V14")
    elif cat == FindingCategory.INFORMATION_DISCLOSURE:
        tags.append("OWASP-A05:2021")
        if any(tok in title_l for tok in ("openapi", "swagger", "api")):
            tags.append("OWASP-API9:2023")
    elif cat == FindingCategory.DISCOVERY:
        if any(tok in title_l for tok in ("openapi", "swagger", "api", "endpoint", "oauth")):
            tags.append("OWASP-API9:2023")
            if any(tok in title_l for tok in ("unauthenticated", "auth", "oauth", "security scheme")):
                tags.append("OWASP-API2:2023")
                tags.append("OWASP-A07:2021")
            if "http" in title_l or "insecure" in title_l:
                tags.append("OWASP-API8:2023")
                tags.append("OWASP-A02:2021")
        elif "form" in title_l and ("csrf" in title_l or "token" in title_l):
            tags.append("OWASP-A01:2021")
        elif "form" in title_l and ("http" in title_l or "password" in title_l or "cleartext" in title_l):
            tags.append("OWASP-A02:2021")
        else:
            tags.append("OWASP-A05:2021")
    elif cat == FindingCategory.NETWORK:
        tags.append("OWASP-A05:2021")
    else:  # CONFIGURATION
        tags.append("OWASP-A05:2021")
        tags.append("OWASP-ASVS-V14")
        if "sri" in title_l or "subresource" in title_l:
            tags.append("OWASP-A08:2021")
        if "csp" in title_l or "content-security-policy" in title_l or "sink" in title_l:
            tags.append("OWASP-A03:2021")
        if "hsts" in title_l or "https" in title_l:
            tags.append("OWASP-A02:2021")
        if "csrf" in title_l or "clickjacking" in title_l or "frame" in title_l:
            tags.append("OWASP-A01:2021")
        if "rate-limit" in title_l or "rate limit" in title_l:
            tags.append("OWASP-API4:2023")
        if "cache-control" in title_l or "inconsistently" in title_l:
            tags.append("OWASP-API8:2023")

    if cwe in ("CWE-89", "CWE-79"):
        if "OWASP-A03:2021" not in tags:
            tags.append("OWASP-A03:2021")
    elif cwe in ("CWE-319", "CWE-326", "CWE-327", "CWE-295"):
        if "OWASP-A02:2021" not in tags:
            tags.append("OWASP-A02:2021")

    return tuple(dict.fromkeys(tags))


def classify_company_policy_tags(finding: Finding) -> Tuple[str, ...]:
    """Map a finding to internal enterprise security policy categories (#121)."""
    cat = finding.category
    policies: List[str] = []
    if cat in (FindingCategory.AUTHENTICATION, FindingCategory.COOKIE, FindingCategory.SECRET):
        policies.append("COMPANY-IDENTITY-AND-AUTH-POLICY")
    if cat == FindingCategory.MFA:
        policies.append("COMPANY-MFA-ENFORCEMENT-POLICY")
    if cat in (FindingCategory.AUTHORIZATION, FindingCategory.BUSINESS_LOGIC):
        policies.append("COMPANY-ACCESS-CONTROL-POLICY")
    if cat in (FindingCategory.TLS, FindingCategory.MIXED_CONTENT, FindingCategory.DNS):
        policies.append("COMPANY-TRANSPORT-AND-DNS-POLICY")
    if cat in (FindingCategory.API, FindingCategory.GRAPHQL):
        policies.append("COMPANY-API-GOVERNANCE-POLICY")
    if cat in (FindingCategory.INJECTION, FindingCategory.CLIENT_SIDE, FindingCategory.FORM):
        policies.append("COMPANY-INPUT-AND-CLIENT-DEFENSE-POLICY")
    if not policies:
        policies.append("COMPANY-BASELINE-HARDENING-POLICY")
    return tuple(dict.fromkeys(policies))


def build_owasp_coverage_matrix(
    *,
    active_checks_enabled: bool,
    check_statuses: Mapping[str, str],
    findings: Sequence[Finding],
) -> Dict[str, Any]:
    """
    Build an honest coverage matrix showing which OWASP Top 10 (2021),
    OWASP API Security Top 10 (2023), and OWASP WSTG/ASVS areas are covered
    by automated configuration checks versus requiring manual assessment.
    """
    finding_counts_by_tag: Dict[str, int] = {}
    for finding in findings:
        for tag in classify_finding_owasp(finding):
            finding_counts_by_tag[tag] = finding_counts_by_tag.get(tag, 0) + 1

    def _ran(check_name: str) -> bool:
        return str(check_statuses.get(check_name) or "").startswith("completed")

    entries: List[OWASPCoverageEntry] = [
        # OWASP Top 10 (2021)
        OWASPCoverageEntry(
            standard="OWASP Top 10 (2021)",
            code="OWASP-A01:2021",
            name="Broken Access Control",
            status="partial",
            automated_checks=("analyze_cors", "analyze_forms", "discover_apis", "run_directory_bruteforce"),
            notes=(
                "Checks CORS policies, CSRF token heuristics on HTML forms, declared OpenAPI auth requirements, "
                "and optional active path probes. Does NOT test authenticated authorization/IDOR/role boundaries."
            ),
        ),
        OWASPCoverageEntry(
            standard="OWASP Top 10 (2021)",
            code="OWASP-A02:2021",
            name="Cryptographic Failures",
            status="implemented" if _ran("tls") or _ran("headers") else "partial",
            automated_checks=("analyze_tls", "analyze_headers", "analyze_dns_and_mixed_content", "scan_for_secrets"),
            notes=(
                "Inspects TLS protocol version, cipher suite, certificate validity, HSTS, mixed content, "
                "cleartext forms, and unvalidated static secret patterns. Does not inspect server-side encryption at rest."
            ),
        ),
        OWASPCoverageEntry(
            standard="OWASP Top 10 (2021)",
            code="OWASP-A03:2021",
            name="Injection",
            status="partial" if active_checks_enabled else "not_tested_in_mode",
            automated_checks=("analyze_headers", "analyze_javascript", "run_sqlmap"),
            notes=(
                "Passive mode inspects CSP/XSS-mitigating headers and static JS DOM sinks only. "
                "Active mode optionally runs bounded SQLMap when --active is set and sqlmap is installed. "
                "Does not perform blind XSS, SSTI, command injection, or fuzzing."
            ),
        ),
        OWASPCoverageEntry(
            standard="OWASP Top 10 (2021)",
            code="OWASP-A04:2021",
            name="Insecure Design",
            status="manual_only",
            automated_checks=(),
            notes="Threat modeling, business logic flaws, and architectural controls require manual security review.",
        ),
        OWASPCoverageEntry(
            standard="OWASP Top 10 (2021)",
            code="OWASP-A05:2021",
            name="Security Misconfiguration",
            status="implemented",
            automated_checks=(
                "analyze_headers",
                "analyze_cors",
                "analyze_discovery_files",
                "analyze_javascript",
                "discover_apis",
                "run_port_scan",
            ),
            notes=(
                "Core strength: evaluates HTTP security headers, cookies, CORS, discovery files, "
                "source maps, debug flags, server banners, and OpenAPI exposure."
            ),
        ),
        OWASPCoverageEntry(
            standard="OWASP Top 10 (2021)",
            code="OWASP-A06:2021",
            name="Vulnerable and Outdated Components",
            status="partial",
            automated_checks=("analyze_headers", "analyze_javascript"),
            notes=(
                "Surfaces disclosed Server/X-Powered-By version headers when exposed. "
                "Does not perform SBOM/SCA dependency scanning or CVE exploit verification."
            ),
        ),
        OWASPCoverageEntry(
            standard="OWASP Top 10 (2021)",
            code="OWASP-A07:2021",
            name="Identification and Authentication Failures",
            status="partial",
            automated_checks=("analyze_headers", "analyze_forms", "discover_apis"),
            notes=(
                "Audits session cookie attributes (Secure/HttpOnly/SameSite), cleartext login forms, "
                "and declared OpenAPI auth schemes. Does not test credential stuffing, MFA, or lockout."
            ),
        ),
        OWASPCoverageEntry(
            standard="OWASP Top 10 (2021)",
            code="OWASP-A08:2021",
            name="Software and Data Integrity Failures",
            status="partial",
            automated_checks=("analyze_dns_and_mixed_content", "analyze_headers"),
            notes=(
                "Checks Subresource Integrity (SRI) on cross-origin scripts/stylesheets and CSP restrictions. "
                "Does not inspect CI/CD pipelines or server-side deserialization."
            ),
        ),
        OWASPCoverageEntry(
            standard="OWASP Top 10 (2021)",
            code="OWASP-A09:2021",
            name="Security Logging and Monitoring Failures",
            status="manual_only",
            automated_checks=(),
            notes="Server-side audit logging, alerting, and SIEM coverage cannot be verified externally.",
        ),
        OWASPCoverageEntry(
            standard="OWASP Top 10 (2021)",
            code="OWASP-A10:2021",
            name="Server-Side Request Forgery (SSRF)",
            status="unsafe_to_automate",
            automated_checks=(),
            notes=(
                "Scanner enforces strict SSRF protection for its own outbound requests, "
                "but active SSRF exploitation against target parameters is intentionally out of scope."
            ),
        ),
        # OWASP API Security Top 10 (2023)
        OWASPCoverageEntry(
            standard="OWASP API Security (2023)",
            code="OWASP-API1:2023",
            name="Broken Object Level Authorization (BOLA)",
            status="manual_only",
            automated_checks=(),
            notes="Requires authenticated multi-user testing; discovered API endpoints are never invoked.",
        ),
        OWASPCoverageEntry(
            standard="OWASP API Security (2023)",
            code="OWASP-API2:2023",
            name="Broken Authentication",
            status="partial",
            automated_checks=("discover_apis",),
            notes=(
                "Statically checks OpenAPI/Swagger specs for anonymous/optional auth (including security:[{}]), "
                "query-string API keys, HTTP Basic, undefined security schemes, and deprecated OAuth2 implicit/password flows."
            ),
        ),
        OWASPCoverageEntry(
            standard="OWASP API Security (2023)",
            code="OWASP-API4:2023",
            name="Unrestricted Resource Consumption",
            status="partial",
            automated_checks=("analyze_app_intelligence", "discover_apis"),
            notes=(
                "Passively notes whether standard RateLimit/X-RateLimit/Retry-After headers appear on inspected responses. "
                "Does NOT perform load testing, brute-force, or active DoS verification."
            ),
        ),
        OWASPCoverageEntry(
            standard="OWASP API Security (2023)",
            code="OWASP-API8:2023",
            name="Security Misconfiguration",
            status="implemented",
            automated_checks=("analyze_cors", "analyze_headers", "discover_apis", "analyze_app_intelligence"),
            notes="Audits CORS (including Vary: Origin), HTTP methods (OPTIONS), TLS/cleartext servers in OpenAPI specs, header consistency, and security headers.",
        ),
        OWASPCoverageEntry(
            standard="OWASP API Security (2023)",
            code="OWASP-API9:2023",
            name="Improper Inventory Management",
            status="implemented" if _ran("api_discovery") or _ran("javascript") else "partial",
            automated_checks=("discover_apis", "analyze_javascript", "analyze_discovery_files"),
            notes=(
                "Discovers exposed OpenAPI/Swagger documents, internal server URLs in specs, multiple API versions, "
                "and client-side JavaScript API route references without invoking endpoints."
            ),
        ),
        # OWASP ASVS / WSTG highlights
        OWASPCoverageEntry(
            standard="OWASP ASVS v4.0",
            code="OWASP-ASVS-V9",
            name="Communication Verification (TLS & Transport)",
            status="implemented",
            automated_checks=("analyze_tls", "analyze_headers", "analyze_dns_and_mixed_content"),
            notes="Verifies TLS handshake, certificate trust/expiry, deprecated protocols, weak ciphers, HSTS, and mixed content.",
        ),
        OWASPCoverageEntry(
            standard="OWASP ASVS v4.0",
            code="OWASP-ASVS-V14",
            name="Configuration Verification (Headers & Exposure)",
            status="implemented",
            automated_checks=("analyze_headers", "analyze_cors", "analyze_discovery_files", "analyze_javascript"),
            notes="Verifies HTTP security response headers, CORS, robots/security.txt, source maps, and debug references.",
        ),
    ]

    status_counts: Dict[str, int] = {}
    rows: List[Dict[str, Any]] = []
    for entry in entries:
        status_counts[entry.status] = status_counts.get(entry.status, 0) + 1
        row = entry.to_dict()
        row["findings_count"] = finding_counts_by_tag.get(entry.code, 0)
        rows.append(row)

    return {
        "disclaimer": (
            "This coverage matrix documents which automated configuration checks ran versus areas "
            "requiring manual validation or excluded for safety. It is NOT a compliance certification."
        ),
        "status_counts": status_counts,
        "finding_counts_by_tag": dict(sorted(finding_counts_by_tag.items())),
        "entries": rows,
    }
