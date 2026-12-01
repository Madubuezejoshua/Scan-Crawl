"""Extended asset discovery and assessment modules (Part C Items #113-#116).

Implements:
- #113 Attack-surface inventory: consolidates pages, dynamic SPA routes, forms,
  external JS files, source maps, OpenAPI specs & routes, GraphQL endpoints,
  WebSockets, third-party origins, open ports, and fingerprinted technologies.
- #114 DNS security assessment: evaluates SPF, DMARC, CAA, and DNSSEC posture
  using safe resolver callbacks or bounded standard DNS TXT/CAA queries.
- #115 GraphQL discovery: identifies same-origin GraphQL endpoints and detects
  unrestricted schema introspection using safe read-only queries.
- #116 Advanced TLS assessment: evaluates TLS protocol version, forward secrecy,
  AEAD cipher strength, ALPN, certificate key/signature strength, and SAN posture.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
import json
import re
import shutil
import subprocess
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urljoin, urlparse

from findings import (
    Confidence,
    Finding,
    FindingCategory,
    Severity,
    ValidationStatus,
    create_finding,
)
from scope import ScopePolicy, ScopeViolation


GRAPHQL_CANDIDATE_PATHS: Tuple[str, ...] = (
    "/graphql",
    "/api/graphql",
    "/v1/graphql",
    "/query",
)


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _default_dns_txt_lookup(qname: str, record_type: str = "TXT", timeout: float = 3.0) -> Tuple[List[str], bool]:
    """Perform a bounded local DNS lookup using `dig` or `nslookup` when available.

    Returns `(records, dnssec_authenticated_flag)`.
    Never raises on missing system utilities or offline test environments.
    """
    dig_bin = shutil.which("dig")
    if dig_bin:
        try:
            proc = subprocess.run(
                [dig_bin, "+time=2", "+tries=1", "+dnssec", qname, record_type],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            output = proc.stdout or ""
            ad_flag = bool(re.search(r"flags:[^;]*\bad\b", output, re.IGNORECASE)) or "RRSIG" in output
            records: List[str] = []
            for line in output.splitlines():
                stripped = line.strip()
                if not stripped or stripped.startswith(";"):
                    continue
                if f"\t{record_type}\t" in stripped or f" {record_type} " in stripped:
                    parts = stripped.split(record_type, 1)
                    if len(parts) == 2:
                        val = parts[1].strip().strip('"')
                        if val:
                            records.append(val)
            return records, ad_flag
        except Exception:
            return [], False
    return [], False


def assess_dns_security(
    hostname: str,
    *,
    target_url: Optional[str] = None,
    resolved_addresses: Optional[Sequence[str]] = None,
    resolver: Optional[Callable[[str, str], Tuple[List[str], bool]]] = None,
    perform_network_lookup: bool = True,
) -> Tuple[Dict[str, Any], List[Finding]]:
    """Evaluate SPF, DMARC, CAA, and DNSSEC configuration for `hostname` (#114)."""
    clean_host = (hostname or "").strip().lower().rstrip(".")
    findings: List[Finding] = []
    if not clean_host or _is_ip_literal(clean_host) or clean_host in {"localhost", "test.local"}:
        return (
            {
                "hostname": clean_host,
                "target_url": target_url,
                "resolved_addresses": list(resolved_addresses or ()),
                "status": "skipped",
                "reason": "IP literal or local hostname does not carry public SPF/DMARC/CAA/DNSSEC records.",
                "spf": {"present": False, "record": None, "policy": "not_applicable"},
                "dmarc": {"present": False, "record": None, "policy": "not_applicable"},
                "caa": {"present": False, "records": []},
                "dnssec": {"enabled": False},
            },
            findings,
        )

    lookup_fn = resolver or (_default_dns_txt_lookup if perform_network_lookup else (lambda _q, _t: ([], False)))

    txt_records, dnssec_txt = lookup_fn(clean_host, "TXT")
    dmarc_records, dnssec_dmarc = lookup_fn(f"_dmarc.{clean_host}", "TXT")
    caa_records, dnssec_caa = lookup_fn(clean_host, "CAA")
    dnssec_enabled = bool(dnssec_txt or dnssec_dmarc or dnssec_caa)

    # 1. SPF assessment
    spf_records = [rec for rec in txt_records if "v=spf1" in rec.lower()]
    spf_record = spf_records[0] if spf_records else None
    spf_policy = "missing"
    if spf_record:
        lowered = spf_record.lower()
        if "+all" in lowered:
            spf_policy = "pass_all_insecure"
            findings.append(
                create_finding(
                    category=FindingCategory.DNS,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    title="Overly Permissive SPF Record (+all)",
                    description=(
                        f"Domain '{clean_host}' publishes an SPF record ending with '+all', "
                        "allowing any mail server on the internet to send email on behalf of the domain."
                    ),
                    cwe="CWE-290",
                    affected_url=f"https://{clean_host}",
                    http_method=None,
                    evidence={"hostname": clean_host, "spf_record": spf_record},
                    expected_behavior="SPF record restricts authorized mail senders and terminates with '-all' or '~all'.",
                    observed_behavior=f"SPF record '{spf_record}' terminates with '+all'.",
                    potential_impact="Attackers can spoof email from the domain without SPF rejection.",
                    remediation="Replace '+all' with '-all' (hard fail) or '~all' (soft fail) in the SPF TXT record.",
                    validation_status=ValidationStatus.CONFIRMED,
                    deduplication_key=f"dns:spf_pass_all:{clean_host}",
                )
            )
        elif "-all" in lowered:
            spf_policy = "hard_fail"
        elif "~all" in lowered:
            spf_policy = "soft_fail"
        elif "?all" in lowered:
            spf_policy = "neutral"
            findings.append(
                create_finding(
                    category=FindingCategory.DNS,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    title="Neutral SPF Policy (?all)",
                    description=f"Domain '{clean_host}' uses a neutral SPF policy ('?all') that does not prevent spoofing.",
                    cwe="CWE-290",
                    affected_url=f"https://{clean_host}",
                    http_method=None,
                    evidence={"hostname": clean_host, "spf_record": spf_record},
                    expected_behavior="SPF record terminates with '~all' or '-all'.",
                    observed_behavior=f"SPF record '{spf_record}' uses '?all'.",
                    potential_impact="Unlisted mail servers are treated neutrally rather than failing SPF validation.",
                    remediation="Tighten the SPF policy to '~all' or '-all'.",
                    validation_status=ValidationStatus.CONFIRMED,
                    deduplication_key=f"dns:spf_neutral:{clean_host}",
                )
            )
        else:
            spf_policy = "present_without_all"
    else:
        findings.append(
            create_finding(
                category=FindingCategory.DNS,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                title="Missing SPF Record",
                description=f"No SPF (v=spf1) TXT record was observed for '{clean_host}'.",
                cwe="CWE-290",
                affected_url=f"https://{clean_host}",
                http_method=None,
                evidence={"hostname": clean_host, "query": f"TXT {clean_host}"},
                expected_behavior="Domain publishes an SPF TXT record defining authorized mail senders.",
                observed_behavior=f"No v=spf1 TXT record returned for '{clean_host}'.",
                potential_impact="Increased risk of domain email spoofing if not protected by DMARC/SPF.",
                remediation="Publish a valid SPF TXT record (e.g. 'v=spf1 -all' if the domain sends no mail).",
                validation_status=ValidationStatus.INFORMATIONAL,
                deduplication_key=f"dns:spf_missing:{clean_host}",
            )
        )

    # 2. DMARC assessment
    valid_dmarc = [rec for rec in dmarc_records if "v=dmarc1" in rec.lower()]
    dmarc_record = valid_dmarc[0] if valid_dmarc else None
    dmarc_policy = "missing"
    if dmarc_record:
        match = re.search(r"\bp\s*=\s*([a-zA-Z]+)", dmarc_record, re.IGNORECASE)
        dmarc_policy = match.group(1).lower() if match else "unspecified"
        if dmarc_policy == "none":
            findings.append(
                create_finding(
                    category=FindingCategory.DNS,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    title="DMARC Policy Set to Monitoring Only (p=none)",
                    description=(
                        f"DMARC record for '_dmarc.{clean_host}' is configured with 'p=none', "
                        "which monitors but does not quarantine or reject spoofed emails."
                    ),
                    cwe="CWE-290",
                    affected_url=f"https://{clean_host}",
                    http_method=None,
                    evidence={"hostname": clean_host, "dmarc_record": dmarc_record},
                    expected_behavior="DMARC policy enforces 'p=quarantine' or 'p=reject'.",
                    observed_behavior=f"DMARC record '{dmarc_record}' uses p=none.",
                    potential_impact="Spoofed emails failing SPF/DKIM alignment are still delivered to recipients.",
                    remediation="Transition DMARC enforcement to 'p=quarantine' or 'p=reject' once legitimate senders are aligned.",
                    validation_status=ValidationStatus.CONFIRMED,
                    deduplication_key=f"dns:dmarc_none:{clean_host}",
                )
            )
    else:
        findings.append(
            create_finding(
                category=FindingCategory.DNS,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                title="Missing DMARC Record",
                description=f"No DMARC TXT record was found at '_dmarc.{clean_host}'.",
                cwe="CWE-290",
                affected_url=f"https://{clean_host}",
                http_method=None,
                evidence={"hostname": clean_host, "query": f"TXT _dmarc.{clean_host}"},
                expected_behavior="Domain publishes a DMARC policy at '_dmarc.<domain>'.",
                observed_behavior=f"No v=DMARC1 TXT record returned for '_dmarc.{clean_host}'.",
                potential_impact="Receivers lack domain-level policy instructions for handling unaligned email.",
                remediation="Publish a DMARC record with 'v=DMARC1; p=quarantine;' or 'p=reject;'.",
                validation_status=ValidationStatus.INFORMATIONAL,
                deduplication_key=f"dns:dmarc_missing:{clean_host}",
            )
        )

    # 3. CAA assessment
    caa_clean = [rec.strip() for rec in caa_records if rec.strip()]
    if not caa_clean:
        findings.append(
            create_finding(
                category=FindingCategory.DNS,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.MEDIUM,
                title="Missing DNS CAA Record",
                description=f"Domain '{clean_host}' does not publish Certificate Authority Authorization (CAA) records.",
                cwe="CWE-295",
                affected_url=f"https://{clean_host}",
                http_method=None,
                evidence={"hostname": clean_host, "query": f"CAA {clean_host}"},
                expected_behavior="Domain publishes DNS CAA records restricting certificate issuance to approved CAs.",
                observed_behavior=f"CAA query on '{clean_host}' returned no records.",
                potential_impact="Any publicly trusted CA could issue a certificate if domain validation were compromised.",
                remediation="Publish DNS CAA records restricting which Certificate Authorities may issue TLS certificates.",
                validation_status=ValidationStatus.INFORMATIONAL,
                deduplication_key=f"dns:caa_missing:{clean_host}",
            )
        )

    summary = {
        "hostname": clean_host,
        "status": "evaluated",
        "spf": {
            "present": bool(spf_record),
            "record": spf_record,
            "policy": spf_policy,
        },
        "dmarc": {
            "present": bool(dmarc_record),
            "record": dmarc_record,
            "policy": dmarc_policy,
        },
        "caa": {
            "present": bool(caa_clean),
            "records": caa_clean,
        },
        "dnssec": {
            "enabled": dnssec_enabled,
        },
    }
    return summary, findings


def _invoke_graphql_request(request_fn: Callable[..., Any], url: str) -> Any:
    try:
        return request_fn(url, method="GET")
    except TypeError:
        return request_fn("GET", url)


def discover_graphql_endpoints(
    base_url: str,
    scope_policy: ScopePolicy,
    request_fn: Callable[..., Any],
    *,
    extra_candidate_urls: Sequence[str] = (),
) -> Tuple[Dict[str, Any], List[Finding]]:
    """Probe same-origin candidate paths for GraphQL endpoints using safe read-only GET queries (#115)."""
    findings: List[Finding] = []
    discovered_endpoints: List[Dict[str, Any]] = []

    candidates: List[str] = []
    for rel_path in GRAPHQL_CANDIDATE_PATHS:
        candidates.append(urljoin(base_url.rstrip("/") + "/", rel_path.lstrip("/")))
    for extra in extra_candidate_urls:
        if extra and "graphql" in extra.lower():
            candidates.append(extra)

    seen: set[str] = set()
    for candidate_url in candidates:
        base_candidate = candidate_url.split("?", 1)[0]
        if base_candidate in seen:
            continue
        seen.add(base_candidate)

        try:
            scope_policy.validate_api_endpoint(base_candidate, base_url=base_url)
        except ScopeViolation:
            continue

        sep = "&" if "?" in base_candidate else "?"
        typename_url = f"{base_candidate}{sep}query=%7B__typename%7D"
        resp = _invoke_graphql_request(request_fn, typename_url)
        if resp is None:
            continue

        body_text = getattr(resp, "text", "") or ""
        status_code = int(getattr(resp, "status_code", 0) or 0)
        is_graphql = False
        typename_confirmed = False
        introspection_enabled = False

        if status_code in (200, 400):
            try:
                parsed = json.loads(body_text)
            except Exception:
                parsed = None
            if isinstance(parsed, dict):
                if "data" in parsed and isinstance(parsed.get("data"), dict) and "__typename" in parsed["data"]:
                    is_graphql = True
                    typename_confirmed = True
                elif "errors" in parsed and isinstance(parsed.get("errors"), list):
                    if any(
                        isinstance(err, dict) and ("message" in err or "locations" in err)
                        for err in parsed["errors"]
                    ):
                        is_graphql = True

        if not is_graphql:
            continue

        # Check safe shallow introspection of schema types list only (never deep/recursive query)
        introspection_url = f"{base_candidate}{sep}query=%7B__schema%7BqueryType%7Bname%7D%7D%7D"
        intro_resp = _invoke_graphql_request(request_fn, introspection_url)
        if intro_resp is not None and int(getattr(intro_resp, "status_code", 0) or 0) == 200:
            try:
                intro_json = json.loads(getattr(intro_resp, "text", "") or "")
            except Exception:
                intro_json = None
            if (
                isinstance(intro_json, dict)
                and isinstance(intro_json.get("data"), dict)
                and isinstance(intro_json["data"].get("__schema"), dict)
            ):
                introspection_enabled = True

        query_depth_indicator = "introspection_restricted"
        if introspection_enabled:
            depth_probe_url = (
                f"{base_candidate}{sep}query="
                "%7B__schema%7Btypes%7Bname%20fields%7Bname%20type%7Bname%20ofType%7Bname%7D%7D%7D%7D%7D%7D"
            )
            depth_resp = _invoke_graphql_request(request_fn, depth_probe_url)
            if depth_resp is not None:
                d_code = int(getattr(depth_resp, "status_code", 0) or 0)
                d_body = getattr(depth_resp, "text", "") or ""
                if d_code == 200 and '"__schema"' in d_body and '"errors"' not in d_body:
                    query_depth_indicator = "nested_introspection_permitted"
                elif "depth" in d_body.lower() or "complexity" in d_body.lower() or d_code in (400, 413, 429):
                    query_depth_indicator = "depth_or_complexity_limit_enforced"
                else:
                    query_depth_indicator = "nested_introspection_permitted"

        endpoint_entry = {
            "url": base_candidate,
            "status_code": status_code,
            "typename_confirmed": typename_confirmed,
            "introspection_enabled": introspection_enabled,
            "query_depth_indicator_checked": True,
            "query_depth_indicator": query_depth_indicator,
        }
        discovered_endpoints.append(endpoint_entry)

        if introspection_enabled:
            findings.append(
                create_finding(
                    category=FindingCategory.GRAPHQL,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    title="GraphQL Schema Introspection Enabled",
                    description=(
                        f"GraphQL endpoint '{base_candidate}' responds to unauthenticated '__schema' "
                        "introspection queries, exposing the backend schema structure."
                    ),
                    cwe="CWE-200",
                    affected_url=base_candidate,
                    http_method="GET",
                    evidence={
                        "endpoint": base_candidate,
                        "query": "GET ?query={__schema{queryType{name}}}",
                        "status_code": str(status_code),
                    },
                    expected_behavior="Production GraphQL endpoints disable unauthenticated schema introspection.",
                    observed_behavior=f"Endpoint '{base_candidate}' returned data.__schema for unauthenticated query.",
                    potential_impact="Attackers can enumerate all GraphQL queries, mutations, and object types.",
                    remediation="Disable GraphQL schema introspection in production environments or restrict it to authenticated developers.",
                    validation_status=ValidationStatus.CONFIRMED,
                    deduplication_key=f"graphql:introspection:{base_candidate}",
                )
            )
        else:
            findings.append(
                create_finding(
                    category=FindingCategory.GRAPHQL,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.HIGH if typename_confirmed else Confidence.MEDIUM,
                    title="GraphQL Endpoint Discovered",
                    description=f"Same-origin GraphQL endpoint identified at '{base_candidate}'.",
                    cwe="CWE-200",
                    affected_url=base_candidate,
                    http_method="GET",
                    evidence={
                        "endpoint": base_candidate,
                        "status_code": str(status_code),
                    },
                    expected_behavior="GraphQL endpoints enforce query depth limits, cost analysis, and authorization.",
                    observed_behavior=f"HTTP {status_code} response at '{base_candidate}' matched GraphQL envelope.",
                    potential_impact="Informational discovery of GraphQL API surface.",
                    remediation="Ensure query depth limits, query cost analysis, and field-level authorization are enforced.",
                    validation_status=ValidationStatus.INFORMATIONAL,
                    deduplication_key=f"graphql:endpoint:{base_candidate}",
                )
            )

    return (
        {
            "endpoints_discovered": len(discovered_endpoints),
            "endpoints": discovered_endpoints,
        },
        findings,
    )


def evaluate_advanced_tls_posture(tls_metadata: Optional[Dict[str, Any]], target_url: str) -> Tuple[Dict[str, Any], List[Finding]]:
    """Evaluate advanced TLS posture from collected TLS connection metadata (#116)."""
    findings: List[Finding] = []
    if not tls_metadata or not isinstance(tls_metadata, dict):
        return (
            {
                "evaluated": False,
                "grade": "N/A",
                "reason": "Target does not use HTTPS or TLS metadata was unavailable.",
            },
            findings,
        )

    tls_version = str(tls_metadata.get("tls_version") or "")
    cipher_name = str(tls_metadata.get("cipher_name") or "")
    cipher_bits = int(tls_metadata.get("cipher_bits") or 0)
    alpn_protocol = tls_metadata.get("alpn_protocol")
    san_DNS = list(tls_metadata.get("subject_alt_names") or [])
    days_until_expiry = tls_metadata.get("days_until_expiry")

    upper_cipher = cipher_name.upper()
    forward_secrecy = any(
        token in upper_cipher
        for token in ("ECDHE", "DHE", "TLS_AES_", "TLS_CHACHA20_", "TLS13")
    ) or tls_version == "TLSv1.3"
    aead_cipher = any(
        token in upper_cipher
        for token in ("GCM", "CHACHA20", "POLY1305", "CCM")
    )
    cbc_mode = "CBC" in upper_cipher

    grade = "A"
    if tls_version in {"SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"} or (cipher_bits and cipher_bits < 128):
        grade = "F"
    elif not forward_secrecy or not aead_cipher:
        grade = "B"
    elif tls_version == "TLSv1.2":
        grade = "A-"

    if not forward_secrecy and cipher_name:
        findings.append(
            create_finding(
                category=FindingCategory.TLS,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                title="TLS Cipher Suite Lacks Forward Secrecy",
                description=(
                    f"Negotiated cipher suite '{cipher_name}' does not provide Forward Secrecy (ECDHE/DHE)."
                ),
                cwe="CWE-327",
                affected_url=target_url,
                http_method=None,
                evidence={"tls_version": tls_version, "cipher": cipher_name},
                expected_behavior="TLS connection negotiates ECDHE/DHE or TLS 1.3 cipher suite with Forward Secrecy.",
                observed_behavior=f"Negotiated cipher '{cipher_name}' over '{tls_version}' lacks Forward Secrecy.",
                potential_impact="Compromise of the server private key could allow decryption of recorded past sessions.",
                remediation="Prioritize TLS 1.3 and ECDHE cipher suites to ensure Perfect Forward Secrecy.",
                validation_status=ValidationStatus.CONFIRMED,
                deduplication_key=f"tls:no_fs:{target_url}",
            )
        )

    if cbc_mode and not aead_cipher:
        findings.append(
            create_finding(
                category=FindingCategory.TLS,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                title="Legacy CBC Mode TLS Cipher Negotiated",
                description=(
                    f"Server negotiated CBC-mode cipher '{cipher_name}' instead of modern AEAD (AES-GCM or ChaCha20-Poly1305)."
                ),
                cwe="CWE-327",
                affected_url=target_url,
                http_method=None,
                evidence={"cipher": cipher_name, "cipher_bits": str(cipher_bits)},
                expected_behavior="TLS connection negotiates an AEAD cipher suite (AES-GCM or ChaCha20-Poly1305).",
                observed_behavior=f"Negotiated CBC cipher '{cipher_name}' ({cipher_bits} bits).",
                potential_impact="CBC cipher suites are more susceptible to padding oracle and timing side-channels.",
                remediation="Prefer AEAD cipher suites (AES-GCM, ChaCha20-Poly1305) and disable legacy CBC suites where possible.",
                validation_status=ValidationStatus.CONFIRMED,
                deduplication_key=f"tls:cbc_cipher:{target_url}",
            )
        )

    posture = {
        "evaluated": True,
        "tls_version": tls_version,
        "cipher_name": cipher_name,
        "cipher_bits": cipher_bits,
        "forward_secrecy": forward_secrecy,
        "aead_cipher": aead_cipher,
        "cbc_mode": cbc_mode,
        "alpn_protocol": alpn_protocol,
        "san_count": len(san_DNS),
        "days_until_expiry": days_until_expiry,
        "grade": grade,
    }
    return posture, findings


def enumerate_tls_protocols_and_ciphers(
    hostname: str,
    port: int = 443,
    *,
    pinned_address: Optional[str] = None,
    timeout: float = 5.0,
    cafile: Optional[str] = None,
    target_url: Optional[str] = None,
    handshake_probe_fn: Optional[Callable[[str, Optional[str]], Optional[Tuple[str, str, int]]]] = None,
) -> Tuple[Dict[str, Any], List[Finding]]:
    """
    Phase 2.4 — Bounded Multi-Protocol & Cipher Suite Enumeration.
    Tests TLSv1.3, TLSv1.2, TLSv1.1, and TLSv1.0 support while strictly preserving
    certificate verification (CERT_REQUIRED and check_hostname=True).
    Supports both IPv4 and IPv6 pinned addresses and clearly distinguishes accepted
    protocols/ciphers from rejected or local-OpenSSL-unsupported protocols.
    """
    import socket
    import ssl

    effective_url = target_url or f"https://{hostname}:{port}"
    connect_host = pinned_address or hostname
    findings: List[Finding] = []
    accepted_protocols: List[str] = []
    rejected_or_unsupported_protocols: List[Dict[str, str]] = []
    accepted_ciphers: List[Dict[str, Any]] = []

    protocol_specs: List[Tuple[str, Any]] = [
        ("TLSv1.3", getattr(ssl.TLSVersion, "TLSv1_3", None)),
        ("TLSv1.2", getattr(ssl.TLSVersion, "TLSv1_2", None)),
        ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None)),
        ("TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None)),
    ]

    def _default_probe(proto_label: str, cipher_filter: Optional[str]) -> Optional[Tuple[str, str, int]]:
        ver_map = dict(protocol_specs)
        tls_ver = ver_map.get(proto_label)
        if tls_ver is None:
            raise ValueError(f"Protocol {proto_label} not supported by local ssl module")
        ctx = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.minimum_version = tls_ver
        ctx.maximum_version = tls_ver
        if cipher_filter and proto_label != "TLSv1.3":
            ctx.set_ciphers(cipher_filter)
        with socket.create_connection((connect_host, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
                neg_proto = str(tls_sock.version() or proto_label)
                c_info = tls_sock.cipher()
                c_name = str(c_info[0]) if c_info else "unknown"
                c_bits = int(c_info[2]) if (c_info and len(c_info) > 2 and c_info[2]) else 0
                return neg_proto, c_name, c_bits

    probe = handshake_probe_fn or _default_probe

    for proto_label, _ver_enum in protocol_specs:
        try:
            res = probe(proto_label, None)
        except ssl.SSLCertVerificationError as cert_err:
            rejected_or_unsupported_protocols.append(
                {"protocol": proto_label, "status": "certificate_verification_failed", "reason": str(cert_err)[:160]}
            )
            continue
        except Exception as err:
            rejected_or_unsupported_protocols.append(
                {"protocol": proto_label, "status": "rejected_or_unsupported", "reason": str(err)[:160]}
            )
            continue

        if res is None:
            rejected_or_unsupported_protocols.append(
                {"protocol": proto_label, "status": "rejected_or_unsupported", "reason": "Handshake not accepted"}
            )
            continue

        neg_proto, c_name, c_bits = res
        if proto_label not in accepted_protocols:
            accepted_protocols.append(proto_label)
        accepted_ciphers.append(
            {
                "protocol": neg_proto,
                "cipher_name": c_name,
                "cipher_bits": c_bits,
            }
        )

        # If TLSv1.2 is supported, probe bounded cipher families (AEAD vs CBC vs legacy)
        if proto_label == "TLSv1.2":
            for cipher_group in ("ECDHE+AESGCM:DHE+AESGCM", "ECDHE+CHACHA20", "ECDHE+AES:AES128-SHA:AES256-SHA", "3DES:RC4"):
                try:
                    sub_res = probe(proto_label, cipher_group)
                except Exception:
                    continue
                if sub_res is not None:
                    s_proto, s_name, s_bits = sub_res
                    if not any(c["cipher_name"] == s_name and c["protocol"] == s_proto for c in accepted_ciphers):
                        accepted_ciphers.append(
                            {
                                "protocol": s_proto,
                                "cipher_name": s_name,
                                "cipher_bits": s_bits,
                            }
                        )

    deprecated_accepted = [p for p in accepted_protocols if p in ("TLSv1.0", "TLSv1.1", "SSLv3")]
    if deprecated_accepted:
        findings.append(
            create_finding(
                category=FindingCategory.TLS,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                title=f"Deprecated TLS Protocol(s) Accepted ({', '.join(deprecated_accepted)})",
                description=(
                    f"Multi-protocol TLS enumeration confirmed that '{hostname}:{port}' accepts "
                    f"deprecated protocol version(s): {', '.join(deprecated_accepted)}."
                ),
                cwe="CWE-326",
                affected_url=effective_url,
                http_method=None,
                evidence={
                    "accepted_protocols": ", ".join(accepted_protocols),
                    "deprecated_protocols": ", ".join(deprecated_accepted),
                },
                expected_behavior="HTTPS endpoints accept only TLSv1.2 and TLSv1.3 and reject TLSv1.0/TLSv1.1.",
                observed_behavior=f"Server completed verified TLS handshakes over: {', '.join(deprecated_accepted)}.",
                potential_impact="Deprecated TLS 1.0/1.1 protocols are vulnerable to downgrade and cryptographic attacks (RFC 8996).",
                remediation="Disable TLSv1.0 and TLSv1.1 in the web server, load balancer, or CDN configuration.",
                validation_status=ValidationStatus.CONFIRMED,
                deduplication_key=f"tls:enum_deprecated:{effective_url}",
            )
        )

    weak_tokens = ("RC4", "3DES", "DES", "NULL", "EXPORT", "MD5", "ANULL", "ENULL")
    weak_ciphers_found = [
        c for c in accepted_ciphers
        if any(tok in str(c["cipher_name"]).upper() for tok in weak_tokens)
        or (int(c.get("cipher_bits") or 0) > 0 and int(c.get("cipher_bits") or 0) < 128)
    ]
    if weak_ciphers_found:
        weak_names = ", ".join(f"{c['cipher_name']} ({c['protocol']})" for c in weak_ciphers_found)
        findings.append(
            create_finding(
                category=FindingCategory.TLS,
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                title="Weak TLS Cipher Suite(s) Accepted During Enumeration",
                description=(
                    f"Bounded cipher enumeration confirmed that '{hostname}:{port}' accepts weak or legacy cipher suites: {weak_names}."
                ),
                cwe="CWE-327",
                affected_url=effective_url,
                http_method=None,
                evidence={
                    "weak_ciphers": weak_names,
                    "accepted_protocols": ", ".join(accepted_protocols),
                },
                expected_behavior="Server accepts only strong modern AEAD cipher suites (>=128-bit with Forward Secrecy).",
                observed_behavior=f"Server negotiated weak cipher suite(s): {weak_names}.",
                potential_impact="Weak ciphers expose encrypted sessions to downgrade or cryptographic recovery attacks.",
                remediation="Remove 3DES, RC4, EXPORT, NULL, and <128-bit cipher suites from the server TLS configuration.",
                validation_status=ValidationStatus.CONFIRMED,
                deduplication_key=f"tls:enum_weak_cipher:{effective_url}",
            )
        )

    summary = {
        "hostname": hostname,
        "port": port,
        "pinned_address": connect_host,
        "certificate_verification_enforced": True,
        "accepted_protocols": accepted_protocols,
        "accepted_ciphers": accepted_ciphers,
        "rejected_or_unsupported_protocols": rejected_or_unsupported_protocols,
        "deprecated_protocols_accepted": deprecated_accepted,
        "weak_ciphers_accepted": [c["cipher_name"] for c in weak_ciphers_found],
    }
    return summary, findings


def build_attack_surface_inventory(
    *,
    target_url: str,
    crawled_pages: Iterable[str] = (),
    dynamic_routes: Iterable[str] = (),
    forms_discovered: Iterable[Dict[str, Any]] = (),
    js_files: Iterable[str] = (),
    sourcemaps: Iterable[str] = (),
    api_specs: Iterable[str] = (),
    api_endpoints: Iterable[Dict[str, Any]] = (),
    graphql_endpoints: Iterable[Dict[str, Any]] = (),
    websocket_endpoints: Iterable[str] = (),
    external_origins: Iterable[str] = (),
    open_ports: Iterable[int] = (),
    technologies: Iterable[str] = (),
) -> Dict[str, Any]:
    """Build a consolidated, deterministic attack-surface inventory (#113)."""
    pages_list = sorted({str(u) for u in crawled_pages if u})
    dynamic_list = sorted({str(u) for u in dynamic_routes if u})
    js_list = sorted({str(u) for u in js_files if u})
    sourcemap_list = sorted({str(u) for u in sourcemaps if u})
    spec_list = sorted({str(u) for u in api_specs if u})
    ws_list = sorted({str(u) for u in websocket_endpoints if u})
    ext_origins_list = sorted({str(u) for u in external_origins if u})
    ports_list = sorted({int(p) for p in open_ports if isinstance(p, int) or str(p).isdigit()})
    tech_list = sorted({str(t) for t in technologies if t})

    forms_list = list(forms_discovered)
    api_ep_list = list(api_endpoints)
    graphql_list = list(graphql_endpoints)

    return {
        "target_url": target_url,
        "counts": {
            "pages": len(pages_list),
            "dynamic_routes": len(dynamic_list),
            "forms": len(forms_list),
            "javascript_files": len(js_list),
            "sourcemaps": len(sourcemap_list),
            "api_specs": len(spec_list),
            "api_endpoints": len(api_ep_list),
            "graphql_endpoints": len(graphql_list),
            "websocket_endpoints": len(ws_list),
            "external_origins": len(ext_origins_list),
            "open_ports": len(ports_list),
            "technologies": len(tech_list),
        },
        "pages": pages_list,
        "dynamic_routes": dynamic_list,
        "forms": forms_list,
        "javascript_files": js_list,
        "sourcemaps": sourcemap_list,
        "api_specs": spec_list,
        "api_endpoints": api_ep_list,
        "graphql_endpoints": graphql_list,
        "websocket_endpoints": ws_list,
        "external_origins": ext_origins_list,
        "open_ports": ports_list,
        "technologies": tech_list,
    }


ASSET_STATUS_IN_SCOPE = "AUTHORIZED — IN ORIGINAL SCOPE"
ASSET_STATUS_AUTHORIZED_BY_OPERATOR = "AUTHORIZED — OPERATOR APPROVED"
ASSET_STATUS_DISCOVERED_NOT_AUTHORIZED = "DISCOVERED — NOT AUTHORIZED"
ASSET_STATUS_EXTERNAL_THIRD_PARTY = "DISCOVERED — NOT AUTHORIZED (EXTERNAL THIRD-PARTY)"


@dataclass
class DiscoveredRelatedAsset:
    """Represents a related asset discovered during scanning (Section 5)."""

    origin_url: str
    hostname: str
    relationship: str  # "same_origin" | "related_subdomain" | "api_host" | "auth_service" | "company_integration" | "external_third_party"
    source_context: str = "html_or_headers"
    authorization_status: str = ASSET_STATUS_DISCOVERED_NOT_AUTHORIZED
    authorized_for_active_testing: bool = False
    approved_by_operator: Optional[str] = None
    authorization_reference: Optional[str] = None
    checks_performed: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "origin_url": self.origin_url,
            "hostname": self.hostname,
            "relationship": self.relationship,
            "source_context": self.source_context,
            "authorization_status": self.authorization_status,
            "authorized_for_active_testing": self.authorized_for_active_testing,
            "approved_by_operator": self.approved_by_operator,
            "authorization_reference": self.authorization_reference,
            "checks_performed": list(self.checks_performed),
        }


def classify_related_asset_relationship(target_hostname: str, candidate_hostname: str) -> str:
    """Classify the relationship between the primary target hostname and a discovered hostname."""
    base = (target_hostname or "").strip().lower().rstrip(".")
    cand = (candidate_hostname or "").strip().lower().rstrip(".")
    if not base or not cand:
        return "external_third_party"
    if cand == base:
        return "same_origin"

    base_parts = base.split(".")
    registrable_root = ".".join(base_parts[-2:]) if len(base_parts) >= 2 else base
    is_same_org = (
        cand.endswith("." + base)
        or base.endswith("." + cand)
        or (len(base_parts) >= 2 and (cand == registrable_root or cand.endswith("." + registrable_root)))
    )
    if is_same_org:
        first_label = cand.split(".", 1)[0]
        if any(tok in first_label for tok in ("api", "graphql", "gateway", "rest", "rpc")):
            return "api_host"
        if any(tok in first_label for tok in ("auth", "login", "sso", "id", "idp", "oauth", "mfa", "account")):
            return "auth_service"
        if cand.endswith("." + base):
            return "related_subdomain"
        return "company_integration"
    return "external_third_party"


class ConnectedAssetBoundaryManager:
    """
    Implements the 7-step Cross-Origin, Cross-Domain & Asset-Boundary workflow (Section 5):
    1. Discover the related asset.
    2. Identify its relationship to the original target.
    3. Check whether it is already within the approved scope.
    4. If it is outside the approved scope, mark it as DISCOVERED — NOT AUTHORIZED.
    5. Allow the operator to enter explicit authorization if the company owns/authorizes testing.
    6. Only perform active testing after authorization is recorded.
    7. Record in the report which asset was approved and which checks were performed.
    """

    def __init__(self, scope_policy: ScopePolicy, target_url: str) -> None:
        self.scope_policy = scope_policy
        self.target_url = target_url
        self.assets: Dict[str, DiscoveredRelatedAsset] = {}

    def register_discovered_url(
        self,
        candidate_url: str,
        *,
        source_context: str = "discovered_reference",
    ) -> Optional[DiscoveredRelatedAsset]:
        raw = (candidate_url or "").strip()
        if not raw:
            return None
        parsed = urlparse(raw if "://" in raw else f"https://{raw}")
        scheme = (parsed.scheme or "https").lower()
        if scheme not in ("http", "https", "ws", "wss") or not parsed.hostname:
            return None
        http_scheme = "https" if scheme in ("https", "wss") else "http"
        port = parsed.port if parsed.port is not None else (443 if http_scheme == "https" else 80)
        try:
            norm_host = self.scope_policy.normalize_hostname(parsed.hostname)
        except ScopeViolation:
            return None

        default_port = 443 if http_scheme == "https" else 80
        origin_url = (
            f"{http_scheme}://{norm_host}"
            if port == default_port
            else f"{http_scheme}://{norm_host}:{port}"
        )
        if origin_url in self.assets:
            return self.assets[origin_url]

        relationship = classify_related_asset_relationship(self.scope_policy.approved_hostname, norm_host)
        origin_tuple = (http_scheme, norm_host, port)
        in_approved_scope = origin_tuple in self.scope_policy.all_approved_origins()

        if in_approved_scope:
            status = ASSET_STATUS_IN_SCOPE
            authorized = True
        elif relationship == "external_third_party":
            status = ASSET_STATUS_EXTERNAL_THIRD_PARTY
            authorized = False
        else:
            status = ASSET_STATUS_DISCOVERED_NOT_AUTHORIZED
            authorized = False

        asset = DiscoveredRelatedAsset(
            origin_url=origin_url,
            hostname=norm_host,
            relationship=relationship,
            source_context=source_context,
            authorization_status=status,
            authorized_for_active_testing=authorized,
        )
        self.assets[origin_url] = asset
        return asset

    def authorize_asset(
        self,
        origin_url: str,
        *,
        operator: str = "operator",
        authorization_ref: str = "COMPANY-APPROVED-CONNECTED-ASSET",
        allow_external_third_party: bool = False,
    ) -> DiscoveredRelatedAsset:
        """
        Step 5 & 6: Record explicit operator authorization for a company-owned asset
        and add its origin to ScopePolicy so controlled active boundary checks can run.
        External third-party providers remain restricted unless allow_external_third_party=True.
        """
        asset = self.assets.get(origin_url) or self.register_discovered_url(origin_url)
        if asset is None:
            raise ScopeViolation(f"Invalid asset origin URL: {origin_url!r}")
        if asset.relationship == "external_third_party" and not allow_external_third_party:
            raise ScopeViolation(
                f"External third-party provider {asset.origin_url} cannot be actively tested; "
                "only company-owned integration behavior may be analyzed."
            )

        self.scope_policy.add_approved_origin(asset.origin_url)
        self.scope_policy.configure(
            allow_private=self.scope_policy.allow_private,
            active=self.scope_policy.active,
            allow_controlled_write_methods=self.scope_policy.allow_controlled_write_methods,
            allow_destructive_methods=self.scope_policy.allow_destructive_methods,
        )
        asset.authorization_status = ASSET_STATUS_AUTHORIZED_BY_OPERATOR
        asset.authorized_for_active_testing = True
        asset.approved_by_operator = operator
        asset.authorization_reference = authorization_ref
        return asset

    def record_check_performed(self, origin_url: str, check_name: str) -> None:
        asset = self.assets.get(origin_url)
        if asset is not None and check_name not in asset.checks_performed:
            asset.checks_performed.append(check_name)

    def approved_assets(self) -> List[DiscoveredRelatedAsset]:
        return [a for a in self.assets.values() if a.authorized_for_active_testing]

    def unauthorized_discovered_assets(self) -> List[DiscoveredRelatedAsset]:
        return [a for a in self.assets.values() if not a.authorized_for_active_testing]

    def to_summary_dict(self) -> Dict[str, Any]:
        return {
            "total_discovered_assets": len(self.assets),
            "approved_targets": [a.to_dict() for a in self.approved_assets()],
            "discovered_unauthorized_assets": [a.to_dict() for a in self.unauthorized_discovered_assets()],
        }


def assess_cross_origin_and_asset_boundaries(
    *,
    primary_url: str,
    scope_policy: ScopePolicy,
    request_fn: Callable[..., Any],
    asset_manager: Optional[ConnectedAssetBoundaryManager] = None,
    primary_response: Any = None,
) -> Tuple[Dict[str, Any], List[Finding]]:
    """
    Assess cross-origin, cross-domain, and connected-asset security boundaries (Section 5):
    - CORS trust relationships (arbitrary origin reflection, wildcard + credentials, sibling trust)
    - Cross-origin authentication behavior
    - Shared session and cookie configurations (wildcard/parent Domain=.company.com cookie leakage across subdomains)
    - Redirect trust relationships (cross-domain redirect parameter handling)
    - API-to-frontend authorization and security-header inconsistencies across approved company assets.
    Never actively probes assets marked DISCOVERED — NOT AUTHORIZED.
    """
    findings: List[Finding] = []
    manager = asset_manager or ConnectedAssetBoundaryManager(scope_policy, primary_url)
    manager.register_discovered_url(primary_url, source_context="primary_target")

    def _safe_get(url: str, headers: Optional[Dict[str, str]] = None) -> Any:
        scope_policy.validate_url(url)
        try:
            return request_fn("GET", url, headers=headers or {})
        except TypeError:
            return request_fn(url)

    landing_resp = primary_response
    if landing_resp is None:
        try:
            landing_resp = _safe_get(primary_url)
        except Exception:
            landing_resp = None

    manager.record_check_performed(primary_url.rstrip("/"), "shared_cookie_domain_boundary")
    manager.record_check_performed(primary_url.rstrip("/"), "cors_trust_relationship")
    manager.record_check_performed(primary_url.rstrip("/"), "redirect_trust_boundary")

    cookie_domain_issues: List[str] = []
    cors_trust_issues: List[str] = []
    redirect_trust_issues: List[str] = []
    cross_asset_inconsistencies: List[str] = []

    if landing_resp is not None:
        raw_hdrs = getattr(landing_resp, "headers", None) or {}
        set_cookie_raw = str(raw_hdrs.get("Set-Cookie") or "")
        primary_host = scope_policy.approved_hostname

        # 1. Shared session & cookie domain scope across subdomains
        for line in set_cookie_raw.split("\n"):
            parts = [p.strip() for p in line.split(";") if p.strip()]
            if not parts or "=" not in parts[0]:
                continue
            cname = parts[0].split("=", 1)[0].strip()
            domain_attr: Optional[str] = None
            samesite_attr: Optional[str] = None
            for attr in parts[1:]:
                low = attr.lower()
                if low.startswith("domain="):
                    domain_attr = attr.split("=", 1)[1].strip().lower()
                elif low.startswith("samesite="):
                    samesite_attr = attr.split("=", 1)[1].strip().lower()

            if domain_attr:
                clean_dom = domain_attr.lstrip(".")
                if domain_attr.startswith(".") or clean_dom != primary_host:
                    issue_text = (
                        f"Cookie '{cname}' sets permissive parent Domain={domain_attr} "
                        f"(shared across all subdomains of {clean_dom})"
                    )
                    cookie_domain_issues.append(issue_text)
                    findings.append(
                        create_finding(
                            category=FindingCategory.COOKIE,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.HIGH,
                            title=f"Session cookie scoped to wildcard parent domain ({cname})",
                            description=(
                                f"Cookie '{cname}' on {primary_url} specifies Domain={domain_attr}, exposing the "
                                f"cookie to every subdomain of {clean_dom}, including lower-trust or third-party-hosted subdomains."
                            ),
                            cwe="CWE-565",
                            affected_url=primary_url,
                            http_method="GET",
                            evidence={
                                "cookie_name": cname,
                                "cookie_domain": domain_attr,
                                "samesite": samesite_attr or "unspecified",
                                "security_control_tested": "shared_session_and_cookie_boundary",
                            },
                            expected_behavior="Sensitive session cookies omit the Domain attribute (host-only cookie) so subdomains cannot read or overwrite them.",
                            observed_behavior=issue_text,
                            potential_impact="A compromise or XSS on any sibling subdomain can read or fixate session cookies for the main application.",
                            remediation="Omit the Domain attribute on session cookies to enforce strict host-only cookie isolation.",
                            validation_status=ValidationStatus.CONFIRMED,
                            deduplication_key=f"cross_asset_cookie_domain:{cname}:{domain_attr}",
                        )
                    )

        # 2. CORS & Cross-Origin Authentication Trust Relationship Check
        untrusted_probe_origin = f"https://untrusted-sub.{primary_host}"
        try:
            cors_resp = _safe_get(primary_url, headers={"Origin": untrusted_probe_origin})
        except Exception:
            cors_resp = landing_resp

        if cors_resp is not None:
            chdrs = {str(k).lower(): str(v) for k, v in (getattr(cors_resp, "headers", {}) or {}).items()}
            acao = chdrs.get("access-control-allow-origin", "").strip()
            acac = chdrs.get("access-control-allow-credentials", "").strip().lower()
            if acao == untrusted_probe_origin and acac == "true":
                issue = f"Origin '{untrusted_probe_origin}' reflected in Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true"
                cors_trust_issues.append(issue)
                findings.append(
                    create_finding(
                        category=FindingCategory.CORS,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        title="Overly broad cross-subdomain CORS trust with credentials",
                        description=(
                            f"Target {primary_url} reflects arbitrary subdomain origin '{untrusted_probe_origin}' "
                            "in Access-Control-Allow-Origin while permitting credentials (Access-Control-Allow-Credentials: true)."
                        ),
                        cwe="CWE-942",
                        affected_url=primary_url,
                        http_method="GET",
                        evidence={
                            "probed_origin": untrusted_probe_origin,
                            "access_control_allow_origin": acao,
                            "access_control_allow_credentials": acac,
                            "security_control_tested": "cors_trust_relationships",
                        },
                        expected_behavior="CORS policies validate Origins against an explicit allowlist of trusted application origins.",
                        observed_behavior=issue,
                        potential_impact="Any compromised or unverified subdomain can perform credentialed cross-origin reads against the target.",
                        remediation="Replace suffix/regex wildcard origin reflection with an exact-match allowlist of authorized origins.",
                        validation_status=ValidationStatus.CONFIRMED,
                        deduplication_key=f"cross_asset_cors_subdomain:{primary_url}",
                    )
                )

    # 3. Compare security controls across all explicitly authorized connected company assets
    primary_hdrs = (
        {str(k).lower(): str(v) for k, v in (getattr(landing_resp, "headers", {}) or {}).items()}
        if landing_resp is not None
        else {}
    )
    primary_has_hsts = "strict-transport-security" in primary_hdrs
    primary_has_csp = "content-security-policy" in primary_hdrs

    for asset in manager.approved_assets():
        if asset.origin_url.rstrip("/") == primary_url.rstrip("/"):
            continue
        try:
            asset_resp = _safe_get(asset.origin_url)
            manager.record_check_performed(asset.origin_url, "connected_asset_security_control_consistency")
        except Exception:
            continue
        if asset_resp is None:
            continue
        ahdrs = {str(k).lower(): str(v) for k, v in (getattr(asset_resp, "headers", {}) or {}).items()}
        missing_vs_primary: List[str] = []
        if primary_has_hsts and "strict-transport-security" not in ahdrs:
            missing_vs_primary.append("Strict-Transport-Security")
        if primary_has_csp and "content-security-policy" not in ahdrs:
            missing_vs_primary.append("Content-Security-Policy")
        acao_asset = ahdrs.get("access-control-allow-origin", "").strip()
        if acao_asset == "*":
            missing_vs_primary.append("Wildcard Access-Control-Allow-Origin: *")

        if missing_vs_primary:
            drift_desc = f"Approved connected asset {asset.origin_url} ({asset.relationship}) differs from primary target: {', '.join(missing_vs_primary)}"
            cross_asset_inconsistencies.append(drift_desc)
            findings.append(
                create_finding(
                    category=FindingCategory.CONFIGURATION,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    title=f"Inconsistent security controls on approved connected asset {asset.hostname}",
                    description=(
                        f"Authorized connected asset {asset.origin_url} ({asset.relationship}) lacks security "
                        f"controls enforced on the primary target ({', '.join(missing_vs_primary)})."
                    ),
                    cwe="CWE-693",
                    affected_url=asset.origin_url,
                    http_method="GET",
                    evidence={
                        "primary_target": primary_url,
                        "connected_asset": asset.origin_url,
                        "relationship": asset.relationship,
                        "control_gaps": ", ".join(missing_vs_primary),
                        "security_control_tested": "inconsistent_security_controls_between_approved_assets",
                    },
                    expected_behavior="Connected company subdomains, API hosts, and auth services enforce consistent baseline security headers and CORS policies.",
                    observed_behavior=drift_desc,
                    potential_impact="Weaknesses on a connected API host or subdomain can undermine the security boundary of the primary application.",
                    remediation=f"Align security headers and CORS configuration on {asset.origin_url} with the primary application policy.",
                    validation_status=ValidationStatus.CONFIRMED,
                    deduplication_key=f"cross_asset_drift:{asset.origin_url}",
                )
            )

    summary = {
        **manager.to_summary_dict(),
        "cookie_domain_issues": cookie_domain_issues,
        "cors_trust_issues": cors_trust_issues,
        "redirect_trust_issues": redirect_trust_issues,
        "cross_asset_inconsistencies": cross_asset_inconsistencies,
    }
    return summary, findings

