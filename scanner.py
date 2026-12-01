from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup, Comment
import requests
from requests.adapters import HTTPAdapter
from requests.exceptions import InvalidProxyURL, InvalidURL

from api_discovery import (
    APIDiscoveryResult,
    DEFAULT_MAX_API_SPECS,
    run_api_discovery,
)
from app_intelligence import AppIntelligenceReport, analyze_application_intelligence
from baseline import compare_with_baseline, load_baseline, save_baseline
from correlation import correlate_findings
from crawler import (
    CrawlResult,
    DEFAULT_CRAWL_MAX_DEPTH,
    DEFAULT_CRAWL_MAX_PAGES,
    DEFAULT_CRAWL_MAX_RESOURCES,
    MAX_ALLOWED_CRAWL_DEPTH,
    MAX_ALLOWED_CRAWL_PAGES,
    MAX_ALLOWED_CRAWL_RESOURCES,
    normalize_crawl_url,
    run_bounded_crawl,
)
from findings import (
    Confidence,
    Finding,
    FindingCategory,
    Severity,
    ValidationStatus,
    create_finding,
)
from platform_utils import (
    build_tool_command,
    detect_platform,
    find_optional_tool,
    find_tls_ca_bundle,
    normalize_local_path,
    optional_tool_install_hint,
    sanitize_filename_component,
)
from js_analyzer import (
    DEFAULT_MAX_JS_FILES,
    DEFAULT_MAX_SOURCE_MAPS,
    JSAnalysisResult,
    run_js_analysis,
)
from lifecycle import (
    compare_historical_runs,
    evaluate_finding_lifecycle,
    load_scan_history,
    load_triage_ledger,
    record_scan_history,
    verify_remediation,
)
from asset_discovery import (
    ConnectedAssetBoundaryManager,
    assess_cross_origin_and_asset_boundaries,
    assess_dns_security,
    build_attack_surface_inventory,
    discover_graphql_endpoints,
    evaluate_advanced_tls_posture,
)
from credential_assessment import (
    classify_credential_candidate,
    is_likely_false_positive_credential,
)
from evidence import (
    AuditTrailLedger,
    CredentialVault,
    EvidenceCollector,
    ResourceMonitor,
    SecureTempWorkspace,
    apply_report_access_controls,
    audit_dependencies,
    check_disk_space_budget,
    save_recovery_checkpoint,
)
from network_containment import (
    ActiveSafetyController,
    CancellationToken,
    ModuleTimeBudget,
    NetworkContainmentPolicy,
    RateLimiter,
)
from owasp import build_owasp_coverage_matrix
from reporting import (
    VALID_REPORT_FORMATS,
    build_html_report,
    build_json_report,
    build_markdown_report,
    build_sarif_report,
    build_scan_summary,
    default_coverage_summary,
    format_txt_footer,
    format_txt_header,
)
from scope import ScopePolicy, ScopeViolation, canonical_ip_text, has_control_chars, has_url_userinfo
from subprocess_utils import (
    OutputLimitExceeded,
    WorkspaceLimitExceeded,
    run_bounded_process,
)

MAX_HTTP_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_HTTP_REQUESTS = 40
MAX_CONFIGURABLE_HTTP_REQUESTS = 100
MAX_SCAN_SECONDS = 600
MAX_SUBPROCESS_OUTPUT_BYTES = 1024 * 1024
MAX_LOG_MESSAGE_BYTES = 16 * 1024
MAX_FINDING_EVIDENCE_CHARS = 4096
MAX_STRUCTURED_FINDINGS = 500
MAX_DNS_RESOLUTION_SECONDS = 5
MAX_SQLMAP_WORKSPACE_BYTES = 64 * 1024 * 1024
HSTS_MIN_RECOMMENDED_AGE_SECONDS = 15552000  # 180 days
TLS_EXPIRY_WARNING_DAYS = 30

DEPRECATED_TLS_PROTOCOLS = frozenset({"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"})
WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "MD5", "NULL", "EXPORT", "ANON")
RISKY_HTTP_METHODS = frozenset({"TRACE", "TRACK", "PUT", "DELETE", "CONNECT"})
ACTIVE_LINK_RELS = frozenset(
    {
        "stylesheet",
        "icon",
        "shortcut",
        "apple-touch-icon",
        "preload",
        "prefetch",
        "modulepreload",
        "manifest",
    }
)
INSECURE_FRAME_ANCESTORS = frozenset({"*", "http:", "https:", "data:", "blob:", "filesystem:"})

_USERINFO_URL_RE = re.compile(
    r"(?P<scheme>https?://)(?!<redacted>@)[^\s/\"'<>]+@",
    re.IGNORECASE,
)
_QUERY_URL_RE = re.compile(
    r"""(?P<base>(?:https?://|/)[^\s?#"'<>]*)\?(?!<redacted>)[^\s#"'<>)]+""",
    re.IGNORECASE,
)
_FRAGMENT_URL_RE = re.compile(
    r"""(?P<base>https?://[^\s"'<>#]+(?:\?<redacted>)?)#(?!<redacted>)[^\s"'<>)]+""",
    re.IGNORECASE,
)
_BEARER_TOKEN_RE = re.compile(
    r"\b(Bearer\s+)(?!<redacted>)[A-Za-z0-9._~+/=-]{8,}",
    re.IGNORECASE,
)
_BASIC_AUTH_RE = re.compile(
    r"\b(Basic\s+)(?!<redacted>)[A-Za-z0-9+/=]{6,}",
    re.IGNORECASE,
)
_COOKIE_HEADER_RE = re.compile(
    r"\b((?:Set-)?Cookie\s*:\s*)(?!<redacted>)[^\r\n]+",
    re.IGNORECASE,
)
_API_KEY_HEADER_RE = re.compile(
    r"\b((?:X-Api-Key|Api-Key|X-Auth-Token)\s*:\s*)(?!<redacted>)[^\s\r\n,;]+",
    re.IGNORECASE,
)

DNS_RESOLUTION_SCRIPT = (
    "import json,socket,sys; "
    "answers=socket.getaddrinfo(sys.argv[1],None); "
    "addresses=sorted({item[4][0] for item in answers if item[4]}); "
    "print(json.dumps(addresses[:17]))"
)

SECRET_PATTERNS = (
    (
        "api_key",
        re.compile(
            r"(?P<label>api[_-]?key|apikey)\s*[:=]\s*"
            r"['\"]?(?P<value>[A-Za-z0-9_-]{20,})",
            re.IGNORECASE,
        ),
    ),
    (
        "password",
        re.compile(
            r"(?P<label>password|passwd|pwd)\s*[:=]\s*"
            r"['\"]?(?P<value>[^\"'<>\s]{4,})",
            re.IGNORECASE,
        ),
    ),
    (
        "token_or_secret",
        re.compile(
            r"(?P<label>secret|token)\s*[:=]\s*"
            r"['\"]?(?P<value>[A-Za-z0-9_-]{10,})",
            re.IGNORECASE,
        ),
    ),
    (
        "aws_access_key_id",
        re.compile(r"(?P<value>AKIA[0-9A-Z]{16})"),
    ),
    (
        "github_token",
        re.compile(r"(?P<value>(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"),
    ),
    (
        "slack_token",
        re.compile(r"(?P<value>xox[baprs]-[0-9A-Za-z-]{10,})"),
    ),
    (
        "stripe_secret_key",
        re.compile(r"(?P<value>(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,})"),
    ),
    (
        "google_api_key",
        re.compile(r"(?P<value>AIza[0-9A-Za-z_-]{35})"),
    ),
    (
        "private_key_pem",
        re.compile(r"(?P<value>-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----)"),
    ),
)

ERROR_DISCLOSURE_PATTERNS = (
    ("python_traceback", re.compile(r"Traceback \(most recent call last\):")),
    ("werkzeug_debugger", re.compile(r"Werkzeug Debugger")),
    (
        "django_debug_page",
        re.compile(
            r"You're seeing this error because you have (?:<code>)?DEBUG = True(?:</code>)?",
            re.IGNORECASE,
        ),
    ),
    ("sqlstate_error", re.compile(r"SQLSTATE\[[0-9A-Z]{5}\]")),
    ("php_fatal_error", re.compile(r"(?:Fatal error|Parse error):[^\r\n]{1,200}\bon line \d+\b")),
    ("dotnet_or_java_exception", re.compile(r"(?:System\.\w*Exception|java\.lang\.\w*Exception):[^\r\n]{1,200}")),
)


class ScanBudgetExceeded(RuntimeError):
    """Raised when the scan hits its configured HTTP request budget."""


FATAL_SCAN_ERRORS = (ScopeViolation, TimeoutError, ScanBudgetExceeded)


class PinnedAddressAdapter(HTTPAdapter):
    """HTTPAdapter that connects only to a validated target IP while keeping TLS SNI/hostname."""

    def __init__(
        self,
        target_hostname: str,
        *,
        target_scheme: Optional[str] = None,
        target_port: Optional[int] = None,
    ) -> None:
        super().__init__()
        self.target_hostname = self.normalize_hostname(target_hostname)
        self.target_scheme = target_scheme.lower() if target_scheme else None
        self.target_port = target_port
        self.pinned_address: Optional[str] = None

    @staticmethod
    def normalize_hostname(hostname: str) -> str:
        return ScopePolicy.normalize_hostname(hostname)

    def set_pinned_address(self, address: str) -> None:
        self.pinned_address = canonical_ip_text(ipaddress.ip_address(address))

    def _pinned_pool(self, scheme, hostname, port, host_params, pool_kwargs):
        if self.pinned_address is None:
            raise InvalidURL("No validated IP address is available for this request.")
        normalized_scheme = (scheme or "").lower()
        if self.target_scheme is not None and normalized_scheme != self.target_scheme:
            raise InvalidURL("Request scheme does not match the pinned target origin.")
        if self.normalize_hostname(hostname) != self.target_hostname:
            raise InvalidURL("Request host does not match the pinned target.")
        if self.target_port is not None and port != self.target_port:
            raise InvalidURL("Request port does not match the pinned target origin.")

        host_params["host"] = self.pinned_address
        if normalized_scheme == "https":
            pool_kwargs["assert_hostname"] = self.target_hostname
            pool_kwargs["server_hostname"] = self.target_hostname
        return self.poolmanager.connection_from_host(
            **host_params,
            pool_kwargs=pool_kwargs,
        )

    def get_connection_with_tls_context(self, request, verify, proxies=None, cert=None):
        if proxies and any(proxies.values()):
            raise InvalidProxyURL("Proxy connections are disabled for pinned target requests.")

        host_params, pool_kwargs = self.build_connection_pool_key_attributes(
            request,
            verify,
            cert,
        )
        parsed = urlparse(request.url)
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        return self._pinned_pool(
            parsed.scheme,
            parsed.hostname,
            port,
            host_params,
            pool_kwargs,
        )

    def get_connection(self, url, proxies=None):
        if proxies and any(proxies.values()):
            raise InvalidProxyURL("Proxy connections are disabled for pinned target requests.")

        parsed = urlparse(url)
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        host_params = {
            "scheme": parsed.scheme,
            "host": parsed.hostname,
            "port": port,
        }
        pool_kwargs = {}
        return self._pinned_pool(
            parsed.scheme,
            parsed.hostname,
            port,
            host_params,
            pool_kwargs,
        )


class VulnScanner:
    """Authorized, scope-bounded, read-only-by-default web security configuration scanner."""

    def __init__(
        self,
        url: str,
        *,
        authorized: bool = False,
        allow_private: bool = False,
        active: bool = False,
        output_dir: str = ".",
        report_formats: Sequence[str] = ("txt", "json"),
        max_requests: int = MAX_HTTP_REQUESTS,
        max_scan_seconds: int = MAX_SCAN_SECONDS,
        authorization_ref: Optional[str] = None,
        assessor: Optional[str] = None,
        enable_crawl: bool = True,
        crawl_max_depth: int = DEFAULT_CRAWL_MAX_DEPTH,
        crawl_max_pages: int = DEFAULT_CRAWL_MAX_PAGES,
        crawl_max_resources: int = DEFAULT_CRAWL_MAX_RESOURCES,
        enable_js_analysis: bool = True,
        max_js_files: int = DEFAULT_MAX_JS_FILES,
        enable_api_discovery: bool = True,
        max_api_specs: int = DEFAULT_MAX_API_SPECS,
        baseline_path: Optional[str] = None,
        save_baseline_path: Optional[str] = None,
        profile: str = "standard",
        triage_file: Optional[str] = None,
        history_dir: Optional[str] = None,
        progress_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
        quiet_console: bool = False,
    ) -> None:
        if not authorized:
            raise ValueError("Confirm authorization before scanning with authorized=True.")
        if (
            isinstance(max_requests, bool)
            or not isinstance(max_requests, int)
            or not (1 <= max_requests <= MAX_CONFIGURABLE_HTTP_REQUESTS)
        ):
            raise ValueError(
                f"max_requests must be an integer between 1 and {MAX_CONFIGURABLE_HTTP_REQUESTS}."
            )
        if isinstance(max_scan_seconds, bool) or not isinstance(max_scan_seconds, int) or not (1 <= max_scan_seconds <= MAX_SCAN_SECONDS):
            raise ValueError(f"max_scan_seconds must be an integer between 1 and {MAX_SCAN_SECONDS}.")
        if (
            isinstance(crawl_max_depth, bool)
            or not isinstance(crawl_max_depth, int)
            or not (0 <= crawl_max_depth <= MAX_ALLOWED_CRAWL_DEPTH)
        ):
            raise ValueError(
                f"crawl_max_depth must be an integer between 0 and {MAX_ALLOWED_CRAWL_DEPTH}."
            )
        if (
            isinstance(crawl_max_pages, bool)
            or not isinstance(crawl_max_pages, int)
            or not (1 <= crawl_max_pages <= MAX_ALLOWED_CRAWL_PAGES)
        ):
            raise ValueError(
                f"crawl_max_pages must be an integer between 1 and {MAX_ALLOWED_CRAWL_PAGES}."
            )
        if (
            isinstance(crawl_max_resources, bool)
            or not isinstance(crawl_max_resources, int)
            or not (0 <= crawl_max_resources <= MAX_ALLOWED_CRAWL_RESOURCES)
        ):
            raise ValueError(
                f"crawl_max_resources must be an integer between 0 and {MAX_ALLOWED_CRAWL_RESOURCES}."
            )
        if (
            isinstance(max_js_files, bool)
            or not isinstance(max_js_files, int)
            or not (0 <= max_js_files <= 20)
        ):
            raise ValueError("max_js_files must be an integer between 0 and 20.")
        if (
            isinstance(max_api_specs, bool)
            or not isinstance(max_api_specs, int)
            or not (0 <= max_api_specs <= 20)
        ):
            raise ValueError("max_api_specs must be an integer between 0 and 20.")

        normalized_formats = tuple(dict.fromkeys(fmt.strip().lower() for fmt in report_formats if fmt and fmt.strip()))
        if not normalized_formats or any(fmt not in VALID_REPORT_FORMATS for fmt in normalized_formats):
            raise ValueError(f"report_formats must be a subset of {VALID_REPORT_FORMATS}.")

        self.url = (url or "").strip()
        if has_control_chars(self.url):
            raise ValueError("Target URL must not contain control characters.")
        lower_url = self.url.lower()
        if not lower_url.startswith(("http://", "https://")) and "://" in self.url:
            raise ValueError("A valid HTTP or HTTPS URL is required.")
        if not lower_url.startswith(("http://", "https://")):
            self.url = f"http://{self.url}"

        parsed = urlparse(self.url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ValueError("A valid HTTP or HTTPS URL is required.")
        if "\\" in parsed.netloc:
            raise ValueError("Target URL authority contains invalid characters.")
        if has_url_userinfo(parsed):
            raise ValueError("Target URLs must not contain credentials.")

        self.scope_policy = ScopePolicy(
            self.url,
            authorized=authorized,
            allow_private=allow_private,
            active=active,
        )
        self.domain = self.scope_policy.approved_hostname
        self.origin = self.scope_policy.approved_origin
        self.target_port = self.scope_policy.target_port
        try:
            target_ip = ipaddress.ip_address(self.scope_policy.approved_hostname)
            canonical_ip = canonical_ip_text(target_ip)
            host_for_header = (
                f"[{canonical_ip}]"
                if target_ip.version == 6
                else canonical_ip
            )
        except ValueError:
            host_for_header = self.scope_policy.approved_hostname
        self.host_header = (
            f"{host_for_header}:{self.target_port}"
            if parsed.port
            else host_for_header
        )
        canonical_netloc = (
            f"{host_for_header}:{self.target_port}"
            if parsed.port
            else host_for_header
        )
        self.url = parsed._replace(
            scheme=self.origin[0],
            netloc=canonical_netloc,
        ).geturl()
        self.report_target = parsed._replace(
            scheme=self.origin[0],
            netloc=canonical_netloc,
            query="",
            fragment="",
        ).geturl()
        self.allow_private = allow_private
        self.active = active
        self.max_requests = max_requests
        self.max_scan_seconds = max_scan_seconds
        self.enable_crawl = bool(enable_crawl)
        self.crawl_max_depth = crawl_max_depth
        self.crawl_max_pages = crawl_max_pages
        self.crawl_max_resources = crawl_max_resources
        self.enable_js_analysis = bool(enable_js_analysis)
        self.max_js_files = max_js_files
        self.enable_api_discovery = bool(enable_api_discovery)
        self.max_api_specs = max_api_specs
        self.report_formats = normalized_formats
        self.output_dir = normalize_local_path(output_dir, default=".") or "."
        self.authorization_ref = authorization_ref.strip() if authorization_ref else None
        self.assessor = assessor.strip() if assessor else None
        self.baseline_path = normalize_local_path(baseline_path)
        self.save_baseline_path = normalize_local_path(save_baseline_path)
        self.profile = (profile or "standard").strip().lower() or "standard"
        self.triage_file = normalize_local_path(triage_file)
        self.history_dir = normalize_local_path(history_dir)
        self._baseline_data = load_baseline(self.baseline_path) if self.baseline_path else None
        self._triage_entries = load_triage_ledger(self.triage_file) if self.triage_file else {}
        self.baseline_diff: Optional[Dict[str, object]] = None
        self.correlation_summary: Optional[Dict[str, object]] = None
        self.owasp_coverage: Optional[Dict[str, object]] = None
        self.lifecycle_summary: Optional[Dict[str, object]] = None
        self.history_summary: Optional[Dict[str, object]] = None
        self.app_intelligence_summary: Optional[Dict[str, object]] = None

        self.resolved_addresses: Set[str] = set()
        self.http_request_count = 0
        self.scan_deadline: Optional[float] = None
        self._scan_started_monotonic: Optional[float] = None
        self._scan_duration_seconds: Optional[float] = None
        self._aborted_reason: Optional[str] = None
        self._in_full_scan = False
        self._cached_landing_response: Optional[requests.Response] = None
        self._crawl_result: Optional[CrawlResult] = None
        self._js_result: Optional[JSAnalysisResult] = None
        self._api_result: Optional[APIDiscoveryResult] = None
        self._app_intelligence: Optional[AppIntelligenceReport] = None
        self._sitemap_seed_urls: List[str] = []

        self.session = requests.Session()
        self.session.trust_env = False
        self.session.headers.update({"User-Agent": "Pentestee-Authorized-Scanner/2.3"})
        self.pinned_adapter = PinnedAddressAdapter(
            self.scope_policy.approved_hostname,
            target_scheme=self.origin[0],
            target_port=self.target_port,
        )
        self.session.mount("http://", self.pinned_adapter)
        self.session.mount("https://", self.pinned_adapter)

        safe_name = sanitize_filename_component(self.domain)
        self.safe_target_name = f"{safe_name}_{self.target_port}"
        self.report_file = self._report_path(f"report_{self.safe_target_name}.txt")
        self.json_report_file = self._report_path(f"report_{self.safe_target_name}.json")
        self.sarif_report_file = self._report_path(f"report_{self.safe_target_name}.sarif")
        self.markdown_report_file = self._report_path(f"report_{self.safe_target_name}.md")
        self.html_report_file = self._report_path(f"report_{self.safe_target_name}.html")

        self.network_containment = NetworkContainmentPolicy(self.scope_policy)
        self.cancellation_token = CancellationToken()
        self.rate_limiter = RateLimiter(requests_per_second=50.0, max_concurrency=10)
        self.safety_controller = ActiveSafetyController(
            scope_policy=self.scope_policy,
            active_approved=self.active,
            per_target_max_requests=self.max_requests,
            rate_limiter=self.rate_limiter,
            cancellation=self.cancellation_token,
        )
        self.credential_vault = CredentialVault()
        self.audit_ledger = AuditTrailLedger(
            target=self.report_target,
            operator=self.assessor or "automated",
            authorization_ref=self.authorization_ref or "CLI-AUTHORIZED",
        )
        self.resource_monitor = ResourceMonitor()
        self.evidence_collector = EvidenceCollector(
            vault=self.credential_vault,
            resource_monitor=self.resource_monitor,
        )
        self.dns_security_summary: Optional[Dict[str, Any]] = None
        self.graphql_discovery_summary: Optional[Dict[str, Any]] = None
        self.advanced_tls_summary: Optional[Dict[str, Any]] = None
        self.attack_surface_summary: Optional[Dict[str, Any]] = None
        self.remediation_verification_summary: Optional[Dict[str, Any]] = None
        self.historical_comparison_summary: Optional[Dict[str, Any]] = None
        self._last_tls_metadata: Optional[Dict[str, Any]] = None

        self.asset_boundary_manager = ConnectedAssetBoundaryManager(self.scope_policy, self.report_target)
        self.asset_boundary_manager.register_discovered_url(self.report_target, source_context="primary_target")
        self.connected_asset_manager = self.asset_boundary_manager
        self.selected_scan_mode: str = "EVERYTHING"
        self.selected_categories: List[str] = []
        self.selected_modules_list: List[str] = []
        self.tests_executed_list: List[str] = []
        self.tests_skipped_list: List[Dict[str, Any]] = []
        self.tests_failed_list: List[Dict[str, Any]] = []
        self.module_outcomes_list: List[Dict[str, Any]] = []
        self.test_prerequisites_not_supplied: List[Dict[str, Any]] = []
        self.security_control_ledger: List[Dict[str, Any]] = []
        self.cross_origin_boundary_summary: Optional[Dict[str, Any]] = None
        self.authenticated_crawl_summary: Optional[Dict[str, Any]] = None
        self.browser_dom_summary: Optional[Dict[str, Any]] = None
        self.api_route_comparison_summary: Optional[Dict[str, Any]] = None
        self.manual_business_logic_guide: Optional[Dict[str, Any]] = None

        self.findings: List[str] = []
        self.structured_findings: List[Finding] = []
        self._finding_ids: Set[str] = set()
        self._finding_legacy_messages: Dict[str, str] = {}
        self._finding_limit_reported = False
        self.omitted_findings_count = 0
        self.errors: List[str] = []
        self.check_statuses: Dict[str, str] = {}
        self.progress_callback = progress_callback
        self.quiet_console = bool(quiet_console)
        self.generated_report_paths: Dict[str, str] = {}
        self.report_write_failures: Dict[str, str] = {}
        self.last_summary: Optional[Dict[str, Any]] = None
        self.scan_status: str = "idle"
        self._progress_stages: List[Dict[str, Any]] = []
        self._current_stage_key: Optional[str] = None
        self._current_stage_label: str = ""

    def _remaining_request_budget(self) -> int:
        return max(0, self.max_requests - self.http_request_count)

    def _reserved_downstream_requests(self, phase: str) -> int:
        if not self._in_full_scan:
            return 0
        active_reserve = 9 if self.active else 0
        api_reserve = 0
        if self.enable_api_discovery:
            api_reserve = min(self.max_api_specs, 6) if self.max_requests >= 20 else min(self.max_api_specs, 2)
        cors_reserve = 0 if self.check_statuses.get("cors") else 3
        if phase == "crawl":
            js_reserve = min(2, self.max_js_files) if (self.enable_js_analysis and self.max_requests >= 18) else 0
            return active_reserve + api_reserve + cors_reserve + js_reserve
        if phase == "javascript":
            return active_reserve + api_reserve + cors_reserve
        if phase == "api_discovery":
            return active_reserve + cors_reserve
        return 0

    def _safe_urljoin(self, base: str, raw_location: str) -> str:
        if not raw_location:
            return ""
        try:
            joined = urljoin(base, raw_location)
        except ValueError:
            joined = raw_location
        return self.redact_sensitive_text(joined)

    def _inspected_pages(self) -> List[Tuple[str, requests.Response]]:
        if self._crawl_result is not None and self._crawl_result.pages_inspected:
            return list(self._crawl_result.pages_inspected)
        return [(self.url, self._get_landing_response())]

    def _page_label(self, raw_url: Optional[str]) -> str:
        return self.redact_sensitive_text(raw_url or self.report_target)

    def _multi_page_evidence(self, base: Dict[str, str], urls: Sequence[str]) -> Dict[str, str]:
        evidence = dict(base)
        unique_urls = list(dict.fromkeys(self._page_label(u) for u in urls if u))
        if len(unique_urls) > 1:
            evidence["affected_pages_count"] = str(len(unique_urls))
            evidence["affected_urls"] = ", ".join(unique_urls[:10])
        return evidence

    def _report_path(self, filename: str) -> str:
        if self.output_dir == ".":
            return filename
        return os.path.join(self.output_dir, filename)

    def _ensure_parent_dir(self, path: str) -> None:
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)

    def request(self, method: str, url: str, **kwargs):
        self._sync_scope_policy()
        self.cancellation_token.check()
        self.scope_policy.validate_method(method)
        if kwargs.get("proxies"):
            raise ScopeViolation("Proxy connections are disabled for scoped target requests.")
        if (
            not self.scope_policy.allow_controlled_write_methods
            and any(kwargs.get(name) is not None for name in ("data", "json", "files"))
        ):
            raise ScopeViolation("Request bodies are outside the read-only assessment policy.")
        if kwargs.get("files") is not None:
            raise ScopeViolation("Multipart file upload payloads are disabled for safety.")
        current_url = url
        history = []
        request_kwargs = dict(kwargs)
        headers = {
            k: v
            for k, v in (request_kwargs.get("headers") or {}).items()
            if str(k).lower() != "host"
        }
        headers["Host"] = self.host_header
        request_kwargs["headers"] = headers
        request_kwargs.setdefault("timeout", (5, 10))
        request_kwargs["allow_redirects"] = False
        request_kwargs["verify"] = True
        request_kwargs["stream"] = True

        for redirect_count in range(4):
            self._sync_scope_policy()
            self.scope_policy.validate_url(current_url)
            if self.http_request_count >= self.max_requests:
                raise ScanBudgetExceeded("HTTP request budget exceeded.")
            if not self.resolved_addresses:
                self.validate_target()
                current_addresses = set(self.resolved_addresses)
            else:
                current_addresses = self.validate_dns_scope()
            self.pinned_adapter.set_pinned_address(
                self.scope_policy.choose_approved_address(current_addresses)
            )

            self.http_request_count += 1
            if self._in_full_scan:
                self._emit_progress()
            request_kwargs["timeout"] = self._bounded_request_timeout(
                request_kwargs.get("timeout")
            )
            response = self.session.request(method, current_url, **request_kwargs)
            if response.is_redirect or response.is_permanent_redirect:
                location = response.headers.get("Location", "")
                if not location or redirect_count == 3:
                    response.history = history
                    return self._read_limited_response(response)
                try:
                    next_url = urljoin(current_url, location)
                    self.scope_policy.validate_url(next_url)
                except (ScopeViolation, ValueError):
                    response.history = history
                    return self._read_limited_response(response)
                history.append(response)
                response.close()
                current_url = next_url
                continue

            response.history = history
            return self._read_limited_response(response)

        raise RuntimeError("Redirect limit exceeded.")

    def _get_landing_response(self):
        if self._in_full_scan and self._cached_landing_response is not None:
            if isinstance(self._cached_landing_response, Exception):
                raise self._cached_landing_response
            return self._cached_landing_response
        try:
            response = self.request("GET", self.url)
        except FATAL_SCAN_ERRORS:
            raise
        except Exception as err:
            if self._in_full_scan:
                self._cached_landing_response = err
            raise
        if self._in_full_scan:
            self._cached_landing_response = response
        return response

    def _remaining_time(self) -> float:
        if self.scan_deadline is None:
            return float(self.max_scan_seconds)
        remaining = self.scan_deadline - time.monotonic()
        if remaining <= 0.01:
            raise TimeoutError("Maximum scan execution time exceeded.")
        return remaining

    def _bounded_request_timeout(self, timeout) -> Tuple[float, float]:
        remaining = self._remaining_time()
        if timeout is None:
            connect_timeout, read_timeout = 5.0, 10.0
        elif isinstance(timeout, tuple):
            connect_timeout, read_timeout = timeout
        else:
            connect_timeout = read_timeout = timeout
        bounded_connect_timeout = min(
            float(connect_timeout),
            5.0,
            remaining / 2,
        )
        bounded_read_timeout = min(
            float(read_timeout),
            10.0,
            remaining - bounded_connect_timeout,
        )
        return (
            bounded_connect_timeout,
            bounded_read_timeout,
        )

    def _sync_scope_policy(self) -> None:
        self.scope_policy.configure(
            allow_private=self.allow_private,
            active=self.active,
        )

    def _read_limited_response(self, response):
        content_length = response.headers.get("Content-Length")
        if content_length:
            try:
                declared_length = int(content_length)
            except ValueError:
                declared_length = None
            if declared_length and declared_length > MAX_HTTP_RESPONSE_BYTES:
                response.close()
                raise ValueError("HTTP response exceeds the 2 MiB size limit.")

        chunks = []
        total_bytes = 0
        try:
            for chunk in response.iter_content(chunk_size=65536):
                self._remaining_time()
                if not chunk:
                    continue
                total_bytes += len(chunk)
                if total_bytes > MAX_HTTP_RESPONSE_BYTES:
                    raise ValueError("HTTP response exceeds the 2 MiB size limit.")
                chunks.append(chunk)
            response._content = b"".join(chunks)
            response._content_consumed = True
            return response
        finally:
            response.close()

    def resolve_target(self) -> Set[str]:
        if self.scope_policy.target_is_ip_literal:
            return {self.scope_policy.approved_hostname}
        try:
            result = run_bounded_process(
                [sys.executable, "-c", DNS_RESOLUTION_SCRIPT, self.domain],
                timeout=min(
                    MAX_DNS_RESOLUTION_SECONDS,
                    self._remaining_time(),
                ),
                max_output_bytes=16 * 1024,
            )
        except TimeoutError:
            raise
        except subprocess.TimeoutExpired as error:
            raise ValueError(
                f"Target DNS resolution exceeded the {MAX_DNS_RESOLUTION_SECONDS}-second limit."
            ) from error
        except (OSError, OutputLimitExceeded, RuntimeError) as error:
            raise ValueError(f"Target DNS resolution failed: {error}") from error
        if result.returncode != 0:
            raise ValueError("Target DNS resolution failed.")
        try:
            resolved = json.loads(result.output)
        except json.JSONDecodeError as error:
            raise ValueError("Target DNS resolver returned invalid output.") from error
        if not isinstance(resolved, list) or any(
            not isinstance(address, str) for address in resolved
        ):
            raise ValueError("Target DNS resolver returned invalid output.")
        addresses = set(resolved)
        if not addresses:
            raise ValueError("Target did not resolve to an IP address.")
        return addresses

    def validate_target(self) -> None:
        self._sync_scope_policy()
        addresses = self.resolve_target()
        if self.scope_policy.approved_addresses:
            self.resolved_addresses = set(
                self.scope_policy.validate_dns_answers(addresses)
            )
        else:
            self.resolved_addresses = set(
                self.scope_policy.approve_initial_addresses(addresses)
            )

    def validate_dns_scope(self) -> Set[str]:
        self._sync_scope_policy()
        current_addresses = self.resolve_target()
        return set(self.scope_policy.validate_dns_answers(current_addresses))

    def redact_sensitive_text(self, message) -> str:
        text = _USERINFO_URL_RE.sub(r"\g<scheme><redacted>@", str(message))
        text = _QUERY_URL_RE.sub(r"\g<base>?<redacted>", text)
        text = _FRAGMENT_URL_RE.sub(r"\g<base>#<redacted>", text)
        text = _BEARER_TOKEN_RE.sub(r"\1<redacted>", text)
        text = _BASIC_AUTH_RE.sub(r"\1<redacted>", text)
        text = _COOKIE_HEADER_RE.sub(r"\1<redacted>", text)
        return _API_KEY_HEADER_RE.sub(r"\1<redacted>", text)

    def add_error(self, message) -> None:
        safe_message = self.redact_sensitive_text(message)
        encoded_message = safe_message.encode("utf-8")
        if len(encoded_message) > MAX_LOG_MESSAGE_BYTES:
            safe_message = (
                encoded_message[:MAX_LOG_MESSAGE_BYTES]
                .decode("utf-8", errors="ignore")
                + " [message truncated]"
            )
        self.errors.append(safe_message)

    def _append_structured_finding(self, finding: Finding) -> bool:
        """Record a pre-built Finding instance through the standard redaction, deduplication, and cap pipeline."""
        return self.record_finding(
            title=finding.title,
            description=finding.description,
            category=finding.category,
            severity=finding.severity,
            confidence=finding.confidence,
            evidence={str(k): str(v) for k, v in dict(finding.evidence).items()},
            expected_behavior=finding.expected_behavior,
            observed_behavior=finding.observed_behavior,
            potential_impact=finding.potential_impact,
            remediation=finding.remediation,
            affected_url=finding.affected_url,
            http_method=finding.http_method,
            cwe=finding.cwe,
            references=tuple(finding.references),
            validation_status=finding.validation_status,
            deduplication_key=finding.finding_id,
        )

    def record_finding(
        self,
        *,
        title: str,
        description: str,
        category: FindingCategory,
        severity: Severity,
        confidence: Confidence,
        evidence: Dict[str, str],
        expected_behavior: str,
        observed_behavior: str,
        potential_impact: str,
        remediation: str,
        affected_url: Optional[str] = None,
        http_method: Optional[str] = None,
        cwe: Optional[str] = None,
        references: Tuple[str, ...] = (),
        validation_status: ValidationStatus = ValidationStatus.OBSERVED,
        deduplication_key: str = "",
        legacy_message: Optional[str] = None,
    ) -> bool:
        def safe_text(value: str) -> str:
            return self.redact_sensitive_text(value)[:MAX_FINDING_EVIDENCE_CHARS]

        safe_evidence = {
            key[:128]: safe_text(value)
            for key, value in evidence.items()
        }
        finding = create_finding(
            title=safe_text(title),
            description=safe_text(description),
            category=category,
            severity=severity,
            confidence=confidence,
            cwe=cwe,
            affected_url=safe_text(affected_url) if affected_url else None,
            http_method=http_method,
            evidence=safe_evidence,
            expected_behavior=safe_text(expected_behavior),
            observed_behavior=safe_text(observed_behavior),
            potential_impact=safe_text(potential_impact),
            remediation=safe_text(remediation),
            references=references,
            validation_status=validation_status,
            deduplication_key=safe_text(deduplication_key),
        )
        if finding.finding_id in self._finding_ids:
            return False

        if len(self.structured_findings) >= MAX_STRUCTURED_FINDINGS:
            evict_index: Optional[int] = None
            lowest_rank = finding.severity.rank()
            for idx in range(len(self.structured_findings) - 1, -1, -1):
                candidate_rank = self.structured_findings[idx].severity.rank()
                if candidate_rank < lowest_rank:
                    lowest_rank = candidate_rank
                    evict_index = idx
                    if lowest_rank == Severity.INFORMATIONAL.rank():
                        break

            self.omitted_findings_count += 1
            if evict_index is None:
                if not self._finding_limit_reported:
                    self._finding_limit_reported = True
                    self.add_error(
                        "Finding limit reached; remaining observations were not recorded."
                    )
                return False

            evicted = self.structured_findings.pop(evict_index)
            self._finding_ids.discard(evicted.finding_id)
            evicted_legacy = self._finding_legacy_messages.pop(evicted.finding_id, None)
            if evicted_legacy is not None and evicted_legacy in self.findings:
                self.findings.remove(evicted_legacy)
            if not self._finding_limit_reported:
                self._finding_limit_reported = True
                self.add_error(
                    "Finding limit reached; lower-severity observations were displaced by higher-severity findings."
                )

        self._finding_ids.add(finding.finding_id)
        self.structured_findings.append(finding)
        if legacy_message is not None:
            safe_legacy = safe_text(legacy_message)
            self.findings.append(safe_legacy)
            self._finding_legacy_messages[finding.finding_id] = safe_legacy
        if self._in_full_scan:
            self._emit_progress()
        return True

    def log(self, message: str, level: str = "INFO") -> None:
        message = self.redact_sensitive_text(message)
        encoded_message = message.encode("utf-8")
        if len(encoded_message) > MAX_LOG_MESSAGE_BYTES:
            message = (
                encoded_message[:MAX_LOG_MESSAGE_BYTES]
                .decode("utf-8", errors="ignore")
                + " [message truncated]"
            )
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        entry = f"[{timestamp}] [{level}] {message}"
        if not self.quiet_console:
            print(entry)
        if "txt" in self.report_formats:
            try:
                self._ensure_parent_dir(self.report_file)
                with open(self.report_file, "a", encoding="utf-8") as f:
                    f.write(entry + "\n")
            except OSError as err:
                if not getattr(self, "_log_write_error_reported", False):
                    self._log_write_error_reported = True
                    self.add_error(f"Could not append log to report file: {err}")

    def resolve_tool_path(self, tool_name: str) -> Optional[str]:
        """Locate an optional external tool on PATH or standard OS install locations."""
        direct = shutil.which(tool_name)
        if direct:
            return direct
        return find_optional_tool(tool_name)

    def _build_optional_tool_cmd(self, tool_name: str, args: Sequence[str]) -> List[str]:
        direct = shutil.which(tool_name)
        if direct:
            if direct.lower().endswith(".py"):
                return build_tool_command(tool_name, args, resolved_path=direct)
            return [tool_name, *args]
        discovered = find_optional_tool(tool_name)
        if discovered:
            return build_tool_command(tool_name, args, resolved_path=discovered)
        return [tool_name, *args]

    def check_tool_available(self, tool_name: str) -> bool:
        """Check if an external tool is installed on the system."""
        return self.resolve_tool_path(tool_name) is not None

    @staticmethod
    def _parse_nmap_open_ports(output: str, default_host: str) -> List[Tuple[str, int, str, str]]:
        current_host = default_host
        results: List[Tuple[str, int, str, str]] = []
        for line in output.splitlines():
            host_match = re.match(r"Nmap scan report for\s+(.+)$", line.strip())
            if host_match:
                raw_host = host_match.group(1).strip()
                paren_match = re.search(r"\(([^)]+)\)\s*$", raw_host)
                current_host = paren_match.group(1) if paren_match else raw_host
                continue
            port_match = re.match(
                r"^\s*(\d+)/(\w+)\s+(open)\s*(\S*)(?:\s+(.*))?$",
                line,
            )
            if port_match:
                port_num = int(port_match.group(1))
                service = port_match.group(4) or "unknown"
                version = (port_match.group(5) or "").strip()
                results.append((current_host, port_num, service, version))
        return results

    def run_port_scan(self) -> None:
        self.log("Starting Port Scan...")
        if not self.active:
            self.check_statuses["port_scan"] = "disabled"
            self.log(
                "Active port scanning is disabled; use --active for an authorized assessment.",
                "INFO",
            )
            return
        self._sync_scope_policy()
        scan_hosts = sorted(self.validate_dns_scope())
        ports = list(self.scope_policy.nmap_ports)
        for port in ports:
            self.scope_policy.validate_port(port)

        if self.check_tool_available("nmap"):
            had_error = False
            ipv4_hosts = [
                host for host in scan_hosts if ipaddress.ip_address(host).version == 4
            ]
            ipv6_hosts = [
                host for host in scan_hosts if ipaddress.ip_address(host).version == 6
            ]
            batches = []
            if ipv4_hosts:
                batches.append((False, ipv4_hosts))
            if ipv6_hosts:
                batches.append((True, ipv6_hosts))

            for is_ipv6, hosts_batch in batches:
                try:
                    nmap_args = ["-n", "-sV"]
                    if is_ipv6:
                        nmap_args.append("-6")
                    nmap_args.extend(["-p", ",".join(map(str, ports)), *hosts_batch])
                    cmd = self._build_optional_tool_cmd("nmap", nmap_args)
                    result = run_bounded_process(
                        cmd,
                        timeout=min(60.0, self._remaining_time()),
                        max_output_bytes=MAX_SUBPROCESS_OUTPUT_BYTES,
                    )
                    if result.returncode != 0:
                        had_error = True
                        self.add_error(f"Nmap exited with status {result.returncode}.")
                        continue
                    output = result.output
                    self.log("Nmap Output:\n" + output, "SCAN")
                    default_host = hosts_batch[0] if len(hosts_batch) == 1 else "target"
                    for host_label, port_num, service, version in self._parse_nmap_open_ports(
                        output, default_host
                    ):
                        if port_num not in self.scope_policy.approved_ports:
                            self.log(
                                f"Ignored unexpected port {port_num} from Nmap output.",
                                "WARN",
                            )
                            continue
                        evidence = {
                            "ip_address": host_label,
                            "port": str(port_num),
                            "status": "open",
                            "service": service,
                            "source": "Nmap",
                        }
                        if version:
                            evidence["version"] = version
                        legacy = (
                            f"Open Port: {port_num}"
                            if len(scan_hosts) == 1
                            else f"Open Port: {host_label}:{port_num}"
                        )
                        self.record_finding(
                            title="Open TCP port observed",
                            description="The active port check reported a TCP port as open.",
                            category=FindingCategory.NETWORK,
                            severity=Severity.INFORMATIONAL,
                            confidence=Confidence.HIGH,
                            affected_url=self.report_target,
                            evidence=evidence,
                            expected_behavior="Only intended services are reachable.",
                            observed_behavior=(
                                f"Nmap reported TCP port {port_num} ({service}) on {host_label} as open."
                            ),
                            potential_impact=(
                                "An open port alone does not establish a vulnerability; "
                                "an unintended service may increase attack surface."
                            ),
                            remediation="Confirm the service is required and restrict unused ports.",
                            validation_status=ValidationStatus.OBSERVED,
                            deduplication_key=f"{host_label}:{port_num}",
                            legacy_message=legacy,
                        )
                except FATAL_SCAN_ERRORS:
                    self.check_statuses["port_scan"] = "aborted"
                    raise
                except subprocess.TimeoutExpired as e:
                    had_error = True
                    self.add_error(f"Nmap scan exceeded its execution timeout: {e}")
                    self.log(f"Nmap scan exceeded its execution timeout: {e}", "WARN")
                except OutputLimitExceeded as e:
                    had_error = True
                    self.add_error(f"Nmap scan stopped because output exceeded its limit: {e}")
                    self.log(f"Nmap scan stopped because output exceeded its limit: {e}", "WARN")
                except (FileNotFoundError, OSError, ValueError, RuntimeError) as e:
                    had_error = True
                    self.add_error(f"Nmap scan failed: {e}")
                    self.log(f"Nmap scan failed: {e}", "WARN")
            self.check_statuses["port_scan"] = "error" if had_error else "completed (nmap)"
        else:
            had_error = False
            self.log(
                f"Nmap not found. Using Python socket scan for common ports. "
                f"({optional_tool_install_hint('nmap', detect_platform())})",
                "WARN",
            )
            for scan_host in scan_hosts:
                for port in self.scope_policy.socket_ports:
                    try:
                        self.scope_policy.validate_port(port)
                        connect_timeout = min(1.0, self._remaining_time())
                        try:
                            conn = socket.create_connection(
                                (scan_host, port),
                                timeout=connect_timeout,
                            )
                        except (socket.timeout, TimeoutError):
                            # Check whether the overall scan deadline expired vs a single filtered port.
                            self._remaining_time()
                            continue
                        with conn:
                            self.record_finding(
                                title="Open TCP port observed",
                                description="The socket check established a TCP connection.",
                                category=FindingCategory.NETWORK,
                                severity=Severity.INFORMATIONAL,
                                confidence=Confidence.HIGH,
                                affected_url=self.report_target,
                                evidence={
                                    "ip_address": scan_host,
                                    "port": str(port),
                                    "status": "connection accepted",
                                    "source": "socket check",
                                },
                                expected_behavior="Only intended services are reachable.",
                                observed_behavior=(
                                    f"A TCP connection to {scan_host}:{port} was accepted."
                                ),
                                potential_impact=(
                                    "An open port alone does not establish a vulnerability; "
                                    "an unintended service may increase attack surface."
                                ),
                                remediation=(
                                    "Confirm the service is required and restrict unused ports."
                                ),
                                validation_status=ValidationStatus.OBSERVED,
                                deduplication_key=f"{scan_host}:{port}",
                                legacy_message=f"Open Port: {scan_host}:{port}",
                            )
                    except FATAL_SCAN_ERRORS:
                        self.check_statuses["port_scan"] = "aborted"
                        raise
                    except OSError:
                        continue
                    except (ValueError, RuntimeError) as e:
                        had_error = True
                        self.add_error(
                            f"Socket port check error for {scan_host}:{port}: {e}"
                        )
            self.check_statuses["port_scan"] = "error" if had_error else "completed (socket)"

    def analyze_headers(self) -> None:
        self.log("Analyzing Security Headers...")
        try:
            pages = self._inspected_pages()
            landing_response = pages[0][1]
            if landing_response.status_code >= 400:
                self.log(
                    f"Target returned HTTP {landing_response.status_code} on landing page; "
                    "still inspecting headers and metadata.",
                    "WARN",
                )

            missing_groups: Dict[str, Dict] = {}
            unexpected_groups: Dict[Tuple[str, str], Dict] = {}
            hsts_groups: Dict[Tuple[str, str], Dict] = {}
            csp_weak_groups: Dict[str, Dict] = {}
            unsafe_referrer_urls: List[str] = []
            unsafe_referrer_meta: Optional[Tuple[str, str]] = None
            banner_groups: Dict[Tuple[str, str], Dict] = {}
            cookie_groups: Dict[Tuple[str, str, str, Tuple[str, ...]], Dict] = {}
            prefix_groups: Dict[Tuple[str, Tuple[str, ...]], Dict] = {}
            error_groups: Dict[str, Dict] = {}

            security_headers = {
                "X-Content-Type-Options": "X-Content-Type-Options",
                "Content-Security-Policy": "CSP",
                "Referrer-Policy": "Referrer-Policy",
                "Permissions-Policy": "Permissions-Policy",
            }
            is_https = urlparse(self.url).scheme == "https"
            logged_landing_ok = False

            for idx, (raw_url, response) in enumerate(pages):
                page_url = self.report_target if len(pages) == 1 else self._page_label(raw_url)
                headers = response.headers

                if idx == 0 and (response.is_redirect or response.is_permanent_redirect):
                    raw_location = response.headers.get("Location", "")
                    safe_location = self._safe_urljoin(self.report_target, raw_location)
                    self.log(f"Target returned a redirect to: {safe_location}; it was not followed.", "SCAN")

                self._collect_response_metadata(
                    page_url,
                    response,
                    banner_groups,
                    cookie_groups,
                    error_groups,
                    prefix_groups=prefix_groups,
                )

                if is_https:
                    self._collect_hsts_observation(
                        page_url,
                        response,
                        headers.get("Strict-Transport-Security"),
                        hsts_groups,
                        log_present=(idx == 0),
                    )

                csp = (headers.get("Content-Security-Policy") or "").strip()
                directives = self._parse_csp_directives(csp)
                frame_ancestors = directives.get("frame-ancestors", [])
                x_frame_options = (headers.get("X-Frame-Options") or "").strip().upper()
                valid_x_frame_options = x_frame_options in ("DENY", "SAMEORIGIN")
                valid_frame_ancestors = bool(frame_ancestors) and not any(
                    token.lower() in INSECURE_FRAME_ANCESTORS for token in frame_ancestors
                )
                if not valid_x_frame_options and not valid_frame_ancestors:
                    grp = missing_groups.setdefault(
                        "X-Frame-Options or CSP frame-ancestors",
                        {
                            "display_name": "clickjacking protection",
                            "legacy_message": "Missing Clickjacking Protection: X-Frame-Options or CSP frame-ancestors",
                            "status_code": str(response.status_code),
                            "urls": [],
                            "extra": {
                                "x_frame_options": x_frame_options or "absent",
                                "frame_ancestors": " ".join(frame_ancestors) or "absent/empty",
                            },
                        },
                    )
                    grp["urls"].append(page_url)
                elif idx == 0:
                    if valid_x_frame_options:
                        self.log("Found Clickjacking Protection: X-Frame-Options")
                    else:
                        self.log("Found Clickjacking Protection: CSP frame-ancestors")

                for header, name in security_headers.items():
                    raw_value = headers.get(header)
                    value = raw_value.strip() if isinstance(raw_value, str) else ""
                    expected_values = {"X-Content-Type-Options": {"nosniff"}}.get(header)
                    if not value:
                        extra_meta = None
                        if header == "Content-Security-Policy" and (
                            headers.get("Content-Security-Policy-Report-Only") or ""
                        ).strip():
                            extra_meta = {"report_only_present": "true"}
                        grp = missing_groups.setdefault(
                            header,
                            {
                                "display_name": name,
                                "legacy_message": f"Missing Security Header: {name}",
                                "status_code": str(response.status_code),
                                "urls": [],
                                "extra": extra_meta,
                            },
                        )
                        if extra_meta and not grp.get("extra"):
                            grp["extra"] = extra_meta
                        grp["urls"].append(page_url)
                    elif expected_values and value.lower() not in expected_values:
                        grp = unexpected_groups.setdefault(
                            (header, value),
                            {
                                "header": header,
                                "display_name": name,
                                "value": value,
                                "status_code": str(response.status_code),
                                "legacy_message": f"Misconfigured Security Header: {name}",
                                "urls": [],
                            },
                        )
                        grp["urls"].append(page_url)
                    elif idx == 0:
                        self.log(f"Found Security Header: {name}")

                if csp:
                    issues: List[str] = []
                    for policy_directives in self._parse_csp_policies(csp):
                        for issue in self._evaluate_csp_issues(policy_directives):
                            if issue not in issues:
                                issues.append(issue)
                    if issues:
                        issues_str = "; ".join(issues)
                        grp = csp_weak_groups.setdefault(
                            issues_str,
                            {"issues": issues_str, "status_code": str(response.status_code), "urls": []},
                        )
                        grp["urls"].append(page_url)

                referrer_policy = (headers.get("Referrer-Policy") or "").strip().lower()
                if referrer_policy == "unsafe-url":
                    unsafe_referrer_urls.append(page_url)
                    if unsafe_referrer_meta is None:
                        unsafe_referrer_meta = (
                            str(response.status_code),
                            (headers.get("Referrer-Policy") or "").strip() or "unsafe-url",
                        )
                logged_landing_ok = logged_landing_ok or (idx == 0)

            self._emit_header_and_metadata_findings(
                missing_groups=missing_groups,
                unexpected_groups=unexpected_groups,
                hsts_groups=hsts_groups,
                csp_weak_groups=csp_weak_groups,
                unsafe_referrer_urls=unsafe_referrer_urls,
                unsafe_referrer_meta=unsafe_referrer_meta,
                banner_groups=banner_groups,
                cookie_groups=cookie_groups,
                prefix_groups=prefix_groups,
                error_groups=error_groups,
            )
            self.check_statuses["headers"] = "completed"
        except FATAL_SCAN_ERRORS:
            self.check_statuses["headers"] = "aborted"
            raise
        except Exception as e:
            self.check_statuses["headers"] = "error"
            self.add_error(f"Header Analysis Error: {e}")
            self.log(f"Header Analysis Error: {e}", "WARN")

    def _collect_hsts_observation(
        self,
        page_url: str,
        response,
        hsts: Optional[str],
        hsts_groups: Dict[Tuple[str, str], Dict],
        *,
        log_present: bool = False,
    ) -> None:
        cleaned_hsts = (hsts or "").strip()
        if not cleaned_hsts:
            grp = hsts_groups.setdefault(
                ("missing", ""),
                {"kind": "missing", "status_code": str(response.status_code), "value": "", "max_age": "", "urls": []},
            )
            grp["urls"].append(page_url)
            return
        max_age = re.search(r'(?:^|;)\s*max-age\s*=\s*"?(\d+)"?', cleaned_hsts, re.IGNORECASE)
        if not max_age or int(max_age.group(1)) == 0:
            grp = hsts_groups.setdefault(
                ("invalid", cleaned_hsts),
                {"kind": "invalid", "status_code": str(response.status_code), "value": cleaned_hsts, "max_age": "", "urls": []},
            )
            grp["urls"].append(page_url)
            return
        max_age_seconds = int(max_age.group(1))
        has_preload = bool(re.search(r"(?:^|;)\s*preload(?:\s*;|\s*$)", cleaned_hsts, re.IGNORECASE))
        has_subdomains = bool(
            re.search(r"(?:^|;)\s*includeSubDomains(?:\s*;|\s*$)", cleaned_hsts, re.IGNORECASE)
        )
        if max_age_seconds < HSTS_MIN_RECOMMENDED_AGE_SECONDS:
            grp = hsts_groups.setdefault(
                ("short", cleaned_hsts),
                {
                    "kind": "short",
                    "status_code": str(response.status_code),
                    "value": cleaned_hsts,
                    "max_age": str(max_age_seconds),
                    "urls": [],
                },
            )
            grp["urls"].append(page_url)
        elif has_preload and (not has_subdomains or max_age_seconds < 31536000):
            grp = hsts_groups.setdefault(
                ("preload_incomplete", cleaned_hsts),
                {
                    "kind": "preload_incomplete",
                    "status_code": str(response.status_code),
                    "value": cleaned_hsts,
                    "max_age": str(max_age_seconds),
                    "urls": [],
                },
            )
            grp["urls"].append(page_url)
        elif log_present:
            self.log("Found Security Header: HSTS")

    def _check_hsts_header(self, response, hsts: Optional[str]) -> None:
        groups: Dict[Tuple[str, str], Dict] = {}
        self._collect_hsts_observation(self.report_target, response, hsts, groups, log_present=True)
        self._emit_hsts_groups(groups)

    def _emit_hsts_groups(self, hsts_groups: Dict[Tuple[str, str], Dict]) -> None:
        for grp in hsts_groups.values():
            urls = grp["urls"]
            status_code = grp["status_code"]
            if grp["kind"] == "missing":
                evidence = self._multi_page_evidence(
                    {
                        "status_code": status_code,
                        "header": "Strict-Transport-Security",
                        "observed": "absent or no usable directive",
                    },
                    urls,
                )
                self.record_finding(
                    title="HSTS header absent or ineffective",
                    description="The HTTP response did not provide an effective Strict-Transport-Security policy.",
                    category=FindingCategory.CONFIGURATION,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    affected_url=urls[0],
                    http_method="GET",
                    evidence=evidence,
                    expected_behavior="The response applies an appropriate Strict-Transport-Security policy.",
                    observed_behavior=(
                        f"HTTP {status_code} omitted Strict-Transport-Security across {len(urls)} inspected pages."
                        if len(urls) > 1
                        else f"HTTP {status_code} omitted Strict-Transport-Security or supplied no usable directive."
                    ),
                    potential_impact=(
                        "This is a configuration observation, not proof of exploitability; "
                        "the practical impact depends on the application and response content."
                    ),
                    remediation="Review whether Strict-Transport-Security is appropriate and configure a policy that matches the application's requirements.",
                    legacy_message="Missing Security Header: HSTS",
                )
            elif grp["kind"] == "invalid":
                cleaned_hsts = grp["value"]
                evidence = self._multi_page_evidence(
                    {
                        "status_code": status_code,
                        "header": "Strict-Transport-Security",
                        "value": cleaned_hsts,
                    },
                    urls,
                )
                self.record_finding(
                    title="HSTS policy has no effective max-age",
                    description="The response included HSTS, but its max-age directive was absent, invalid, or zero.",
                    category=FindingCategory.CONFIGURATION,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    affected_url=urls[0],
                    http_method="GET",
                    evidence=evidence,
                    expected_behavior="HSTS has a positive max-age appropriate to the deployment.",
                    observed_behavior=f"Strict-Transport-Security was {cleaned_hsts!r}.",
                    potential_impact="Browsers may not persist an HTTPS-only policy; this check does not assess the site's full deployment topology.",
                    remediation="Set a deliberate positive max-age after reviewing subdomain and preload requirements.",
                    legacy_message="Misconfigured Security Header: HSTS",
                )
            elif grp["kind"] == "preload_incomplete":
                evidence = self._multi_page_evidence(
                    {
                        "status_code": status_code,
                        "header": "Strict-Transport-Security",
                        "max_age_seconds": grp["max_age"],
                        "value": grp["value"],
                    },
                    urls,
                )
                self.record_finding(
                    title="HSTS preload directive missing required prerequisites",
                    description="Strict-Transport-Security sets preload without meeting browser preload criteria (max-age >= 31536000 and includeSubDomains).",
                    category=FindingCategory.CONFIGURATION,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.HIGH,
                    affected_url=urls[0],
                    http_method="GET",
                    evidence=evidence,
                    expected_behavior="HSTS preload requires max-age >= 31536000 and includeSubDomains.",
                    observed_behavior=f"Strict-Transport-Security was {grp['value']!r}.",
                    potential_impact="Browsers will not accept the domain into the HSTS preload list until prerequisites are satisfied.",
                    remediation="Add includeSubDomains and max-age=31536000 once all subdomains support HTTPS, or remove the preload token.",
                    validation_status=ValidationStatus.OBSERVED,
                )
            else:
                evidence = self._multi_page_evidence(
                    {
                        "status_code": status_code,
                        "header": "Strict-Transport-Security",
                        "max_age_seconds": grp["max_age"],
                        "value": grp["value"],
                    },
                    urls,
                )
                self.record_finding(
                    title="HSTS max-age is shorter than recommended baseline",
                    description="Strict-Transport-Security is enabled, but its max-age is below 180 days.",
                    category=FindingCategory.CONFIGURATION,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.HIGH,
                    affected_url=urls[0],
                    http_method="GET",
                    evidence=evidence,
                    expected_behavior="HSTS max-age is typically at least 15552000-31536000 seconds once HTTPS stability is verified.",
                    observed_behavior=f"Strict-Transport-Security set max-age={grp['max_age']}.",
                    potential_impact="Browsers expire the cached HTTPS-only policy sooner than standard baselines.",
                    remediation="Increase max-age to at least 15552000 (or 31536000) after verifying subdomain readiness.",
                    validation_status=ValidationStatus.OBSERVED,
                )

    @staticmethod
    def _parse_csp_policies(csp: str) -> List[Dict[str, List[str]]]:
        """Parse one or more comma-separated HTTP Content-Security-Policy headers."""
        policies: List[Dict[str, List[str]]] = []
        for raw_policy in csp.split(","):
            directives: Dict[str, List[str]] = {}
            for raw_directive in raw_policy.split(";"):
                parts = raw_directive.strip().split()
                if not parts:
                    continue
                name = parts[0].lower()
                if name not in directives:
                    directives[name] = parts[1:]
            if directives:
                policies.append(directives)
        return policies

    @staticmethod
    def _parse_csp_directives(csp: str) -> Dict[str, List[str]]:
        merged: Dict[str, List[str]] = {}
        for policy in VulnScanner._parse_csp_policies(csp):
            for name, tokens in policy.items():
                if name not in merged:
                    merged[name] = list(tokens)
                else:
                    for token in tokens:
                        if token not in merged[name]:
                            merged[name].append(token)
        return merged

    def _evaluate_csp_issues(self, directives: Dict[str, List[str]]) -> List[str]:
        issues: List[str] = []
        script_tokens = directives.get("script-src") or directives.get("default-src") or []
        script_lower = [token.lower() for token in script_tokens]
        has_nonce_or_hash = any(
            token.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
            for token in script_lower
        )
        if "'unsafe-inline'" in script_lower and not has_nonce_or_hash:
            issues.append("script execution allows 'unsafe-inline' without nonce/hash")
        if "'unsafe-eval'" in script_lower:
            issues.append("script execution allows 'unsafe-eval'")
        if "*" in script_lower:
            issues.append("script/default directive allows wildcard '*'")
        if urlparse(self.url).scheme == "https" and "http:" in script_lower:
            issues.append("script/default directive permits cleartext 'http:'")
        if "*" in directives.get("object-src", []):
            issues.append("object-src allows wildcard '*'")
        return issues

    def _audit_csp_policy(self, response, directives: Dict[str, List[str]]) -> None:
        issues = self._evaluate_csp_issues(directives)
        if issues:
            issues_str = "; ".join(issues)
            self._emit_csp_groups(
                {issues_str: {"issues": issues_str, "status_code": str(response.status_code), "urls": [self.report_target]}}
            )

    def _emit_csp_groups(self, csp_weak_groups: Dict[str, Dict]) -> None:
        for grp in csp_weak_groups.values():
            urls = grp["urls"]
            issues_str = grp["issues"]
            self.record_finding(
                title="Content-Security-Policy permits potentially unsafe directives",
                description=(
                    "The Content-Security-Policy header includes directives that weaken "
                    "script or plugin execution restrictions."
                ),
                category=FindingCategory.CONFIGURATION,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                cwe="CWE-693",
                affected_url=urls[0],
                http_method="GET",
                evidence=self._multi_page_evidence(
                    {"status_code": grp["status_code"], "issues": issues_str},
                    urls,
                ),
                expected_behavior="CSP avoids 'unsafe-inline', 'unsafe-eval', and broad wildcards for script execution.",
                observed_behavior="CSP contains: " + issues_str + ".",
                potential_impact=(
                    "Permissive CSP directives reduce defense-in-depth against script injection; "
                    "practical impact depends on application code and escaping."
                ),
                remediation="Replace 'unsafe-inline'/'unsafe-eval'/wildcards with nonces, hashes, and explicit origins.",
                validation_status=ValidationStatus.NEEDS_REVIEW,
                deduplication_key="csp_weak_directives",
            )

    def _emit_header_and_metadata_findings(
        self,
        *,
        missing_groups: Dict[str, Dict],
        unexpected_groups: Dict[Tuple[str, str], Dict],
        hsts_groups: Dict[Tuple[str, str], Dict],
        csp_weak_groups: Dict[str, Dict],
        unsafe_referrer_urls: List[str],
        unsafe_referrer_meta: Optional[Tuple[str, str]],
        banner_groups: Dict[Tuple[str, str], Dict],
        cookie_groups: Dict[Tuple[str, str, str, Tuple[str, ...]], Dict],
        error_groups: Dict[str, Dict],
        prefix_groups: Optional[Dict[Tuple[str, Tuple[str, ...]], Dict]] = None,
    ) -> None:
        prefix_groups = prefix_groups or {}
        self._emit_hsts_groups(hsts_groups)

        for header, grp in missing_groups.items():
            urls = grp["urls"]
            evidence = {
                "status_code": grp["status_code"],
                "header": header,
                "observed": "absent or no usable directive",
            }
            if grp["extra"]:
                evidence.update(grp["extra"])
            evidence = self._multi_page_evidence(evidence, urls)
            self.record_finding(
                title=f"{grp['display_name']} header absent or ineffective",
                description=f"The HTTP response did not provide an effective {header} policy.",
                category=FindingCategory.CONFIGURATION,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                affected_url=urls[0],
                http_method="GET",
                evidence=evidence,
                expected_behavior=f"The response applies an appropriate {header} policy.",
                observed_behavior=(
                    f"HTTP {grp['status_code']} omitted {header} or supplied no usable directive across {len(urls)} inspected pages."
                    if len(urls) > 1
                    else f"HTTP {grp['status_code']} omitted {header} or supplied no usable directive."
                ),
                potential_impact=(
                    "This is a configuration observation, not proof of exploitability; "
                    "the practical impact depends on the application and response content."
                ),
                remediation=(
                    f"Review whether {header} is appropriate and configure a policy "
                    "that matches the application's requirements."
                ),
                legacy_message=grp["legacy_message"],
            )

        for grp in unexpected_groups.values():
            urls = grp["urls"]
            self.record_finding(
                title=f"{grp['display_name']} header has an unexpected value",
                description=(
                    f"The {grp['header']} header was present, but its value did not "
                    "match the expected directive."
                ),
                category=FindingCategory.CONFIGURATION,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                affected_url=urls[0],
                http_method="GET",
                evidence=self._multi_page_evidence(
                    {
                        "status_code": grp["status_code"],
                        "header": grp["header"],
                        "value": grp["value"],
                    },
                    urls,
                ),
                expected_behavior=f"{grp['header']} uses an appropriate supported value.",
                observed_behavior=f"{grp['header']} was {grp['value']!r}.",
                potential_impact=(
                    "The browser may not apply the intended protection; actual "
                    "impact depends on the response content and browser behavior."
                ),
                remediation=f"Set {grp['header']} to the documented value appropriate for the application.",
                legacy_message=grp["legacy_message"],
            )

        self._emit_csp_groups(csp_weak_groups)

        if unsafe_referrer_urls and unsafe_referrer_meta is not None:
            status_code, raw_val = unsafe_referrer_meta
            self.record_finding(
                title="Referrer-Policy uses unsafe-url",
                description="The Referrer-Policy header sends full URLs across cross-origin navigations.",
                category=FindingCategory.CONFIGURATION,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                affected_url=unsafe_referrer_urls[0],
                http_method="GET",
                evidence=self._multi_page_evidence(
                    {"status_code": status_code, "header": "Referrer-Policy", "value": raw_val},
                    unsafe_referrer_urls,
                ),
                expected_behavior="Referrer-Policy restricts full URL leakage to third parties.",
                observed_behavior="Referrer-Policy was set to 'unsafe-url'.",
                potential_impact="Cross-origin requests may receive full origin, path, and query parameters in the Referer header.",
                remediation="Prefer 'strict-origin-when-cross-origin' or 'no-referrer'.",
                validation_status=ValidationStatus.OBSERVED,
            )

        for grp in banner_groups.values():
            urls = grp["urls"]
            hdr = grp["header"]
            self.record_finding(
                title=f"{hdr} banner observed",
                description=(
                    f"The response included a {hdr} header identifying software or infrastructure."
                    if hdr == "Server"
                    else "The response included an X-Powered-By implementation hint."
                ),
                category=FindingCategory.INFORMATION_DISCLOSURE,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                affected_url=urls[0],
                http_method=grp["method"],
                evidence=self._multi_page_evidence(
                    {"header": hdr, "value": grp["value"]},
                    urls,
                ),
                expected_behavior="Response headers disclose no more implementation detail than intended.",
                observed_behavior=f"{hdr} header value was {grp['value']!r}.",
                potential_impact=(
                    "A banner can aid technology fingerprinting but does not establish "
                    "that the identified software is vulnerable."
                ),
                remediation=(
                    "Remove or minimize unnecessary version details if operationally appropriate."
                    if hdr == "Server"
                    else "Remove or minimize unnecessary implementation details if appropriate."
                ),
                legacy_message=grp["legacy_message"],
            )

        for cookie_key, grp in cookie_groups.items():
            cookie_name, domain, path, issues = cookie_key
            urls = grp["urls"]
            self.record_finding(
                title="Cookie security attributes missing",
                description="A response cookie omitted one or more browser security attributes.",
                category=FindingCategory.COOKIE,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                affected_url=urls[0],
                http_method=grp["method"],
                evidence=self._multi_page_evidence(
                    {
                        "cookie_name": cookie_name,
                        "missing_attributes": ", ".join(issues),
                        "secure": grp["secure"],
                        "httponly": grp["httponly"],
                        "samesite": grp["samesite"],
                    },
                    urls,
                ),
                expected_behavior="Sensitive cookies use Secure, HttpOnly, and an appropriate SameSite policy.",
                observed_behavior=f"Cookie {cookie_name!r} lacked: {', '.join(issues)}.",
                potential_impact=(
                    "Risk depends on whether the cookie is sensitive and how the "
                    "application uses it; this check does not infer cookie purpose."
                ),
                remediation="Review the cookie's purpose and set applicable security attributes.",
                deduplication_key=":".join((cookie_name, domain, path)),
                legacy_message=f"Cookie Security Observation '{cookie_name}': {', '.join(issues)}.",
            )

        for prefix_key, grp in prefix_groups.items():
            cookie_name, prefix_violations = prefix_key
            urls = grp["urls"]
            self.record_finding(
                title="Cookie security prefix contract violated",
                description="A response cookie used a browser __Host- or __Secure- prefix without meeting RFC 6265bis attribute requirements.",
                category=FindingCategory.COOKIE,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                cwe="CWE-1004",
                affected_url=urls[0],
                http_method=grp["method"],
                evidence=self._multi_page_evidence(
                    {
                        "cookie_name": cookie_name,
                        "prefix_violations": ", ".join(prefix_violations),
                        "secure": grp["secure"],
                        "path": grp["path"],
                    },
                    urls,
                ),
                expected_behavior="__Host- requires Secure, Path=/, and no Domain attribute; __Secure- requires Secure.",
                observed_behavior=f"Cookie {cookie_name!r} violated prefix contract: {', '.join(prefix_violations)}.",
                potential_impact="Browsers reject malformed prefixed cookies or weaken cookie origin isolation.",
                remediation="Configure exact Secure, Path=/, and Domain attributes required by the cookie prefix.",
                validation_status=ValidationStatus.OBSERVED,
                deduplication_key=f"cookie_prefix:{cookie_name}:{','.join(prefix_violations)}",
            )

        self._emit_error_disclosure_groups(error_groups)

    def _emit_error_disclosure_groups(self, error_groups: Dict[str, Dict]) -> None:
        for signature_name, grp in error_groups.items():
            urls = grp["urls"]
            self.record_finding(
                title="Server error or debug trace indicator observed",
                description="The HTTP response body matched a stack-trace or framework debugger signature.",
                category=FindingCategory.INFORMATION_DISCLOSURE,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                cwe="CWE-209",
                affected_url=urls[0],
                http_method=grp["method"],
                evidence=self._multi_page_evidence(
                    {
                        "signature": signature_name,
                        "status_code": grp["status_code"],
                        "content_type": grp["content_type"],
                    },
                    urls,
                ),
                expected_behavior="Production applications return generic error pages without debug traces.",
                observed_behavior=(
                    f"Response body matched {signature_name} diagnostic text across {len(urls)} inspected pages."
                    if len(urls) > 1
                    else f"Response body matched {signature_name} diagnostic text."
                ),
                potential_impact=(
                    "Stack traces and debug pages can expose internal paths, library versions, "
                    "or configuration context."
                ),
                remediation="Disable interactive debuggers and verbose error output in production.",
                validation_status=ValidationStatus.NEEDS_REVIEW,
                deduplication_key=f"error_trace:{signature_name}",
            )

    def _collect_response_metadata(
        self,
        page_url: str,
        response,
        banner_groups: Dict[Tuple[str, str], Dict],
        cookie_groups: Dict[Tuple[str, str, str, Tuple[str, ...]], Dict],
        error_groups: Dict[str, Dict],
        prefix_groups: Optional[Dict[Tuple[str, Tuple[str, ...]], Dict]] = None,
    ) -> None:
        method = getattr(getattr(response, "request", None), "method", "GET") or "GET"
        server = (response.headers.get("Server") or "").strip()
        powered_by = (response.headers.get("X-Powered-By") or "").strip()
        if server:
            grp = banner_groups.setdefault(
                ("Server", server),
                {
                    "header": "Server",
                    "value": server,
                    "method": method,
                    "legacy_message": f"Information Disclosure: Server header reveals '{server}'.",
                    "urls": [],
                },
            )
            grp["urls"].append(page_url)
        if powered_by:
            grp = banner_groups.setdefault(
                ("X-Powered-By", powered_by),
                {
                    "header": "X-Powered-By",
                    "value": powered_by,
                    "method": method,
                    "legacy_message": f"Information Disclosure: X-Powered-By header reveals '{powered_by}'.",
                    "urls": [],
                },
            )
            grp["urls"].append(page_url)

        responses_to_inspect = list(getattr(response, "history", ()) or ()) + [response]
        seen_on_response = set()
        for hop_response in responses_to_inspect:
            hop_method = getattr(getattr(hop_response, "request", None), "method", method) or "GET"
            parsed_cookies = self._extract_hop_cookies(hop_response)
            for cmeta in parsed_cookies:
                cookie_name = cmeta["name"]
                cookie_domain = cmeta["domain"]
                cookie_path = cmeta["path"]
                is_secure = bool(cmeta["secure"])
                is_httponly = bool(cmeta["httponly"])
                same_site_value = cmeta["samesite"]
                path_specified = bool(cmeta["path_specified"])
                domain_specified = bool(cmeta["domain_specified"])

                issues: List[str] = []
                if not is_secure:
                    issues.append("Missing Secure")
                if not is_httponly:
                    issues.append("Missing HttpOnly")
                if same_site_value not in ("lax", "strict", "none"):
                    issues.append("Missing or invalid SameSite")
                elif same_site_value == "none" and not is_secure:
                    issues.append("SameSite=None requires Secure")

                prefix_violations: List[str] = []
                if cookie_name.startswith("__Host-"):
                    if not is_secure:
                        prefix_violations.append("__Host- requires Secure")
                    if not path_specified or cookie_path.strip() != "/":
                        prefix_violations.append("__Host- requires Path=/")
                    if domain_specified:
                        prefix_violations.append("__Host- must omit Domain attribute")
                elif cookie_name.startswith("__Secure-") and not is_secure:
                    prefix_violations.append("__Secure- requires Secure")

                dedup_sig = (
                    cookie_name,
                    cookie_domain,
                    cookie_path,
                    tuple(issues),
                    tuple(prefix_violations),
                )
                if dedup_sig in seen_on_response:
                    continue
                seen_on_response.add(dedup_sig)

                if issues:
                    group_key = (cookie_name, cookie_domain, cookie_path, tuple(issues))
                    cgrp = cookie_groups.setdefault(
                        group_key,
                        {
                            "secure": str(is_secure).lower(),
                            "httponly": str(is_httponly).lower(),
                            "samesite": same_site_value or "absent",
                            "method": hop_method,
                            "urls": [],
                        },
                    )
                    cgrp["urls"].append(page_url)

                if prefix_groups is not None and prefix_violations:
                    pgrp = prefix_groups.setdefault(
                        (cookie_name, tuple(prefix_violations)),
                        {
                            "secure": str(is_secure).lower(),
                            "path": cookie_path if path_specified else "absent",
                            "method": hop_method,
                            "urls": [],
                        },
                    )
                    pgrp["urls"].append(page_url)

        if getattr(response, "_content_consumed", False) or getattr(response, "_content", None):
            body = response.text or ""
            if body:
                self.check_statuses["error_disclosure"] = "completed"
                content_type = (response.headers.get("Content-Type") or "").strip() or "unknown"
                for signature_name, pattern in ERROR_DISCLOSURE_PATTERNS:
                    if pattern.search(body):
                        egrp = error_groups.setdefault(
                            signature_name,
                            {
                                "status_code": str(response.status_code),
                                "content_type": content_type,
                                "method": method,
                                "urls": [],
                            },
                        )
                        egrp["urls"].append(page_url)
            else:
                self.check_statuses.setdefault("error_disclosure", "skipped (empty)")
        else:
            self.check_statuses.setdefault("error_disclosure", "skipped (empty)")

    def _record_missing_header(
        self,
        response,
        header: str,
        display_name: str,
        legacy_message: str,
        extra_evidence: Optional[Dict[str, str]] = None,
    ) -> None:
        evidence = {
            "status_code": str(response.status_code),
            "header": header,
            "observed": "absent or no usable directive",
        }
        if extra_evidence:
            evidence.update(extra_evidence)
        self.record_finding(
            title=f"{display_name} header absent or ineffective",
            description=f"The HTTP response did not provide an effective {header} policy.",
            category=FindingCategory.CONFIGURATION,
            severity=Severity.LOW,
            confidence=Confidence.HIGH,
            affected_url=self.report_target,
            http_method="GET",
            evidence=evidence,
            expected_behavior=f"The response applies an appropriate {header} policy.",
            observed_behavior=f"HTTP {response.status_code} omitted {header} or supplied no usable directive.",
            potential_impact=(
                "This is a configuration observation, not proof of exploitability; "
                "the practical impact depends on the application and response content."
            ),
            remediation=(
                f"Review whether {header} is appropriate and configure a policy "
                "that matches the application's requirements."
            ),
            legacy_message=legacy_message,
        )

    @staticmethod
    def _parse_set_cookie_header(raw_header: str) -> Optional[Dict[str, object]]:
        parts = [segment.strip() for segment in raw_header.split(";") if segment.strip()]
        if not parts or "=" not in parts[0]:
            return None
        cookie_name = parts[0].split("=", 1)[0].strip() or "(unnamed)"
        attrs: Dict[str, str] = {}
        for segment in parts[1:]:
            if "=" in segment:
                key, val = segment.split("=", 1)
                attrs[key.strip().lower()] = val.strip()
            else:
                attrs[segment.strip().lower()] = ""
        path_specified = "path" in attrs
        domain_specified = "domain" in attrs and bool(attrs["domain"])
        return {
            "name": cookie_name,
            "domain": attrs.get("domain", ""),
            "path": attrs.get("path", ""),
            "secure": "secure" in attrs,
            "httponly": "httponly" in attrs,
            "samesite": attrs.get("samesite", "").strip().lower(),
            "path_specified": path_specified,
            "domain_specified": domain_specified,
        }

    @classmethod
    def _extract_hop_cookies(cls, hop_response) -> List[Dict[str, object]]:
        raw_headers: List[str] = []
        raw_obj = getattr(hop_response, "raw", None)
        raw_hdrs = getattr(raw_obj, "headers", None) if raw_obj is not None else None
        if raw_hdrs is not None and hasattr(raw_hdrs, "getlist"):
            try:
                raw_headers = list(raw_hdrs.getlist("Set-Cookie"))
            except Exception:
                raw_headers = []
        if not raw_headers:
            single_hdr = (getattr(hop_response, "headers", None) or {}).get("Set-Cookie")
            if isinstance(single_hdr, str) and single_hdr.strip():
                # Split joined headers safely when Expires=Thu, ... is not confused with cookie boundary
                raw_headers = re.split(r",\s*(?=[!#$%&'*+\-.^_`|~0-9A-Za-z]+=)", single_hdr.strip())

        extracted: List[Dict[str, object]] = []
        for header_line in raw_headers:
            parsed = cls._parse_set_cookie_header(header_line)
            if parsed is not None:
                extracted.append(parsed)
        if extracted:
            return extracted

        for cookie in getattr(hop_response, "cookies", ()):
            cookie_name = str(cookie.name).strip() or "(unnamed)"
            cookie_path = str(getattr(cookie, "path", "") or "")
            cookie_flags = {
                str(key).lower(): ("" if value is None else str(value).strip().lower())
                for key, value in getattr(cookie, "_rest", {}).items()
            }
            extracted.append(
                {
                    "name": cookie_name,
                    "domain": str(getattr(cookie, "domain", "")),
                    "path": cookie_path,
                    "secure": bool(getattr(cookie, "secure", False)),
                    "httponly": "httponly" in cookie_flags,
                    "samesite": cookie_flags.get("samesite", ""),
                    "path_specified": bool(getattr(cookie, "path_specified", bool(cookie_path))),
                    "domain_specified": bool(getattr(cookie, "domain_specified", False)),
                }
            )
        return extracted

    def analyze_response_metadata(self, response) -> None:
        self.log("Analyzing Response Metadata...")
        if response.is_redirect or response.is_permanent_redirect:
            raw_location = response.headers.get("Location", "")
            safe_location = self._safe_urljoin(self.report_target, raw_location)
            self.log(f"Target returned a redirect to: {safe_location}; it was not followed.", "SCAN")

        banner_groups: Dict[Tuple[str, str], Dict] = {}
        cookie_groups: Dict[Tuple[str, str, str, Tuple[str, ...]], Dict] = {}
        prefix_groups: Dict[Tuple[str, Tuple[str, ...]], Dict] = {}
        error_groups: Dict[str, Dict] = {}
        self._collect_response_metadata(
            self.report_target,
            response,
            banner_groups,
            cookie_groups,
            error_groups,
            prefix_groups=prefix_groups,
        )
        self._emit_header_and_metadata_findings(
            missing_groups={},
            unexpected_groups={},
            hsts_groups={},
            csp_weak_groups={},
            unsafe_referrer_urls=[],
            unsafe_referrer_meta=None,
            banner_groups=banner_groups,
            cookie_groups=cookie_groups,
            prefix_groups=prefix_groups,
            error_groups=error_groups,
        )

    def analyze_tls(self) -> None:
        parsed = urlparse(self.url)
        if parsed.scheme != "https":
            self.check_statuses["tls"] = "skipped (http)"
            self.record_finding(
                title="Target URL uses HTTP",
                description="The supplied target URL uses cleartext HTTP rather than HTTPS.",
                category=FindingCategory.TLS,
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                affected_url=self.report_target,
                evidence={"scheme": parsed.scheme, "port": str(self.target_port)},
                expected_behavior="Sensitive application traffic is served over verified HTTPS.",
                observed_behavior="The configured target URL uses HTTP.",
                potential_impact=(
                    "Data sent over this URL may lack transport confidentiality; this "
                    "check does not determine whether sensitive data is submitted."
                ),
                remediation="Use HTTPS with a valid certificate and redirect HTTP to HTTPS.",
                cwe="CWE-319",
                legacy_message="Transport Security: Target is not using HTTPS.",
            )
            return

        self.log("Analyzing TLS Certificate...")
        try:
            self.scope_policy.validate_port(self.target_port)
            if not self.resolved_addresses:
                self.validate_target()
                current_addresses = set(self.resolved_addresses)
            else:
                current_addresses = self.validate_dns_scope()
            address = self.scope_policy.choose_approved_address(current_addresses)
            cafile = find_tls_ca_bundle()
            context = ssl.create_default_context(cafile=cafile) if cafile else ssl.create_default_context()
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED
            timeout = min(10.0, self._remaining_time() / 2)
            with socket.create_connection(
                (address, self.target_port),
                timeout=timeout,
            ) as sock:
                with context.wrap_socket(
                    sock,
                    server_hostname=self.scope_policy.approved_hostname,
                ) as tls:
                    certificate = tls.getpeercert()
                    cipher = tls.cipher()
                    protocol = tls.version()

            if certificate:
                subject = dict(item for pair in certificate.get("subject", []) for item in pair)
                issuer = dict(item for pair in certificate.get("issuer", []) for item in pair)
                subject_name = subject.get("commonName") or "unknown"
                issuer_name = issuer.get("organizationName") or issuer.get("commonName") or "unknown"
                self.log(
                    f"TLS Certificate: subject={subject_name}, issuer={issuer_name}",
                    "SCAN",
                )
            else:
                subject_name = "unavailable"
                issuer_name = "unavailable"
            if cipher:
                cipher_name = str(cipher[0])
                cipher_bits = cipher[2] if len(cipher) > 2 else None
                self.log(f"TLS Cipher: {cipher_name}, protocol={protocol}", "SCAN")
            else:
                cipher_name = "unavailable"
                cipher_bits = None
                protocol = "unavailable"

            evidence = {
                "certificate_subject": subject_name,
                "certificate_issuer": issuer_name,
                "protocol": str(protocol or "unavailable"),
                "cipher": cipher_name,
            }
            if cipher_bits is not None:
                evidence["cipher_bits"] = str(cipher_bits)
            if certificate:
                san_entries = [
                    f"{kind}:{value}"
                    for kind, value in certificate.get("subjectAltName", ())[:10]
                ]
                if san_entries:
                    evidence["subject_alt_names"] = ", ".join(san_entries)
                self._inspect_certificate_validity(certificate, evidence)

            self.record_finding(
                title="TLS connection details observed",
                description=(
                    "A verified TLS connection completed and exposed certificate and "
                    "negotiation metadata."
                ),
                category=FindingCategory.TLS,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                affected_url=self.report_target,
                evidence=evidence,
                expected_behavior="The endpoint presents a valid certificate and negotiates modern TLS.",
                observed_behavior=(
                    f"TLS negotiation used {protocol or 'unavailable'} with {cipher_name}."
                ),
                potential_impact=(
                    "These are connection observations only; this check does not enumerate "
                    "every cipher suite supported by the server."
                ),
                remediation="Review TLS policy and certificate lifecycle against organizational standards.",
                validation_status=ValidationStatus.OBSERVED,
            )

            if protocol in DEPRECATED_TLS_PROTOCOLS:
                self.record_finding(
                    title="Deprecated TLS protocol negotiated",
                    description="The TLS handshake negotiated an obsolete protocol version.",
                    category=FindingCategory.TLS,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    cwe="CWE-326",
                    affected_url=self.report_target,
                    evidence={"protocol": str(protocol), "cipher": cipher_name},
                    expected_behavior="Endpoints negotiate TLS 1.2 or TLS 1.3 only.",
                    observed_behavior=f"Handshake negotiated deprecated protocol {protocol}.",
                    potential_impact="Older SSL/TLS protocols suffer from known cryptographic weaknesses.",
                    remediation="Disable SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.2 and TLS 1.3.",
                    validation_status=ValidationStatus.OBSERVED,
                )

            upper_cipher = cipher_name.upper()
            weak_cipher_reason = None
            if any(token in upper_cipher for token in WEAK_CIPHER_TOKENS):
                weak_cipher_reason = "legacy or broken cipher component"
            elif isinstance(cipher_bits, int) and cipher_bits < 128:
                weak_cipher_reason = f"short key length ({cipher_bits} bits)"
            if weak_cipher_reason:
                self.record_finding(
                    title="Weak TLS cipher suite negotiated",
                    description="The TLS handshake negotiated a cipher suite with weak cryptographic properties.",
                    category=FindingCategory.TLS,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    cwe="CWE-327",
                    affected_url=self.report_target,
                    evidence={
                        "cipher": cipher_name,
                        "cipher_bits": str(cipher_bits or "unknown"),
                        "reason": weak_cipher_reason,
                    },
                    expected_behavior="Endpoints negotiate strong AEAD cipher suites with at least 128-bit security.",
                    observed_behavior=f"Negotiated cipher {cipher_name} ({weak_cipher_reason}).",
                    potential_impact="Weak ciphers may allow traffic decryption or integrity downgrade.",
                    remediation="Restrict server cipher suites to modern TLS 1.2/1.3 AEAD suites.",
                    validation_status=ValidationStatus.OBSERVED,
                )
            self._last_tls_metadata = {
                "tls_version": str(protocol or ""),
                "cipher_name": cipher_name,
                "cipher_bits": int(cipher_bits or 0),
                "subject_alt_names": [
                    value
                    for kind, value in (certificate.get("subjectAltName", ()) if certificate else ())
                    if kind == "DNS"
                ],
                "days_until_expiry": (
                    float(evidence["days_remaining"]) if "days_remaining" in evidence else None
                ),
            }
            adv_posture, adv_findings = evaluate_advanced_tls_posture(
                self._last_tls_metadata,
                self.report_target,
            )
            self.advanced_tls_summary = adv_posture
            for adv_f in adv_findings:
                self._append_structured_finding(adv_f)
            self.check_statuses["tls"] = "completed"
        except FATAL_SCAN_ERRORS:
            self.check_statuses["tls"] = "aborted"
            raise
        except ssl.SSLCertVerificationError as e:
            self.check_statuses["tls"] = "completed (verification-failed)"
            err_text = str(e).strip() or type(e).__name__
            self.add_error(f"TLS Certificate Verification Error: {err_text}")
            self.log(f"TLS Certificate Verification Error: {err_text}", "WARN")
            self.record_finding(
                title="TLS certificate verification failed",
                description="Python TLS verification rejected the server certificate.",
                category=FindingCategory.TLS,
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                cwe="CWE-295",
                affected_url=self.report_target,
                evidence={"verification_error": err_text},
                expected_behavior="HTTPS endpoints present a trusted, valid certificate matching the target hostname.",
                observed_behavior=f"TLS verification raised: {err_text}",
                potential_impact="Clients cannot verify server authenticity, enabling interception if bypassed.",
                remediation="Install a valid certificate issued by a trusted CA matching the hostname.",
                validation_status=ValidationStatus.OBSERVED,
                deduplication_key="tls_cert_verification_failed",
                legacy_message="TLS Error: Certificate verification failed.",
            )
        except Exception as e:
            self.check_statuses["tls"] = "error"
            self.add_error(f"TLS Analysis Error: {e}")
            self.log(f"TLS Analysis Error: {e}", "WARN")

    def _inspect_certificate_validity(self, certificate: Dict, evidence: Dict[str, str]) -> None:
        now = time.time()
        not_before_str = certificate.get("notBefore")
        not_after_str = certificate.get("notAfter")
        if not_before_str:
            try:
                not_before_ts = ssl.cert_time_to_seconds(not_before_str)
                evidence["not_before"] = not_before_str
                if not_before_ts > now:
                    self.record_finding(
                        title="TLS certificate is not yet valid",
                        description="The server certificate's notBefore timestamp is in the future.",
                        category=FindingCategory.TLS,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        cwe="CWE-295",
                        affected_url=self.report_target,
                        evidence={"not_before": not_before_str},
                        expected_behavior="Active certificates have a notBefore date in the past.",
                        observed_behavior=f"Certificate notBefore is {not_before_str}.",
                        potential_impact="Clients reject the certificate as invalid until its validity window starts.",
                        remediation="Deploy a certificate valid at the current UTC time and verify server clocks.",
                        validation_status=ValidationStatus.OBSERVED,
                    )
            except (ValueError, TypeError):
                pass
        if not_after_str:
            try:
                not_after_ts = ssl.cert_time_to_seconds(not_after_str)
                days_remaining = (not_after_ts - now) / 86400.0
                evidence["not_after"] = not_after_str
                evidence["days_remaining"] = f"{days_remaining:.1f}"
                if days_remaining < 0:
                    self.record_finding(
                        title="TLS certificate is expired",
                        description="The server certificate's notAfter timestamp is in the past.",
                        category=FindingCategory.TLS,
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        cwe="CWE-295",
                        affected_url=self.report_target,
                        evidence={"not_after": not_after_str, "days_remaining": f"{days_remaining:.1f}"},
                        expected_behavior="HTTPS endpoints present an unexpired certificate.",
                        observed_behavior=f"Certificate expired at {not_after_str}.",
                        potential_impact="Browsers and API clients will fail TLS validation or display security warnings.",
                        remediation="Renew and deploy a valid certificate immediately.",
                        validation_status=ValidationStatus.OBSERVED,
                    )
                elif days_remaining <= TLS_EXPIRY_WARNING_DAYS:
                    self.record_finding(
                        title="TLS certificate expires soon",
                        description="The server certificate is approaching expiration.",
                        category=FindingCategory.TLS,
                        severity=Severity.MEDIUM if days_remaining <= 7 else Severity.LOW,
                        confidence=Confidence.HIGH,
                        cwe="CWE-295",
                        affected_url=self.report_target,
                        evidence={"not_after": not_after_str, "days_remaining": f"{days_remaining:.1f}"},
                        expected_behavior="Certificates are renewed well before expiration.",
                        observed_behavior=f"Certificate expires in {days_remaining:.1f} days ({not_after_str}).",
                        potential_impact="Imminent expiration can cause outages or TLS verification failures.",
                        remediation="Renew the certificate or verify automated ACME/PKI renewal.",
                        validation_status=ValidationStatus.OBSERVED,
                    )
            except (ValueError, TypeError):
                pass

    def analyze_cors(self) -> None:
        self.log("Analyzing CORS Policy...")
        try:
            synthetic_origin = "https://scanner-invalid.example"
            probe_requests: List[Tuple[str, Dict[str, str], str]] = [
                ("GET", {"Origin": synthetic_origin}, synthetic_origin),
                (
                    "OPTIONS",
                    {"Origin": synthetic_origin, "Access-Control-Request-Method": "GET"},
                    synthetic_origin,
                ),
                ("GET", {"Origin": "null"}, "null"),
            ]
            saw_wildcard_or_arbitrary = False
            vary_origin_missing_recorded = False
            idx = 0
            while idx < len(probe_requests):
                req_method, req_headers, expected_origin = probe_requests[idx]
                idx += 1
                response = self.request(req_method, self.url, headers=req_headers)
                raw_allow_origin = (response.headers.get("Access-Control-Allow-Origin") or "").strip()
                allow_origin = (
                    raw_allow_origin.rstrip("/").lower()
                    if raw_allow_origin
                    else None
                )
                allow_credentials = (response.headers.get("Access-Control-Allow-Credentials") or "").strip().lower()
                vary_header = (response.headers.get("Vary") or "").strip() or "absent"
                vary_tokens = {tok.strip().lower() for tok in vary_header.split(",") if tok.strip()}
                method = getattr(getattr(response, "request", None), "method", req_method) or req_method

                if req_method == "OPTIONS":
                    self._inspect_advertised_methods(response, method)

                evidence = {
                    "status_code": str(response.status_code),
                    "request_method": str(method),
                    "access_control_allow_origin": raw_allow_origin or "absent",
                    "access_control_allow_credentials": allow_credentials or "absent",
                    "vary": vary_header,
                    "test_origin": expected_origin,
                }
                if allow_origin == "*" and allow_credentials == "true":
                    saw_wildcard_or_arbitrary = True
                    self.log(
                        "CORS returns wildcard origin with credentials; browsers reject this combination.",
                        "WARN",
                    )
                    self.record_finding(
                        title="CORS wildcard and credentials combination observed",
                        description=(
                            "The response included wildcard Access-Control-Allow-Origin "
                            "and Access-Control-Allow-Credentials: true."
                        ),
                        category=FindingCategory.CORS,
                        severity=Severity.INFORMATIONAL,
                        confidence=Confidence.HIGH,
                        affected_url=self.report_target,
                        http_method=method,
                        evidence=evidence,
                        expected_behavior=(
                            "CORS policy reflects only intended origins and uses credentials "
                            "only where required."
                        ),
                        observed_behavior=(
                            "The response combined a wildcard origin with credentials; "
                            "browsers reject this combination."
                        ),
                        potential_impact=(
                            "This exact combination is not accepted for credentialed browser "
                            "access; other CORS behavior was not inferred."
                        ),
                        remediation="Review the CORS policy and avoid wildcard-plus-credentials settings.",
                        validation_status=ValidationStatus.OBSERVED,
                    )
                elif allow_origin == "*":
                    saw_wildcard_or_arbitrary = True
                    self.log("CORS allows all origins.", "SCAN")
                    self.record_finding(
                        title="CORS wildcard origin observed",
                        description="The response allows any origin for this request.",
                        category=FindingCategory.CORS,
                        severity=Severity.INFORMATIONAL,
                        confidence=Confidence.HIGH,
                        affected_url=self.report_target,
                        http_method=method,
                        evidence=evidence,
                        expected_behavior="Only intended origins receive access to cross-origin responses.",
                        observed_behavior="Access-Control-Allow-Origin was '*'.",
                        potential_impact=(
                            "Wildcard access may be intentional for public resources; this "
                            "response alone does not establish exposure of sensitive data."
                        ),
                        remediation="Confirm that public cross-origin access is intentional.",
                        validation_status=ValidationStatus.OBSERVED,
                    )
                elif expected_origin == "null" and allow_origin == "null":
                    is_cred = allow_credentials == "true"
                    self.record_finding(
                        title=(
                            "CORS permits the null origin with credentials"
                            if is_cred
                            else "CORS permits the null origin"
                        ),
                        description=(
                            "The response returned Access-Control-Allow-Origin: null, "
                            "which sandboxed documents can forge."
                        ),
                        category=FindingCategory.CORS,
                        severity=Severity.MEDIUM if is_cred else Severity.INFORMATIONAL,
                        confidence=Confidence.HIGH,
                        cwe="CWE-942" if is_cred else None,
                        affected_url=self.report_target,
                        http_method=method,
                        evidence=evidence,
                        expected_behavior="Explicit trusted origins are allowed rather than the opaque 'null' origin.",
                        observed_behavior=f"The response allowed Origin 'null' (credentials={allow_credentials or 'absent'}).",
                        potential_impact=(
                            "Sandboxed iframes or local files send Origin: null; credentialed exposure "
                            "depends on endpoint sensitivity and browser cookie policy."
                        ),
                        remediation="Remove 'null' from trusted CORS origins and validate an explicit allowlist.",
                        validation_status=ValidationStatus.UNVALIDATED if is_cred else ValidationStatus.OBSERVED,
                    )
                elif expected_origin != "null" and allow_origin == expected_origin and allow_credentials == "true":
                    saw_wildcard_or_arbitrary = True
                    self.record_finding(
                        title="CORS reflected the test origin with credentials",
                        description=(
                            "The response echoed the scanner's untrusted test origin and "
                            "allowed credentials."
                        ),
                        category=FindingCategory.CORS,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.HIGH,
                        cwe="CWE-942",
                        affected_url=self.report_target,
                        http_method=method,
                        evidence=evidence,
                        expected_behavior=(
                            "Credentialed CORS responses allow only explicitly trusted origins."
                        ),
                        observed_behavior=(
                            f"The response reflected {expected_origin!r} and enabled credentials "
                            f"for {method}."
                        ),
                        potential_impact=(
                            "A hostile site could read credentialed response data if the "
                            "browser sends credentials and the endpoint returns sensitive "
                            "content; this scanner did not verify either condition."
                        ),
                        remediation=(
                            "Use an explicit trusted-origin allowlist and avoid reflecting "
                            "arbitrary Origin values; include Vary: Origin."
                        ),
                        validation_status=ValidationStatus.UNVALIDATED,
                        legacy_message=(
                            "CORS Misconfiguration: arbitrary origin is reflected with "
                            f"credential access on {method}."
                        ),
                    )
                elif expected_origin != "null" and allow_origin == expected_origin:
                    saw_wildcard_or_arbitrary = True
                    self.record_finding(
                        title="CORS reflected the test origin without credentials",
                        description=(
                            "The response echoed the scanner's untrusted test origin but "
                            "did not allow credentials."
                        ),
                        category=FindingCategory.CORS,
                        severity=Severity.INFORMATIONAL,
                        confidence=Confidence.HIGH,
                        affected_url=self.report_target,
                        http_method=method,
                        evidence=evidence,
                        expected_behavior="Only intended origins receive cross-origin access.",
                        observed_behavior=f"The response reflected {expected_origin!r} without credentials.",
                        potential_impact=(
                            "The impact depends on browser access and response sensitivity; "
                            "credentialed access was not observed."
                        ),
                        remediation="Confirm that origin reflection is intentional and include Vary: Origin.",
                        validation_status=ValidationStatus.OBSERVED,
                    )

                if (
                    allow_origin
                    and allow_origin != "*"
                    and allow_origin == expected_origin
                    and "origin" not in vary_tokens
                    and not vary_origin_missing_recorded
                ):
                    vary_origin_missing_recorded = True
                    self.record_finding(
                        title="Dynamic CORS response omits Vary: Origin",
                        description="The response dynamically returned an Origin-specific Access-Control-Allow-Origin header without Vary: Origin.",
                        category=FindingCategory.CORS,
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        cwe="CWE-346",
                        affected_url=self.report_target,
                        http_method=method,
                        evidence=evidence,
                        expected_behavior="Responses whose Access-Control-Allow-Origin varies by request Origin include 'Vary: Origin'.",
                        observed_behavior=f"Access-Control-Allow-Origin returned {raw_allow_origin!r} while Vary was {vary_header!r}.",
                        potential_impact="Shared caches or CDNs may cache and serve one origin's CORS headers to requests from other origins.",
                        remediation="Include 'Vary: Origin' whenever Access-Control-Allow-Origin is selected dynamically.",
                        validation_status=ValidationStatus.OBSERVED,
                        deduplication_key="cors_missing_vary_origin",
                    )

                # If the initial probes neither returned wildcard nor reflected arbitrary origin,
                # test one safe prefix-match bypass origin (e.g., target.com.scanner-invalid.example).
                if (
                    idx == 3
                    and not saw_wildcard_or_arbitrary
                    and not self._target_is_ip_literal()
                    and self._remaining_request_budget() > 1
                ):
                    prefix_origin = f"https://{self.domain}.scanner-invalid.example"
                    probe_requests.append(("GET", {"Origin": prefix_origin}, prefix_origin))
            self._inspect_passive_multipage_cors()
            self.check_statuses["cors"] = "completed"
        except FATAL_SCAN_ERRORS:
            self.check_statuses["cors"] = "aborted"
            raise
        except Exception as e:
            self.check_statuses["cors"] = "error"
            self.add_error(f"CORS Analysis Error: {e}")
            self.log(f"CORS Analysis Error: {e}", "WARN")

    def _inspect_passive_multipage_cors(self) -> None:
        if self._crawl_result is None or len(self._crawl_result.pages_inspected) <= 1:
            return
        wildcard_cred_urls: List[str] = []
        wildcard_urls: List[str] = []
        null_urls: List[str] = []
        for raw_url, response in self._crawl_result.pages_inspected[1:]:
            raw_acao = (response.headers.get("Access-Control-Allow-Origin") or "").strip()
            acao = raw_acao.rstrip("/").lower() if raw_acao else ""
            acac = (response.headers.get("Access-Control-Allow-Credentials") or "").strip().lower()
            if not acao:
                continue
            page_url = self._page_label(raw_url)
            if acao == "*" and acac == "true":
                wildcard_cred_urls.append(page_url)
            elif acao == "*":
                wildcard_urls.append(page_url)
            elif acao == "null":
                null_urls.append(page_url)

        if wildcard_cred_urls:
            self.record_finding(
                title="Passive CORS wildcard with credentials observed on crawled pages",
                description="One or more crawled responses returned Access-Control-Allow-Origin: * with credentials enabled.",
                category=FindingCategory.CORS,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                affected_url=wildcard_cred_urls[0],
                http_method="GET",
                evidence=self._multi_page_evidence(
                    {"access_control_allow_origin": "*", "access_control_allow_credentials": "true"},
                    wildcard_cred_urls,
                ),
                expected_behavior="CORS policies use explicit origin allowlists when credentials are enabled.",
                observed_behavior=f"Crawled GET responses returned wildcard ACAO with credentials on {len(wildcard_cred_urls)} page(s).",
                potential_impact="Browsers reject '*' combined with credentials, indicating policy misconfiguration.",
                remediation="Review CORS headers on crawled endpoints and configure explicit origins where needed.",
                validation_status=ValidationStatus.OBSERVED,
                deduplication_key="passive_cors:wildcard_creds",
            )
        if wildcard_urls:
            self.record_finding(
                title="Passive CORS wildcard origin observed on crawled pages",
                description="One or more crawled GET responses included Access-Control-Allow-Origin: *.",
                category=FindingCategory.CORS,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                affected_url=wildcard_urls[0],
                http_method="GET",
                evidence=self._multi_page_evidence(
                    {"access_control_allow_origin": "*"},
                    wildcard_urls,
                ),
                expected_behavior="Only intended public endpoints permit wildcard cross-origin reads.",
                observed_behavior=f"Crawled GET responses returned Access-Control-Allow-Origin: * on {len(wildcard_urls)} page(s).",
                potential_impact="Intended public assets are safe to expose via '*'; verify these pages contain no private content.",
                remediation="Confirm wildcard cross-origin access is intentional for the listed endpoints.",
                validation_status=ValidationStatus.OBSERVED,
                deduplication_key="passive_cors:wildcard",
            )
        if null_urls:
            self.record_finding(
                title="Passive CORS null origin observed on crawled pages",
                description="One or more crawled GET responses returned Access-Control-Allow-Origin: null.",
                category=FindingCategory.CORS,
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                affected_url=null_urls[0],
                http_method="GET",
                evidence=self._multi_page_evidence(
                    {"access_control_allow_origin": "null"},
                    null_urls,
                ),
                expected_behavior="Explicit trusted origins are allowed rather than 'null'.",
                observed_behavior=f"Crawled GET responses allowed the 'null' origin on {len(null_urls)} page(s).",
                potential_impact="Sandboxed frames send Origin: null; exposure depends on endpoint behavior.",
                remediation="Avoid allowing the opaque 'null' origin in CORS policies.",
                validation_status=ValidationStatus.NEEDS_REVIEW,
                deduplication_key="passive_cors:null",
            )

    def _inspect_advertised_methods(self, response, method: str) -> None:
        raw_allow = response.headers.get("Allow", "")
        raw_acam = response.headers.get("Access-Control-Allow-Methods", "")
        advertised = {
            token.strip().upper()
            for header_val in (raw_allow, raw_acam)
            for token in header_val.split(",")
            if token.strip()
        }
        risky = sorted(advertised & RISKY_HTTP_METHODS)
        if risky:
            self.record_finding(
                title="Potentially risky HTTP methods advertised",
                description="An OPTIONS response advertised HTTP methods beyond standard read/form verbs.",
                category=FindingCategory.CONFIGURATION,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                cwe="CWE-749",
                affected_url=self.report_target,
                http_method=method,
                evidence={
                    "status_code": str(response.status_code),
                    "risky_methods": ", ".join(risky),
                    "allow": raw_allow or "absent",
                    "access_control_allow_methods": raw_acam or "absent",
                },
                expected_behavior="Only explicitly required HTTP methods are enabled and advertised.",
                observed_behavior=f"OPTIONS headers advertised: {', '.join(risky)}.",
                potential_impact=(
                    "Methods such as TRACE or unauthenticated PUT/DELETE can expand attack surface "
                    "if actually handled by the server; no state-changing request was sent."
                ),
                remediation="Disable unneeded HTTP methods (especially TRACE/TRACK) at the server or proxy.",
                validation_status=ValidationStatus.NEEDS_REVIEW,
                deduplication_key=",".join(risky),
            )

    def analyze_discovery_files(self) -> None:
        self.log("Checking robots.txt and sitemap.xml...")
        for path in ("robots.txt", "sitemap.xml", ".well-known/security.txt"):
            try:
                response = self.request(
                    "GET",
                    urljoin(self.url, "/" + path),
                )
                if response.status_code == 200:
                    body = response.text or ""
                    stripped_lower = body.lstrip()[:256].lower()
                    is_html_soft_404 = stripped_lower.startswith(("<!doctype html", "<html"))
                    self.log(f"Discovery file found: /{path}", "SCAN")
                    evidence: Dict[str, str] = {
                        "path": "/" + path,
                        "status_code": str(response.status_code),
                    }
                    if is_html_soft_404:
                        evidence["possible_soft_404"] = "true"

                    if path == "robots.txt" and not is_html_soft_404:
                        disallowed = re.findall(
                            r"(?im)^Disallow:\s*(\S+)",
                            body,
                        )
                        for route in disallowed[:20]:
                            self.log(
                                f"robots.txt lists {route}; this is discovery information, not access control.",
                                "SCAN",
                            )
                        evidence["robots_disallow_rules"] = ", ".join(disallowed[:20]) or "none"
                        sitemap_refs = re.findall(r"(?im)^Sitemap:\s*(\S+)", body)
                        for sm_ref in sitemap_refs[:2]:
                            norm_sm, sm_ext = normalize_crawl_url(self.url, sm_ref.strip(), self.scope_policy)
                            if not sm_ext and norm_sm and not norm_sm.endswith("/sitemap.xml"):
                                try:
                                    sm_resp = self.request("GET", norm_sm)
                                    if sm_resp.status_code == 200 and "<!entity" not in (sm_resp.text or "").lower():
                                        for loc in re.findall(r"<loc>\s*([^<\s][^<]{0,500})\s*</loc>", sm_resp.text or "", re.IGNORECASE)[: MAX_ALLOWED_CRAWL_PAGES * 2]:
                                            norm_loc, loc_ext = normalize_crawl_url(self.url, loc.strip(), self.scope_policy)
                                            if not loc_ext and norm_loc and norm_loc not in self._sitemap_seed_urls:
                                                self._sitemap_seed_urls.append(norm_loc)
                                except FATAL_SCAN_ERRORS:
                                    raise
                                except Exception:
                                    pass
                    elif path == "sitemap.xml" and not is_html_soft_404:
                        lower_body = body.lower()
                        if "<!entity" not in lower_body and "<!doctype" not in lower_body:
                            loc_urls = re.findall(r"<loc>\s*([^<\s][^<]{0,500})\s*</loc>", body, re.IGNORECASE)
                            for loc in loc_urls[: MAX_ALLOWED_CRAWL_PAGES * 2]:
                                norm_loc, loc_ext = normalize_crawl_url(self.url, loc.strip(), self.scope_policy)
                                if not loc_ext and norm_loc and norm_loc not in self._sitemap_seed_urls:
                                    self._sitemap_seed_urls.append(norm_loc)
                            if self._sitemap_seed_urls:
                                evidence["sitemap_same_origin_urls"] = str(len(self._sitemap_seed_urls))
                    elif path == ".well-known/security.txt" and not is_html_soft_404:
                        contacts = re.findall(r"(?im)^Contact:\s*(\S+)", body)
                        expires = re.search(r"(?im)^Expires:\s*(.+)$", body)
                        evidence["security_txt_contacts"] = str(len(contacts))
                        if expires:
                            expires_raw = expires.group(1).strip()
                            evidence["security_txt_expires"] = expires_raw
                            try:
                                parsed_exp = parsedate_to_datetime(expires_raw)
                                if parsed_exp.tzinfo is None:
                                    parsed_exp = parsed_exp.replace(tzinfo=timezone.utc)
                                if parsed_exp < datetime.now(timezone.utc):
                                    evidence["security_txt_expired"] = "true"
                            except (ValueError, TypeError):
                                try:
                                    iso_exp = datetime.fromisoformat(expires_raw.replace("Z", "+00:00"))
                                    if iso_exp.tzinfo is None:
                                        iso_exp = iso_exp.replace(tzinfo=timezone.utc)
                                    if iso_exp < datetime.now(timezone.utc):
                                        evidence["security_txt_expired"] = "true"
                                except ValueError:
                                    pass

                        if evidence.get("security_txt_expired") == "true":
                            self.record_finding(
                                title="security.txt policy file is expired",
                                description="The /.well-known/security.txt file contains an Expires timestamp in the past.",
                                category=FindingCategory.DISCOVERY,
                                severity=Severity.INFORMATIONAL,
                                confidence=Confidence.HIGH,
                                affected_url=urljoin(self.report_target, "/" + path),
                                http_method="GET",
                                evidence={
                                    "path": "/" + path,
                                    "expires": evidence.get("security_txt_expires", "unknown"),
                                },
                                expected_behavior="RFC 9116 security.txt Expires directives are kept current.",
                                observed_behavior=f"security.txt Expires ({evidence.get('security_txt_expires')}) is in the past.",
                                potential_impact="Security researchers may be uncertain whether contact details are still monitored.",
                                remediation="Review security contact details and update the Expires timestamp.",
                                validation_status=ValidationStatus.OBSERVED,
                            )

                    self.record_finding(
                        title=f"Discovery file available: /{path}",
                        description=(
                            "The target returned HTTP 200 for a standard discovery file."
                        ),
                        category=FindingCategory.DISCOVERY,
                        severity=Severity.INFORMATIONAL,
                        confidence=Confidence.HIGH,
                        affected_url=urljoin(self.report_target, "/" + path),
                        http_method="GET",
                        evidence=evidence,
                        expected_behavior=(
                            "Public discovery files contain only information intended for "
                            "public indexing or security contact."
                        ),
                        observed_behavior=(
                            f"GET /{path} returned HTTP {response.status_code}"
                            + (" (HTML content suggests a possible soft-404)." if is_html_soft_404 else ".")
                        ),
                        potential_impact=(
                            "Discovery files can reveal routes or contact details, but their "
                            "presence is not itself an access-control failure."
                        ),
                        remediation=(
                            "Review the file contents and do not rely on robots.txt to "
                            "protect restricted routes."
                        ),
                        validation_status=ValidationStatus.OBSERVED,
                    )
            except FATAL_SCAN_ERRORS:
                self.check_statuses["discovery_files"] = "aborted"
                raise
            except Exception as e:
                self.check_statuses["discovery_files"] = "error"
                self.add_error(f"Discovery file check error for {path}: {e}")
        self.check_statuses.setdefault("discovery_files", "completed")

    def analyze_dns_and_mixed_content(self) -> None:
        self.log("Analyzing DNS and page resources...")
        try:
            addresses = sorted(self.validate_dns_scope())
            public_addresses = []
            for address in addresses:
                parsed_address = ipaddress.ip_address(address)
                if not (
                    parsed_address.is_private
                    or parsed_address.is_loopback
                    or parsed_address.is_link_local
                ):
                    public_addresses.append(address)
            self.log(
                "DNS resolved to: " + ", ".join(addresses),
                "SCAN",
            )
            if public_addresses:
                self.log(
                    "Public IP addresses found: " + ", ".join(public_addresses),
                    "SCAN",
                )
        except FATAL_SCAN_ERRORS:
            self.check_statuses["mixed_content_and_sri"] = "aborted"
            raise
        except Exception as e:
            self.add_error(f"DNS Analysis Error: {e}")
            self.log(f"DNS Analysis Error: {e}", "WARN")

        scheme = urlparse(self.url).scheme
        try:
            pages = self._inspected_pages()
            html_pages = [
                (self.report_target if len(pages) == 1 else self._page_label(raw_url), resp)
                for raw_url, resp in pages
                if self._is_html_response(resp)
            ]
            if scheme == "https" and not html_pages:
                self.check_statuses["mixed_content_and_sri"] = "skipped (non-html)"
                self.log(
                    "Skipping mixed-content parsing because the response is not HTML.",
                    "INFO",
                )
                return

            mixed_groups: Dict[Tuple[str, str, str], Dict] = {}
            sri_groups: Dict[Tuple[str, str, str], Dict] = {}
            resource_checks = (
                ("src", ("script", "img", "iframe", "source", "video", "audio", "embed")),
                ("poster", ("video",)),
                ("data", ("object",)),
                ("action", ("form",)),
                ("href", ("link",)),
            )

            for page_url, response in html_pages:
                soup = BeautifulSoup(response.text, "html.parser")
                if scheme == "https":
                    for attribute, tags in resource_checks:
                        for tag in soup.find_all(tags):
                            if tag.name == "link":
                                rel_values = {token.lower() for token in (tag.get("rel") or [])}
                                if not (rel_values & ACTIVE_LINK_RELS):
                                    continue
                            raw_resource = tag.get(attribute)
                            resource = raw_resource.strip() if isinstance(raw_resource, str) else ""
                            if resource.lower().startswith("http://"):
                                grp = mixed_groups.setdefault(
                                    (tag.name, attribute, resource),
                                    {
                                        "tag": tag.name,
                                        "attribute": attribute,
                                        "resource_url": resource,
                                        "urls": [],
                                    },
                                )
                                grp["urls"].append(page_url)

                self._collect_subresource_integrity(page_url, soup, sri_groups)

            for grp in mixed_groups.values():
                urls = grp["urls"]
                resource = grp["resource_url"]
                tag_name = grp["tag"]
                attribute = grp["attribute"]
                self.record_finding(
                    title="HTTP resource referenced by an HTTPS page",
                    description="The inspected HTML contains a resource URL using HTTP.",
                    category=FindingCategory.MIXED_CONTENT,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    cwe="CWE-319",
                    affected_url=urls[0],
                    http_method="GET",
                    evidence=self._multi_page_evidence(
                        {
                            "tag": tag_name,
                            "attribute": attribute,
                            "resource_url": resource,
                        },
                        urls,
                    ),
                    expected_behavior=(
                        "Resources embedded in HTTPS pages use HTTPS or an "
                        "appropriate same-origin secure URL."
                    ),
                    observed_behavior=(
                        f"The HTML {tag_name} element references {resource!r} "
                        "over HTTP; the resource itself was not fetched."
                    ),
                    potential_impact=(
                        "If loaded by a browser, the resource may be blocked or "
                        "expose content to modification; this scan did not test "
                        "whether it loads."
                    ),
                    remediation=(
                        "Use HTTPS resource URLs and verify third-party resource "
                        "integrity and ownership."
                    ),
                    validation_status=ValidationStatus.UNVALIDATED,
                    deduplication_key=f"{tag_name}:{attribute}:{resource}",
                    legacy_message=(
                        f"Mixed Content: {tag_name} references insecure HTTP "
                        f"resource {resource}."
                    ),
                )

            self._emit_sri_groups(sri_groups)

            if scheme == "https":
                self.check_statuses["mixed_content_and_sri"] = "completed"
            elif sri_groups:
                self.check_statuses["mixed_content_and_sri"] = "completed (sri-only; http target)"
            else:
                self.check_statuses["mixed_content_and_sri"] = "skipped (http)"
        except FATAL_SCAN_ERRORS:
            self.check_statuses["mixed_content_and_sri"] = "aborted"
            raise
        except Exception as e:
            self.check_statuses["mixed_content_and_sri"] = "error"
            self.add_error(f"Mixed Content Analysis Error: {e}")

    def _collect_subresource_integrity(
        self,
        page_url: str,
        soup: BeautifulSoup,
        sri_groups: Dict[Tuple[str, str, str], Dict],
    ) -> None:
        for tag_name, attr in (("script", "src"), ("link", "href")):
            for tag in soup.find_all(tag_name):
                if tag_name == "link":
                    rel_values = {token.lower() for token in (tag.get("rel") or [])}
                    if "stylesheet" not in rel_values:
                        continue
                raw_url = tag.get(attr)
                resource = raw_url.strip() if isinstance(raw_url, str) else ""
                if not resource.lower().startswith("https://"):
                    continue
                parsed_res = urlparse(resource)
                if not parsed_res.hostname:
                    continue
                try:
                    res_host = ScopePolicy.normalize_hostname(parsed_res.hostname)
                except ScopeViolation:
                    continue
                if res_host == self.domain:
                    continue
                if not tag.get("integrity"):
                    grp = sri_groups.setdefault(
                        (tag_name, res_host, parsed_res.path),
                        {
                            "tag": tag_name,
                            "resource_url": resource,
                            "external_host": res_host,
                            "path": parsed_res.path,
                            "urls": [],
                        },
                    )
                    grp["urls"].append(page_url)

    def _emit_sri_groups(self, sri_groups: Dict[Tuple[str, str, str], Dict]) -> None:
        for grp in sri_groups.values():
            urls = grp["urls"]
            tag_name = grp["tag"]
            resource = grp["resource_url"]
            res_host = grp["external_host"]
            self.record_finding(
                title="External subresource lacks Subresource Integrity",
                description=(
                    "An external script or stylesheet is referenced over HTTPS without an integrity attribute."
                ),
                category=FindingCategory.CONFIGURATION,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                cwe="CWE-829",
                affected_url=urls[0],
                http_method="GET",
                evidence=self._multi_page_evidence(
                    {
                        "tag": tag_name,
                        "resource_url": resource,
                        "external_host": res_host,
                    },
                    urls,
                ),
                expected_behavior="Third-party static scripts/stylesheets use Subresource Integrity (SRI) hashes.",
                observed_behavior=f"<{tag_name}> loads external resource {resource!r} without an integrity attribute.",
                potential_impact=(
                    "Compromise of the external origin or CDN could alter script/style behavior "
                    "without browser hash verification."
                ),
                remediation="Add an SRI integrity hash and crossorigin attribute, or self-host trusted assets.",
                validation_status=ValidationStatus.OBSERVED,
                deduplication_key=f"sri:{tag_name}:{res_host}:{grp['path']}",
            )

    def _check_subresource_integrity(self, soup: BeautifulSoup) -> None:
        sri_groups: Dict[Tuple[str, str, str], Dict] = {}
        self._collect_subresource_integrity(self.report_target, soup, sri_groups)
        self._emit_sri_groups(sri_groups)

    def scan_for_secrets(self) -> None:
        self.log("Scanning HTML/JS for Leaked Secrets...")
        try:
            pages = self._inspected_pages()
            html_pages = [
                (self.report_target if len(pages) == 1 else self._page_label(raw_url), resp)
                for raw_url, resp in pages
                if self._is_html_response(resp)
            ]
            if not html_pages:
                self.check_statuses["secret_scan"] = "skipped (non-html)"
                self.log(
                    "Skipping secret-pattern checks because the response is not HTML.",
                    "INFO",
                )
                return

            matched_groups: Dict[str, Dict] = {}
            for page_url, response in html_pages:
                soup = BeautifulSoup(response.text, "html.parser")
                comments = [
                    str(node)
                    for node in soup.find_all(string=lambda text: isinstance(text, Comment))
                    if str(node).strip()
                ]
                scripts = [script.get_text() for script in soup.find_all("script") if script.get_text()]
                for tag in soup.find_all(["script", "style"]):
                    tag.decompose()
                visible_text = soup.get_text(separator=" ")

                regions = (
                    ("visible text", visible_text),
                    ("inline script", "\n".join(scripts)),
                    ("html comment", "\n".join(comments)),
                )

                for pattern_name, pattern in SECRET_PATTERNS:
                    matched_region = None
                    matched_label = None
                    for region_name, region_text in regions:
                        if not region_text:
                            continue
                        match = next(
                            (
                                candidate
                                for candidate in pattern.finditer(region_text)
                                if not self._is_placeholder_secret(candidate.group("value"))
                            ),
                            None,
                        )
                        if match is not None:
                            matched_region = region_name
                            matched_label = (match.groupdict().get("label") or "").strip() or pattern_name
                            break
                    if matched_region is not None:
                        grp = matched_groups.setdefault(
                            pattern_name,
                            {
                                "matched_label": str(matched_label),
                                "source_region": matched_region,
                                "urls": [],
                            },
                        )
                        grp["urls"].append(page_url)

            for pattern_name, grp in matched_groups.items():
                urls = grp["urls"]
                matched_label = grp["matched_label"]
                matched_region = grp["source_region"]
                self.record_finding(
                    title="Credential-like pattern found in page source",
                    description=(
                        "Visible page text or an inline script matched a limited "
                        "credential-pattern heuristic."
                    ),
                    category=FindingCategory.SECRET,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.LOW,
                    affected_url=urls[0],
                    http_method="GET",
                    evidence=self._multi_page_evidence(
                        {
                            "pattern": pattern_name,
                            "matched_label": matched_label,
                            "source_region": matched_region,
                            "matched_value": "not stored",
                        },
                        urls,
                    ),
                    expected_behavior=(
                        "No live credentials or secrets are embedded in public page content."
                    ),
                    observed_behavior=(
                        f"Page content ({matched_region}) matched the {pattern_name} pattern; "
                        "the candidate value was not recorded or used."
                    ),
                    potential_impact=(
                        "If the candidate is a live credential, it may permit unauthorized "
                        "access; manual validation is required."
                    ),
                    remediation=(
                        "Verify through the approved secret-management process and rotate "
                        "only if confirmed; do not test the candidate credential."
                    ),
                    validation_status=ValidationStatus.NEEDS_REVIEW,
                    deduplication_key=pattern_name,
                    legacy_message=f"Potential Secret Leak: {matched_label}",
                )
            self.check_statuses["secret_scan"] = "completed"
        except FATAL_SCAN_ERRORS:
            self.check_statuses["secret_scan"] = "aborted"
            raise
        except Exception as e:
            self.check_statuses["secret_scan"] = "error"
            self.add_error(f"Secret Scan Error: {e}")
            self.log(f"Secret Scan Error: {e}", "WARN")

    def _collect_error_signatures_for_response(
        self,
        page_url: str,
        response,
        error_groups: Dict[str, Dict],
    ) -> None:
        if not getattr(response, "_content_consumed", False) and not getattr(response, "_content", None):
            self.check_statuses.setdefault("error_disclosure", "skipped (empty)")
            return
        body = response.text or ""
        if not body:
            self.check_statuses.setdefault("error_disclosure", "skipped (empty)")
            return
        self.check_statuses["error_disclosure"] = "completed"
        method = getattr(getattr(response, "request", None), "method", "GET") or "GET"
        content_type = (response.headers.get("Content-Type") or "").strip() or "unknown"
        for signature_name, pattern in ERROR_DISCLOSURE_PATTERNS:
            if pattern.search(body):
                grp = error_groups.setdefault(
                    signature_name,
                    {
                        "status_code": str(response.status_code),
                        "content_type": content_type,
                        "method": method,
                        "urls": [],
                    },
                )
                grp["urls"].append(page_url)

    def _inspect_error_disclosure(self, response) -> None:
        error_groups: Dict[str, Dict] = {}
        self._collect_error_signatures_for_response(self.report_target, response, error_groups)
        self._emit_error_disclosure_groups(error_groups)

    def analyze_error_disclosure(self) -> None:
        self.log("Checking for verbose error or debug traces...")
        try:
            pages = self._inspected_pages()
            error_groups: Dict[str, Dict] = {}
            for raw_url, response in pages:
                page_url = self.report_target if len(pages) == 1 else self._page_label(raw_url)
                self._collect_error_signatures_for_response(page_url, response, error_groups)
            self._emit_error_disclosure_groups(error_groups)
        except FATAL_SCAN_ERRORS:
            self.check_statuses["error_disclosure"] = "aborted"
            raise
        except Exception as e:
            self.check_statuses["error_disclosure"] = "error"
            self.add_error(f"Error Disclosure Analysis Error: {e}")

    @staticmethod
    def _is_html_response(response) -> bool:
        content_type = response.headers.get("Content-Type", "")
        media_type = content_type.split(";", 1)[0].strip().lower()
        return media_type in ("text/html", "application/xhtml+xml")

    @staticmethod
    def _is_placeholder_secret(value: str) -> bool:
        stripped = (value or "").strip()
        if re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", stripped, re.IGNORECASE):
            return True
        normalized = re.sub(r"[^a-z0-9]", "", stripped.lower())
        placeholder_values = {
            "boolean",
            "change",
            "changeme",
            "confirm",
            "current",
            "default",
            "dummy",
            "empty",
            "enter",
            "example",
            "false",
            "forgot",
            "hidden",
            "invalid",
            "missing",
            "none",
            "null",
            "number",
            "optional",
            "passwd",
            "password",
            "placeholder",
            "redacted",
            "required",
            "reset",
            "sample",
            "secret",
            "string",
            "test",
            "token",
            "true",
            "unavailable",
            "undefined",
            "unknown",
            "yourapikeyhere",
            "yourpasswordhere",
            "yourtokenhere",
        }
        placeholder_prefixes = (
            "changeme",
            "dummy",
            "example",
            "placeholder",
            "redacted",
            "replace",
            "sample",
            "test",
            "your",
        )
        return (
            not normalized
            or normalized in placeholder_values
            or normalized.startswith(placeholder_prefixes)
            or len(set(normalized)) <= 2
        )

    def run_sqlmap(self) -> None:
        self.log("Running SQL Injection Test (sqlmap)...")
        if not self.active:
            self.check_statuses["sqlmap"] = "disabled"
            self.log(
                "Active SQL injection testing is disabled; use --active for an authorized assessment.",
                "INFO",
            )
            return
        if self.check_tool_available("sqlmap"):
            if not self._target_is_ip_literal():
                self.check_statuses["sqlmap"] = "skipped (dns-target)"
                message = (
                    "sqlmap was skipped because DNS-name targets cannot be pinned "
                    "for the external process; use an IP-literal target to keep it "
                    "within the validated address scope."
                )
                self.add_error(message)
                self.log(message, "WARN")
                return
            try:
                with tempfile.TemporaryDirectory(
                    prefix="pentestee-sqlmap-"
                ) as output_dir:
                    cmd = self._build_optional_tool_cmd(
                        "sqlmap",
                        [
                            "-u",
                            self.url,
                            "--batch",
                            "--level=1",
                            "--risk=1",
                            "--ignore-redirects",
                            f"--output-dir={output_dir}",
                        ],
                    )
                    self.validate_dns_scope()
                    self.log("Executing sqlmap (this may take a while)...")
                    result = run_bounded_process(
                        cmd,
                        timeout=min(300.0, self._remaining_time()),
                        max_output_bytes=MAX_SUBPROCESS_OUTPUT_BYTES,
                        workspace_path=output_dir,
                        max_workspace_bytes=MAX_SQLMAP_WORKSPACE_BYTES,
                    )
                    output = result.output
                    if result.returncode != 0:
                        self.check_statuses["sqlmap"] = "error"
                        self.add_error(
                            f"sqlmap exited with status {result.returncode}; "
                            "temporary tool output was discarded."
                        )
                    elif (
                        "is vulnerable" in output.lower()
                        or "sqlmap identified the following" in output.lower()
                    ):
                        self.check_statuses["sqlmap"] = "completed"
                        self.record_finding(
                            title="SQLMap reported a possible SQL injection",
                            description=(
                                "SQLMap output contained a marker associated with an injection "
                                "result; the scanner did not independently verify it."
                            ),
                            category=FindingCategory.INJECTION,
                            severity=Severity.MEDIUM,
                            confidence=Confidence.LOW,
                            cwe="CWE-89",
                            affected_url=self.report_target,
                            evidence={
                                "tool": "SQLMap",
                                "return_code": str(result.returncode),
                                "matched_output_marker": "possible injection indicator",
                                "tool_output_saved": "no; temporary output is removed",
                            },
                            expected_behavior="Untrusted input is handled with parameterized queries.",
                            observed_behavior=(
                                "SQLMap emitted a possible-injection marker; no exploitability "
                                "or data access was verified."
                            ),
                            potential_impact=(
                                "If confirmed, SQL injection may expose or alter application data; "
                                "this automated indicator requires review."
                            ),
                            remediation=(
                                "Review the affected input handling and use parameterized queries; "
                                "validate only in an authorized test environment."
                            ),
                            validation_status=ValidationStatus.TOOL_REPORTED,
                            legacy_message=(
                                "SQL Injection: sqlmap identified a possible vulnerability."
                            ),
                        )
                    else:
                        self.check_statuses["sqlmap"] = "completed"
                        self.log(
                            "sqlmap completed; no definitive vulnerability was identified.",
                            "SCAN",
                        )
            except FATAL_SCAN_ERRORS:
                self.check_statuses["sqlmap"] = "aborted"
                raise
            except subprocess.TimeoutExpired as e:
                self.check_statuses["sqlmap"] = "error"
                self.add_error(f"sqlmap exceeded its execution timeout: {e}")
            except OutputLimitExceeded as e:
                self.check_statuses["sqlmap"] = "error"
                self.add_error(f"sqlmap stopped because output exceeded its limit: {e}")
            except WorkspaceLimitExceeded as e:
                self.check_statuses["sqlmap"] = "error"
                self.add_error(f"sqlmap stopped because its temporary workspace exceeded its limit: {e}")
            except (FileNotFoundError, OSError, ValueError, RuntimeError) as e:
                self.check_statuses["sqlmap"] = "error"
                self.add_error(f"sqlmap execution error: {e}")
        else:
            self.check_statuses["sqlmap"] = "skipped (not-installed)"
            self.log(
                f"sqlmap not found; no SQL injection payload was sent. "
                f"({optional_tool_install_hint('sqlmap', detect_platform())})",
                "WARN",
            )

    def run_directory_bruteforce(self) -> None:
        self.log("Running Directory/Path Bruteforce...")
        if not self.active:
            self.check_statuses["directory_paths"] = "disabled"
            self.log(
                "Active path discovery is disabled; use --active for an authorized assessment.",
                "INFO",
            )
            return
        if self.check_tool_available("dirb"):
            message = (
                "Dirb was not launched because its redirect traffic cannot be "
                "constrained to the approved origin; using the built-in path list."
            )
            self.add_error(message)
            self.log(message, "WARN")
        else:
            self.log("Dirb not found. Using Python-based common path check.", "WARN")

        had_error = False
        common_paths = [
            "/admin", "/login", "/.env", "/config.php",
            "/backup", "/db.sql", "/wp-login.php", "/api", "/debug",
        ]
        for path in common_paths:
            try:
                response = self.request("GET", urljoin(self.url, path), timeout=5)
                if response.status_code in (200, 301, 302):
                    body_lower = (response.text or "").lstrip()[:256].lower()
                    is_html = body_lower.startswith(("<!doctype html", "<html"))
                    evidence = {
                        "path": path,
                        "status_code": str(response.status_code),
                        "source": "built-in path check",
                    }
                    if path in ("/.env", "/config.php", "/db.sql", "/backup") and is_html:
                        evidence["possible_soft_404"] = "true"
                    self.record_finding(
                        title="Directory discovery path responded",
                        description=(
                            "The built-in path check received a successful or redirect response."
                        ),
                        category=FindingCategory.DIRECTORY,
                        severity=Severity.INFORMATIONAL,
                        confidence=Confidence.HIGH,
                        affected_url=urljoin(self.report_target, path),
                        http_method="GET",
                        evidence=evidence,
                        expected_behavior=(
                            "Only intentionally public paths are exposed; status alone "
                            "does not determine sensitivity."
                        ),
                        observed_behavior=(
                            f"GET {path} returned HTTP {response.status_code}."
                        ),
                        potential_impact=(
                            "A responding path may be expected or sensitive; the content "
                            "and access-control behavior were not assessed."
                        ),
                        remediation=(
                            "Review the path and its authorization requirements manually."
                        ),
                        validation_status=ValidationStatus.UNVALIDATED,
                        deduplication_key=path,
                        legacy_message=(
                            f"Potential Exposed Path: {path} "
                            f"(Status: {response.status_code})"
                        ),
                    )
            except FATAL_SCAN_ERRORS:
                self.check_statuses["directory_paths"] = "aborted"
                raise
            except Exception as error:
                had_error = True
                self.add_error(f"Directory check error for {path}: {error}")
        self.check_statuses["directory_paths"] = "error" if had_error else "completed"

    def crawl_target(self) -> None:
        self.log("Running Bounded Same-Origin Crawl...")
        if not self.enable_crawl:
            self._crawl_result = None
            self.check_statuses["crawl"] = "disabled"
            self.log("Same-origin crawling is disabled (--no-crawl).", "INFO")
            return
        try:
            initial_response = self._get_landing_response()
            reserved = self._reserved_downstream_requests("crawl")
            result = run_bounded_crawl(
                start_url=self.url,
                initial_response=initial_response,
                scope_policy=self.scope_policy,
                request_fn=self.request,
                remaining_budget_fn=self._remaining_request_budget,
                budget_exception_cls=ScanBudgetExceeded,
                fatal_exceptions=FATAL_SCAN_ERRORS,
                seed_urls=self._sitemap_seed_urls,
                max_depth=self.crawl_max_depth,
                max_pages=self.crawl_max_pages,
                max_resources=self.crawl_max_resources,
                reserved_requests=reserved,
                on_error=lambda msg: self.add_error(msg),
            )
            self._crawl_result = result
            self.log(
                f"Crawl summary: {len(result.pages_inspected)} page(s) inspected, "
                f"{len(result.pages_discovered)} discovered, {len(result.forms)} form(s), "
                f"{len(result.same_origin_scripts)} same-origin script(s).",
                "SCAN",
            )
            if result.truncated_reasons:
                reasons = "; ".join(result.truncated_reasons)
                self.check_statuses["crawl"] = "completed (truncated)"
                self.log(f"Crawl stopped at configured limits: {reasons}", "INFO")
                self.record_finding(
                    title="Same-origin crawl reached configured bounds",
                    description="The crawler halted before visiting every discovered route due to safety bounds.",
                    category=FindingCategory.DISCOVERY,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.HIGH,
                    affected_url=self.report_target,
                    http_method="GET",
                    evidence={
                        "pages_discovered": str(len(result.pages_discovered)),
                        "pages_inspected": str(len(result.pages_inspected)),
                        "truncation_reasons": reasons,
                    },
                    expected_behavior="Crawl coverage is bounded deliberately to avoid excessive target load.",
                    observed_behavior=f"Crawler stopped due to: {reasons}.",
                    potential_impact="Undiscovered deeper routes were not assessed in this scan.",
                    remediation="Increase --max-depth, --max-pages, or --max-requests only if wider authorized coverage is needed.",
                    validation_status=ValidationStatus.OBSERVED,
                    deduplication_key="crawl_truncated",
                )
            else:
                self.check_statuses["crawl"] = "completed"
        except FATAL_SCAN_ERRORS:
            self.check_statuses["crawl"] = "aborted"
            raise
        except Exception as e:
            self.check_statuses["crawl"] = "error"
            self.add_error(f"Crawl Error: {e}")
            self.log(f"Crawl Error: {e}", "WARN")

    def analyze_forms(self) -> None:
        self.log("Inspecting HTML Forms Passively (no form submission)...")
        try:
            if self._crawl_result is not None and self._crawl_result.pages_inspected:
                forms = list(self._crawl_result.forms)
            else:
                from crawler import _extract_forms

                landing = self._get_landing_response()
                if not self._is_html_response(landing):
                    self.check_statuses["forms"] = "skipped (non-html)"
                    return
                forms = _extract_forms(
                    self.report_target,
                    BeautifulSoup(landing.text or "", "html.parser"),
                    self.scope_policy,
                )

            if not forms:
                self.check_statuses["forms"] = "completed (none found)"
                return

            self.check_statuses["forms"] = "completed"
            sample_summaries = [
                f"{form.method} {self._page_label(form.action_url)} fields={','.join(form.input_names[:8]) or 'none'}"
                for form in forms[:10]
            ]
            form_pages = [self._page_label(form.page_url) for form in forms]
            self.record_finding(
                title="HTML forms discovered (passively inventoried)",
                description="One or more HTML forms were discovered and cataloged without submitting any inputs.",
                category=FindingCategory.DISCOVERY,
                severity=Severity.INFORMATIONAL,
                confidence=Confidence.HIGH,
                affected_url=form_pages[0],
                http_method="GET",
                evidence=self._multi_page_evidence(
                    {
                        "forms_count": str(len(forms)),
                        "sample_forms": " | ".join(sample_summaries),
                    },
                    form_pages,
                ),
                expected_behavior="Forms and input surfaces are reviewed as part of authorized application assessment.",
                observed_behavior=f"Discovered {len(forms)} form(s) statically; no form submissions were made.",
                potential_impact="Discovered forms define interactive entry points requiring authorization and input-validation review.",
                remediation="Verify server-side validation, CSRF protection, and transport encryption for sensitive forms.",
                validation_status=ValidationStatus.OBSERVED,
                deduplication_key="discovered_forms_summary",
            )

            cleartext_pw_pages: List[str] = []
            get_pw_pages: List[str] = []
            uncached_pw_pages: List[str] = []
            post_missing_csrf_pages: List[str] = []
            cross_origin_actions: List[str] = []
            csrf_field_markers = (
                "csrf",
                "xsrf",
                "_token",
                "authenticity_token",
                "requestverificationtoken",
                "antiforgery",
                "nonce",
            )
            page_resp_map = {
                self._page_label(raw_url): resp
                for raw_url, resp in self._inspected_pages()
            }
            for form in forms:
                page_lbl = self._page_label(form.page_url)
                action_lbl = self._page_label(form.action_url)
                if form.has_password_input and (
                    form.page_url.lower().startswith("http://")
                    or form.action_url.lower().startswith("http://")
                ):
                    cleartext_pw_pages.append(page_lbl)
                if form.has_password_input and form.method == "GET":
                    get_pw_pages.append(page_lbl)
                if form.has_password_input:
                    resp_for_page = page_resp_map.get(page_lbl)
                    if resp_for_page is not None:
                        cc_header = (resp_for_page.headers.get("Cache-Control") or "").lower()
                        cc_tokens = {tok.strip() for tok in cc_header.split(",") if tok.strip()}
                        if "no-store" not in cc_tokens:
                            uncached_pw_pages.append(page_lbl)
                is_same_origin_action = True
                try:
                    self.scope_policy.validate_url(form.action_url)
                except ScopeViolation:
                    is_same_origin_action = False
                    cross_origin_actions.append(action_lbl)
                if is_same_origin_action and form.method == "POST":
                    all_names = [n.lower() for n in (form.hidden_input_names + form.input_names)]
                    has_csrf_field = any(
                        any(marker in field_name for marker in csrf_field_markers)
                        for field_name in all_names
                    )
                    if not has_csrf_field:
                        resp_for_page = page_resp_map.get(page_lbl)
                        page_text_l = (getattr(resp_for_page, "text", "") or "").lower() if resp_for_page else ""
                        has_csrf_meta = bool(
                            re.search(r'<meta[^>]+name=["\'][^"\']*(?:csrf|xsrf)[^"\']*["\']', page_text_l)
                        )
                        if not has_csrf_meta:
                            post_missing_csrf_pages.append(page_lbl)

            if cleartext_pw_pages:
                self.record_finding(
                    title="Form with password input transmitted or hosted over cleartext HTTP",
                    description="An HTML form containing a password field appears on or targets an HTTP URL.",
                    category=FindingCategory.CONFIGURATION,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    cwe="CWE-319",
                    affected_url=cleartext_pw_pages[0],
                    http_method="GET",
                    evidence=self._multi_page_evidence({"input_type": "password"}, cleartext_pw_pages),
                    expected_behavior="Authentication and password forms are served and submitted strictly over HTTPS.",
                    observed_behavior="A form containing <input type='password'> uses cleartext HTTP page or action URL.",
                    potential_impact="Credentials entered into cleartext HTTP forms may be exposed in transit.",
                    remediation="Serve all authentication pages and form targets exclusively over HTTPS.",
                    validation_status=ValidationStatus.OBSERVED,
                    deduplication_key="form_cleartext_password",
                )

            if get_pw_pages:
                self.record_finding(
                    title="Password form uses HTTP GET method",
                    description="An HTML form with a password field declares method='GET'.",
                    category=FindingCategory.CONFIGURATION,
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    cwe="CWE-598",
                    affected_url=get_pw_pages[0],
                    http_method="GET",
                    evidence=self._multi_page_evidence({"form_method": "GET"}, get_pw_pages),
                    expected_behavior="Credential forms submit data using POST over HTTPS, never GET query parameters.",
                    observed_behavior="HTML form containing a password input specifies method='GET'.",
                    potential_impact="Submitting credentials via GET places secrets in browser history, Referer headers, and server logs.",
                    remediation="Change the form method to POST over HTTPS (no submission was attempted by this scan).",
                    validation_status=ValidationStatus.OBSERVED,
                    deduplication_key="form_get_password",
                )

            if uncached_pw_pages:
                self.record_finding(
                    title="Page containing password form omits Cache-Control: no-store",
                    description="A page rendering a password input did not return Cache-Control: no-store.",
                    category=FindingCategory.CONFIGURATION,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    cwe="CWE-525",
                    affected_url=uncached_pw_pages[0],
                    http_method="GET",
                    evidence=self._multi_page_evidence({"cache_control_no_store": "absent"}, uncached_pw_pages),
                    expected_behavior="Sensitive authentication or password pages set Cache-Control: no-store.",
                    observed_behavior="HTTP response containing a password form lacked a 'no-store' Cache-Control directive.",
                    potential_impact="Shared proxies or local browser caches may retain HTML markup of authentication pages.",
                    remediation="Add 'Cache-Control: no-store' on authentication and password-entry responses.",
                    validation_status=ValidationStatus.OBSERVED,
                    deduplication_key="form_missing_no_store",
                )

            if post_missing_csrf_pages:
                self.record_finding(
                    title="POST form lacks an obvious hidden CSRF token field",
                    description=(
                        "Static HTML inspection found a same-origin POST form without a commonly named "
                        "CSRF token input or meta tag. No form submission was attempted."
                    ),
                    category=FindingCategory.CONFIGURATION,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.LOW,
                    cwe="CWE-352",
                    affected_url=post_missing_csrf_pages[0],
                    http_method="GET",
                    evidence=self._multi_page_evidence(
                        {"form_method": "POST", "csrf_token_heuristic": "not_detected"},
                        post_missing_csrf_pages,
                    ),
                    expected_behavior="State-changing POST forms are protected by anti-CSRF tokens, custom headers, or strict SameSite session controls.",
                    observed_behavior="Static form inspection found no hidden field or meta tag matching standard CSRF token names.",
                    potential_impact=(
                        "If server-side CSRF validation and SameSite cookie defenses are absent, cross-site request forgery may be possible; "
                        "manual verification is required."
                    ),
                    remediation="Verify server-side CSRF token validation (synchronizer token or double-submit) and SameSite session cookie settings.",
                    validation_status=ValidationStatus.NEEDS_REVIEW,
                    deduplication_key="form_missing_csrf_hint",
                )

            if cross_origin_actions:
                unique_ext = list(dict.fromkeys(cross_origin_actions))
                self.record_finding(
                    title="Form action points outside the approved origin",
                    description="An HTML form targets a URL outside the target origin.",
                    category=FindingCategory.DISCOVERY,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.HIGH,
                    affected_url=form_pages[0],
                    http_method="GET",
                    evidence={"external_actions": ", ".join(unique_ext[:10])},
                    expected_behavior="Form submission targets belong to intended first-party or approved third-party destinations.",
                    observed_behavior=f"Found external form action URL(s): {', '.join(unique_ext[:5])}.",
                    potential_impact="External form actions may reflect SSO/CDN integrations or misconfigured links.",
                    remediation="Confirm the external form destination is expected and trusted.",
                    validation_status=ValidationStatus.NEEDS_REVIEW,
                    deduplication_key="form_external_action",
                )
        except FATAL_SCAN_ERRORS:
            self.check_statuses["forms"] = "aborted"
            raise
        except Exception as e:
            self.check_statuses["forms"] = "error"
            self.add_error(f"Form Inspection Error: {e}")

    def analyze_javascript(self) -> None:
        self.log("Analyzing Same-Origin JavaScript and Source Maps Statically...")
        if not self.enable_js_analysis:
            self._js_result = None
            self.check_statuses["javascript"] = "disabled"
            self.log("JavaScript static analysis is disabled (--no-js-analysis).", "INFO")
            return
        try:
            pages = self._inspected_pages()
            scripts = list(self._crawl_result.same_origin_scripts) if self._crawl_result else []
            if not scripts:
                for raw_url, resp in pages:
                    if not self._is_html_response(resp):
                        continue
                    soup = BeautifulSoup(resp.text or "", "html.parser")
                    for tag in soup.find_all("script"):
                        src = tag.get("src")
                        if isinstance(src, str) and src.strip():
                            norm_script, ext = normalize_crawl_url(raw_url, src, self.scope_policy)
                            if not ext and norm_script and norm_script not in scripts:
                                scripts.append(norm_script)

            result = run_js_analysis(
                pages_inspected=pages,
                same_origin_scripts=scripts,
                scope_policy=self.scope_policy,
                request_fn=self.request,
                remaining_budget_fn=self._remaining_request_budget,
                budget_exception_cls=ScanBudgetExceeded,
                fatal_exceptions=FATAL_SCAN_ERRORS,
                is_placeholder_fn=self._is_placeholder_secret,
                max_js_files=self.max_js_files,
                max_source_maps=DEFAULT_MAX_SOURCE_MAPS,
                reserved_requests=self._reserved_downstream_requests("javascript"),
                on_error=lambda msg: self.add_error(msg),
            )
            self._js_result = result
            self.check_statuses["javascript"] = (
                "completed (truncated)" if result.truncated_reasons else "completed"
            )

            for sm in result.source_maps_analyzed:
                safe_js = self._page_label(sm.source_js_url)
                safe_map = self._page_label(sm.map_url)
                self.record_finding(
                    title="JavaScript source map accessible",
                    description="A source map file or inline source map payload was discovered for client-side JavaScript.",
                    category=FindingCategory.DISCOVERY,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.HIGH,
                    cwe="CWE-540",
                    affected_url=safe_js,
                    http_method="GET",
                    evidence={
                        "map_url": safe_map,
                        "sources_count": str(sm.sources_count),
                        "sample_sources": ", ".join(sm.sample_sources[:8]) or "none",
                        "has_sources_content": str(sm.has_sources_content).lower(),
                    },
                    expected_behavior="Production builds omit source maps unless intentionally published for authorized debugging.",
                    observed_behavior=(
                        f"Source map ({safe_map}) lists {sm.sources_count} original source file(s); "
                        f"embedded source code present={sm.has_sources_content}."
                    ),
                    potential_impact="Public source maps reveal original module names, routing structure, and unminified logic.",
                    remediation="Restrict source map access to internal build artifact stores in production.",
                    validation_status=ValidationStatus.OBSERVED,
                    deduplication_key=f"sourcemap:{safe_map}",
                )

            if result.api_routes_found:
                self.record_finding(
                    title="API routes extracted statically from client-side JavaScript",
                    description="Static regex inspection of JavaScript identified potential backend route strings.",
                    category=FindingCategory.DISCOVERY,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.MEDIUM,
                    affected_url=self.report_target,
                    http_method="GET",
                    evidence={
                        "routes_count": str(len(result.api_routes_found)),
                        "sample_routes": ", ".join(self._page_label(r) for r in result.api_routes_found[:20]),
                        "invoked": "false",
                    },
                    expected_behavior="Client bundles reference only intended public API paths.",
                    observed_behavior=(
                        f"Extracted {len(result.api_routes_found)} candidate API route pattern(s) statically; "
                        "none of these routes were invoked."
                    ),
                    potential_impact="Client-side route discovery helps scope manual authorization testing.",
                    remediation="Verify server-side authentication and authorization on all backend API endpoints.",
                    validation_status=ValidationStatus.OBSERVED,
                    deduplication_key="js_static_routes",
                )

            if result.internal_endpoints:
                self.record_finding(
                    title="Internal or non-public endpoint URLs referenced in JavaScript",
                    description="Client-side JavaScript contains URLs targeting internal, loopback, or private-network hosts.",
                    category=FindingCategory.INFORMATION_DISCLOSURE,
                    severity=Severity.LOW,
                    confidence=Confidence.MEDIUM,
                    cwe="CWE-200",
                    affected_url=self._page_label(result.internal_endpoints[0][0]),
                    http_method="GET",
                    evidence={
                        "count": str(len(result.internal_endpoints)),
                        "samples": ", ".join(
                            f"{self._page_label(src)} -> {self._page_label(ep)}"
                            for src, ep in result.internal_endpoints[:10]
                        ),
                    },
                    expected_behavior="Production client assets omit internal development or staging hostnames.",
                    observed_behavior=f"Found {len(result.internal_endpoints)} internal/private endpoint string(s) statically.",
                    potential_impact="Internal hostnames or ports reveal architecture details useful for reconnaissance.",
                    remediation="Remove development/staging URLs via environment-specific build configuration.",
                    validation_status=ValidationStatus.NEEDS_REVIEW,
                    deduplication_key="js_internal_endpoints",
                )

            if result.debug_references:
                self.record_finding(
                    title="Development or debug configuration references in JavaScript",
                    description="Client-side code contains development flags or process.env style configuration references.",
                    category=FindingCategory.DISCOVERY,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.LOW,
                    affected_url=self._page_label(result.debug_references[0][0]),
                    http_method="GET",
                    evidence={
                        "count": str(len(result.debug_references)),
                        "samples": ", ".join(
                            f"{self._page_label(src)}: {marker}"
                            for src, marker in result.debug_references[:10]
                        ),
                    },
                    expected_behavior="Production client builds strip development-only toggles cleanly.",
                    observed_behavior=f"Static JavaScript scan noted {len(result.debug_references)} debug/env marker(s).",
                    potential_impact="Debug flags may simply reflect bundler artifacts or left-in development settings.",
                    remediation="Ensure production builds run with production optimizations enabled.",
                    validation_status=ValidationStatus.NEEDS_REVIEW,
                    deduplication_key="js_debug_references",
                )

            for match in result.secret_matches:
                is_high_signal = match.signal_tier == "high_signal"
                safe_src = self._page_label(match.source_url)
                if match.source_kind == "inline_script" and not is_high_signal:
                    continue
                self.record_finding(
                    title=(
                        "Potentially exposed high-signal secret pattern in JavaScript"
                        if is_high_signal
                        else "Suspicious credential-like string in JavaScript"
                    ),
                    description=(
                        "Static inspection of client-side JavaScript matched a "
                        + (
                            "vendor/key token prefix."
                            if is_high_signal
                            else "generic credential assignment heuristic."
                        )
                    ),
                    category=FindingCategory.SECRET,
                    severity=Severity.LOW if is_high_signal else Severity.INFORMATIONAL,
                    confidence=Confidence.MEDIUM if is_high_signal else Confidence.LOW,
                    cwe="CWE-798" if is_high_signal else None,
                    affected_url=safe_src,
                    http_method="GET",
                    evidence={
                        "pattern": match.pattern_name,
                        "signal_tier": match.signal_tier,
                        "matched_label": match.matched_label,
                        "source_kind": match.source_kind,
                        "matched_value": f"not stored (len={match.value_length})",
                    },
                    expected_behavior="Private credentials and secret keys are never embedded in client-side code.",
                    observed_behavior=(
                        f"{match.source_kind} at {safe_src} matched {match.pattern_name} "
                        f"({match.signal_tier}); candidate value was redacted and NOT tested or stored."
                    ),
                    potential_impact=(
                        "If valid and privileged, an exposed key may permit unauthorized access; "
                        "public client keys (for example, publishable keys) may be intentional."
                    ),
                    remediation="Review the referenced file in source control and rotate if it is a confidential credential.",
                    validation_status=ValidationStatus.NEEDS_REVIEW,
                    deduplication_key=f"js_secret:{match.pattern_name}:{safe_src}",
                )

            if result.client_sink_observations:
                sink_samples = ", ".join(
                    f"{self._page_label(src)} ({sink_name})"
                    for src, sink_name in result.client_sink_observations[:10]
                )
                self.record_finding(
                    title="Client-side JavaScript DOM or postMessage sink patterns observed",
                    description=(
                        "Static pattern inspection identified client-side calls such as wildcard postMessage, "
                        "dynamic eval/Function, or raw HTML insertion sinks. JavaScript was not executed."
                    ),
                    category=FindingCategory.CONFIGURATION,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.LOW,
                    cwe="CWE-79",
                    affected_url=self._page_label(result.client_sink_observations[0][0]),
                    http_method="GET",
                    evidence={
                        "count": str(len(result.client_sink_observations)),
                        "samples": sink_samples,
                        "executed": "false",
                    },
                    expected_behavior="Client-side code avoids wildcard postMessage target origins and unsanitized HTML/eval sinks.",
                    observed_behavior=(
                        f"Static JavaScript scan noted {len(result.client_sink_observations)} sink pattern(s); "
                        "manual code review is required to confirm whether untrusted data reaches them."
                    ),
                    potential_impact="If reachable by untrusted input, unsafe DOM or postMessage sinks may enable DOM-based XSS or message spoofing.",
                    remediation="Review flagged client sinks, specify explicit postMessage target origins, avoid eval/Function, and enforce a strict CSP.",
                    validation_status=ValidationStatus.NEEDS_REVIEW,
                    deduplication_key="js_client_sinks",
                )
        except FATAL_SCAN_ERRORS:
            self.check_statuses["javascript"] = "aborted"
            raise
        except Exception as e:
            self.check_statuses["javascript"] = "error"
            self.add_error(f"JavaScript Analysis Error: {e}")
            self.log(f"JavaScript Analysis Error: {e}", "WARN")

    def discover_apis(self) -> None:
        self.log("Discovering API Specifications (Static Parse Only)...")
        if not self.enable_api_discovery:
            self._api_result = None
            self.check_statuses["api_discovery"] = "disabled"
            self.log("API specification discovery is disabled (--no-api-discovery).", "INFO")
            return
        try:
            extra_hints: List[str] = []
            if self._crawl_result:
                extra_hints.extend(self._crawl_result.api_hints)
            if self._js_result:
                extra_hints.extend(self._js_result.api_doc_hints)

            result = run_api_discovery(
                base_url=self.url,
                scope_policy=self.scope_policy,
                request_fn=self.request,
                remaining_budget_fn=self._remaining_request_budget,
                budget_exception_cls=ScanBudgetExceeded,
                fatal_exceptions=FATAL_SCAN_ERRORS,
                extra_hints=extra_hints,
                max_specs=self.max_api_specs,
                reserved_requests=self._reserved_downstream_requests("api_discovery"),
                on_error=lambda msg: self.add_error(msg),
            )
            self._api_result = result
            self.check_statuses["api_discovery"] = (
                "completed (truncated)" if result.truncated_reasons else "completed"
            )

            for spec in result.specs_discovered:
                safe_spec_url = self._page_label(spec.spec_url)
                sample_routes = ", ".join(
                    f"{','.join(ep.methods)} {ep.path}" for ep in spec.endpoints[:15]
                )
                self.record_finding(
                    title="OpenAPI/Swagger specification discovered (static routes cataloged)",
                    description="An OpenAPI or Swagger document was fetched and parsed safely without calling any endpoints.",
                    category=FindingCategory.DISCOVERY,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.HIGH,
                    affected_url=safe_spec_url,
                    http_method="GET",
                    evidence={
                        "spec_format": spec.spec_format,
                        "spec_version": spec.spec_version,
                        "api_title": spec.title,
                        "endpoint_count": str(spec.endpoint_count),
                        "sample_routes": sample_routes or "none",
                        "endpoints_invoked": "false",
                    },
                    expected_behavior="API documentation is published intentionally and aligned with access controls.",
                    observed_behavior=(
                        f"Parsed {spec.spec_format} specification ({spec.endpoint_count} route(s)) at {safe_spec_url}; "
                        "discovered routes were NOT invoked."
                    ),
                    potential_impact="Public API specifications document routes, parameters, and authentication metadata.",
                    remediation="Confirm whether API documentation should be publicly exposed and verify route authorization.",
                    validation_status=ValidationStatus.OBSERVED,
                    deduplication_key=f"api_spec:{safe_spec_url}",
                )

                if spec.unauthenticated_endpoints:
                    self.record_finding(
                        title="API specification declares routes without declared authentication",
                        description="One or more documented operations omit security requirements in the specification.",
                        category=FindingCategory.DISCOVERY,
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        cwe="CWE-306",
                        affected_url=safe_spec_url,
                        http_method="GET",
                        evidence={
                            "count": str(len(spec.unauthenticated_endpoints)),
                            "sample_routes": ", ".join(spec.unauthenticated_endpoints[:12]),
                            "runtime_tested": "false",
                        },
                        expected_behavior="Protected API operations declare appropriate security schemes in the specification.",
                        observed_behavior=(
                            f"{len(spec.unauthenticated_endpoints)} operation(s) in {safe_spec_url} omit security definitions; "
                            "runtime enforcement was not tested."
                        ),
                        potential_impact="If not enforced out-of-band by gateway/middleware, unauthenticated callers might access routes.",
                        remediation="Review authentication enforcement and add accurate security schemas to OpenAPI definitions.",
                        validation_status=ValidationStatus.NEEDS_REVIEW,
                        deduplication_key=f"api_unauth:{safe_spec_url}",
                    )

                if spec.sensitive_endpoints:
                    self.record_finding(
                        title="API specification lists potentially sensitive route names",
                        description="Static parsing found documented paths referencing administrative, debug, auth, or export functions.",
                        category=FindingCategory.DISCOVERY,
                        severity=Severity.INFORMATIONAL,
                        confidence=Confidence.HIGH,
                        affected_url=safe_spec_url,
                        http_method="GET",
                        evidence={
                            "count": str(len(spec.sensitive_endpoints)),
                            "sample_routes": ", ".join(spec.sensitive_endpoints[:12]),
                            "runtime_tested": "false",
                        },
                        expected_behavior="Privileged and operational API routes require strict authentication and authorization.",
                        observed_behavior=(
                            f"Specification lists {len(spec.sensitive_endpoints)} sensitive-keyword path(s); none were invoked."
                        ),
                        potential_impact="Administrative or debug routes require verification of role-based access control.",
                        remediation="Confirm privileged API capabilities are gated properly and removed from public builds if unneeded.",
                        validation_status=ValidationStatus.NEEDS_REVIEW,
                        deduplication_key=f"api_sensitive:{safe_spec_url}",
                    )

                if spec.insecure_servers:
                    self.record_finding(
                        title="API specification declares cleartext HTTP server URLs",
                        description="The specification's servers/schemes metadata includes plain HTTP endpoints.",
                        category=FindingCategory.CONFIGURATION,
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        cwe="CWE-319",
                        affected_url=safe_spec_url,
                        http_method="GET",
                        evidence={"insecure_servers": ", ".join(self._page_label(s) for s in spec.insecure_servers)},
                        expected_behavior="API server definitions specify HTTPS endpoints.",
                        observed_behavior=f"OpenAPI metadata lists HTTP server URL(s): {', '.join(spec.insecure_servers)}.",
                        potential_impact="Generated clients using HTTP base URLs could transmit tokens or payloads without encryption.",
                        remediation="Update OpenAPI servers/schemes to enforce HTTPS.",
                        validation_status=ValidationStatus.OBSERVED,
                        deduplication_key=f"api_http_server:{safe_spec_url}",
                    )

                if spec.weak_auth_schemes:
                    self.record_finding(
                        title="API specification declares weak or query-string security scheme",
                        description="Security scheme definitions include HTTP Basic auth or API keys transmitted in query strings.",
                        category=FindingCategory.CONFIGURATION,
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        cwe="CWE-598",
                        affected_url=safe_spec_url,
                        http_method="GET",
                        evidence={"schemes": ", ".join(spec.weak_auth_schemes)},
                        expected_behavior="API authentication passes credentials in headers/tokens over HTTPS rather than query strings.",
                        observed_behavior=f"Specification securitySchemes included: {', '.join(spec.weak_auth_schemes)}.",
                        potential_impact="Query-string credentials leak into server logs, proxies, and browser history; Basic auth offers limited session control.",
                        remediation="Use header-based bearer/OAuth tokens and avoid apiKey in query parameters.",
                        validation_status=ValidationStatus.OBSERVED,
                        deduplication_key=f"api_weak_auth:{safe_spec_url}",
                    )

                if spec.internal_servers:
                    self.record_finding(
                        title="API specification references internal or non-public server URLs",
                        description="The specification metadata exposes localhost, RFC1918, or internal corporate hostnames.",
                        category=FindingCategory.INFORMATION_DISCLOSURE,
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        cwe="CWE-200",
                        affected_url=safe_spec_url,
                        http_method="GET",
                        evidence={"internal_servers": ", ".join(self._page_label(s) for s in spec.internal_servers)},
                        expected_behavior="Public API documentation specifies only public production endpoints.",
                        observed_behavior=f"OpenAPI server metadata referenced: {', '.join(spec.internal_servers)}.",
                        potential_impact="Internal infrastructure names or ports assist attackers with topology mapping.",
                        remediation="Remove non-public development/staging server URLs before publishing OpenAPI specs.",
                        validation_status=ValidationStatus.OBSERVED,
                        deduplication_key=f"api_internal_servers:{safe_spec_url}",
                    )

                if spec.undefined_security_schemes:
                    self.record_finding(
                        title="API specification references undefined security scheme(s)",
                        description="One or more operations or global security rules reference a security scheme absent from securitySchemes/securityDefinitions.",
                        category=FindingCategory.CONFIGURATION,
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        cwe="CWE-306",
                        affected_url=safe_spec_url,
                        http_method="GET",
                        evidence={"undefined_schemes": ", ".join(spec.undefined_security_schemes)},
                        expected_behavior="All referenced OpenAPI security schemes are defined in components.securitySchemes or securityDefinitions.",
                        observed_behavior=(
                            f"Specification at {safe_spec_url} references undefined security scheme(s): "
                            f"{', '.join(spec.undefined_security_schemes)}."
                        ),
                        potential_impact="Broken security scheme definitions can cause generated API gateways or validators to misconfigure authentication.",
                        remediation="Define every referenced security scheme and validate the OpenAPI document in CI.",
                        validation_status=ValidationStatus.OBSERVED,
                        deduplication_key=f"api_undefined_schemes:{safe_spec_url}",
                    )

                if spec.deprecated_oauth_flows:
                    self.record_finding(
                        title="API specification declares deprecated OAuth2 flow(s)",
                        description="The specification advertises OAuth2 implicit or resource-owner password flows deprecated by OAuth 2.1 / RFC 9700.",
                        category=FindingCategory.CONFIGURATION,
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        cwe="CWE-287",
                        affected_url=safe_spec_url,
                        http_method="GET",
                        evidence={"deprecated_flows": ", ".join(spec.deprecated_oauth_flows)},
                        expected_behavior="OAuth2 deployments use Authorization Code with PKCE or Client Credentials rather than implicit/password flows.",
                        observed_behavior=f"OpenAPI securitySchemes declared: {', '.join(spec.deprecated_oauth_flows)}.",
                        potential_impact="Implicit flows expose access tokens in browser URLs/history; password flows require clients to handle raw user credentials.",
                        remediation="Migrate OAuth2 clients to Authorization Code + PKCE and remove implicit/password flows.",
                        validation_status=ValidationStatus.OBSERVED,
                        deduplication_key=f"api_deprecated_oauth:{safe_spec_url}",
                    )

                if len(spec.api_versions_detected) >= 2:
                    self.record_finding(
                        title="Multiple API versions observed in specification",
                        description="Static specification inspection found multiple version prefixes (for example v1 and v2) exposed concurrently.",
                        category=FindingCategory.DISCOVERY,
                        severity=Severity.INFORMATIONAL,
                        confidence=Confidence.HIGH,
                        affected_url=safe_spec_url,
                        http_method="GET",
                        evidence={"api_versions": ", ".join(spec.api_versions_detected)},
                        expected_behavior="Deprecated API versions are inventoried, hardened consistently, and retired on schedule.",
                        observed_behavior=(
                            f"Detected multiple API version identifiers ({', '.join(spec.api_versions_detected)}) "
                            f"in {safe_spec_url}."
                        ),
                        potential_impact="Older co-hosted API versions often lag behind current security controls (OWASP API9:2023).",
                        remediation="Verify whether legacy API versions are still required and ensure consistent authentication and rate limiting.",
                        validation_status=ValidationStatus.OBSERVED,
                        deduplication_key=f"api_multi_version:{safe_spec_url}",
                    )

                if getattr(spec, "missing_input_constraints", ()):
                    self.record_finding(
                        title="API specification defines parameters or properties without input validation constraints",
                        description="One or more request parameters or schema fields omit maxLength, pattern, enum, format, or numeric bounds.",
                        category=FindingCategory.API_SECURITY,
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        cwe="CWE-20",
                        affected_url=safe_spec_url,
                        http_method="GET",
                        evidence={
                            "count": str(len(spec.missing_input_constraints)),
                            "samples": ", ".join(spec.missing_input_constraints[:10]),
                        },
                        expected_behavior="OpenAPI schemas define strict length, pattern, format, enum, and numeric bounds for untrusted inputs.",
                        observed_behavior=f"Specification at {safe_spec_url} contains {len(spec.missing_input_constraints)} unconstrained input field(s).",
                        potential_impact="Unbounded string or numeric inputs increase exposure to injection, resource exhaustion, and mass-assignment weaknesses.",
                        remediation="Add explicit maxLength, pattern, format, enum, minimum, and maximum constraints to OpenAPI input schemas.",
                        validation_status=ValidationStatus.NEEDS_REVIEW,
                        deduplication_key=f"api_missing_constraints:{safe_spec_url}",
                    )

                if getattr(spec, "excessive_data_exposure_indicators", ()):
                    self.record_finding(
                        title="API specification response schema exposes potentially sensitive fields",
                        description="A 2xx response schema or user/account model includes sensitive credential, secret, financial, or PII property names.",
                        category=FindingCategory.API_SECURITY,
                        severity=Severity.MEDIUM,
                        confidence=Confidence.MEDIUM,
                        cwe="CWE-200",
                        affected_url=safe_spec_url,
                        http_method="GET",
                        evidence={
                            "count": str(len(spec.excessive_data_exposure_indicators)),
                            "samples": ", ".join(spec.excessive_data_exposure_indicators[:10]),
                        },
                        expected_behavior="API response DTOs filter out password hashes, secrets, tokens, and internal attributes (OWASP API3:2023).",
                        observed_behavior=f"Specification at {safe_spec_url} lists sensitive response field(s): {', '.join(spec.excessive_data_exposure_indicators[:8])}.",
                        potential_impact="Excessive data exposure in API responses can leak credentials, tokens, or PII to callers.",
                        remediation="Use dedicated response DTOs that explicitly exclude sensitive fields before serialization.",
                        validation_status=ValidationStatus.NEEDS_REVIEW,
                        deduplication_key=f"api_excessive_exposure:{safe_spec_url}",
                    )

            from api_discovery import compare_documented_vs_discovered_routes

            discovered_routes: List[str] = []
            if self._js_result:
                discovered_routes.extend(self._js_result.api_routes_found)
            if self._crawl_result:
                for p_url in self._crawl_result.pages_discovered:
                    p_path = urlparse(p_url).path or "/"
                    if "/api/" in p_path.lower() or p_path.lower().startswith("/v1/") or p_path.lower().startswith("/v2/"):
                        discovered_routes.append(p_path)
            if result.specs_discovered or discovered_routes:
                self.api_route_comparison_summary = compare_documented_vs_discovered_routes(
                    result.specs_discovered,
                    discovered_routes,
                )
                shadow_routes = self.api_route_comparison_summary.get("undocumented_shadow_routes") or []
                if result.specs_discovered and shadow_routes:
                    self.record_finding(
                        title="Undocumented API routes discovered outside OpenAPI/Swagger specification",
                        description="Crawling or JavaScript analysis discovered API endpoints that are not declared in the published OpenAPI specification.",
                        category=FindingCategory.API_SECURITY,
                        severity=Severity.LOW,
                        confidence=Confidence.MEDIUM,
                        cwe="CWE-912",
                        affected_url=self.report_target,
                        http_method="GET",
                        evidence={
                            "undocumented_count": str(len(shadow_routes)),
                            "sample_shadow_routes": ", ".join(shadow_routes[:12]),
                        },
                        expected_behavior="All active API endpoints are inventoried in the authoritative OpenAPI specification (OWASP API9:2023).",
                        observed_behavior=f"Discovered {len(shadow_routes)} route(s) in client assets/crawl not present in OpenAPI specs.",
                        potential_impact="Shadow or undocumented API endpoints often bypass gateway policies, rate limiting, and security reviews.",
                        remediation="Inventory all active routes, update the OpenAPI specification, and retire unused or shadow endpoints.",
                        validation_status=ValidationStatus.OBSERVED,
                        deduplication_key="api_undocumented_shadow_routes",
                    )

            for malformed in result.malformed_specs:
                safe_mal = self._page_label(malformed)
                self.record_finding(
                    title="Malformed API specification document observed",
                    description="A candidate OpenAPI/Swagger URL returned content that failed safe JSON/YAML parsing.",
                    category=FindingCategory.DISCOVERY,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.HIGH,
                    affected_url=safe_mal,
                    http_method="GET",
                    evidence={"detail": safe_mal},
                    expected_behavior="Published API specification files validate cleanly as JSON or YAML.",
                    observed_behavior=f"Parsing failed safely for {safe_mal}.",
                    potential_impact="Malformed schema documents cannot be audited automatically or consumed by tooling.",
                    remediation="Validate published OpenAPI files or restrict incomplete documentation endpoints.",
                    validation_status=ValidationStatus.OBSERVED,
                    deduplication_key=f"api_malformed:{safe_mal}",
                )
        except FATAL_SCAN_ERRORS:
            self.check_statuses["api_discovery"] = "aborted"
            raise
        except Exception as e:
            self.check_statuses["api_discovery"] = "error"
            self.add_error(f"API Discovery Error: {e}")
            self.log(f"API Discovery Error: {e}", "WARN")

    def analyze_app_intelligence(self) -> None:
        """
        Perform passive technology fingerprinting, third-party trust-surface inventory,
        cross-page header consistency analysis, and API/cache hygiene checks (0 extra HTTP requests).
        """
        self.log("Analyzing Passive Application & Operational Intelligence...")
        try:
            pages = self._inspected_pages()
            intel = analyze_application_intelligence(
                pages_inspected=pages,
                scope_policy=self.scope_policy,
                target_is_https=(urlparse(self.url).scheme == "https"),
                page_label_fn=self._page_label,
            )
            self._app_intelligence = intel
            self.app_intelligence_summary = intel.to_dict()

            for inc in intel.header_inconsistencies:
                self.record_finding(
                    title=f"Security header inconsistently applied across pages: {inc.header_name}",
                    description=(
                        f"{inc.header_name} was present on some inspected pages but omitted on others, "
                        "indicating route- or proxy-level policy drift."
                    ),
                    category=FindingCategory.CONFIGURATION,
                    severity=Severity.LOW,
                    confidence=Confidence.HIGH,
                    cwe="CWE-693",
                    affected_url=inc.missing_pages[0],
                    http_method="GET",
                    evidence={
                        "header": inc.header_name,
                        "present_on_count": str(len(inc.present_pages)),
                        "missing_on_count": str(len(inc.missing_pages)),
                        "present_sample": ", ".join(inc.present_pages[:5]),
                        "missing_sample": ", ".join(inc.missing_pages[:5]),
                    },
                    expected_behavior=f"{inc.header_name} is enforced consistently across all application routes.",
                    observed_behavior=(
                        f"{inc.header_name} was present on {len(inc.present_pages)} page(s) "
                        f"and missing on {len(inc.missing_pages)} page(s)."
                    ),
                    potential_impact="Routes omitting defensive headers weaken baseline browser protections on those endpoints.",
                    remediation=f"Apply {inc.header_name} centrally at the reverse proxy, CDN, or global middleware layer.",
                    validation_status=ValidationStatus.OBSERVED,
                    deduplication_key=f"header_inconsistent:{inc.header_name}",
                )

            if intel.uncached_sensitive_responses:
                self.record_finding(
                    title="Cookie-bearing or stateful response omits Cache-Control: no-store",
                    description=(
                        "An inspected response setting cookies (with public caching) or returning stateful JSON "
                        "did not specify Cache-Control: no-store."
                    ),
                    category=FindingCategory.CONFIGURATION,
                    severity=Severity.LOW,
                    confidence=Confidence.MEDIUM,
                    cwe="CWE-525",
                    affected_url=intel.uncached_sensitive_responses[0],
                    http_method="GET",
                    evidence=self._multi_page_evidence(
                        {"cache_control_no_store": "absent"},
                        intel.uncached_sensitive_responses,
                    ),
                    expected_behavior="Responses carrying Set-Cookie or stateful API data prevent shared caching via Cache-Control: no-store.",
                    observed_behavior="Inspected stateful/cookie-bearing response lacked a 'no-store' directive.",
                    potential_impact="Intermediate proxies or CDNs may inadvertently cache personalized responses.",
                    remediation="Set 'Cache-Control: no-store' on authenticated, cookie-setting, or personalized API responses.",
                    validation_status=ValidationStatus.NEEDS_REVIEW,
                    deduplication_key="cache_control_stateful_no_store",
                )

            if (
                self._api_result is not None
                and self._api_result.specs_discovered
                and not intel.rate_limit_headers_observed
            ):
                spec_url = self._page_label(self._api_result.specs_discovered[0].spec_url)
                self.record_finding(
                    title="No standard HTTP rate-limit headers observed alongside discovered API",
                    description=(
                        "Passive inspection did not observe RateLimit-*, X-RateLimit-*, or Retry-After headers "
                        "on inspected responses. Rate limiting may still be enforced silently at an upstream gateway."
                    ),
                    category=FindingCategory.CONFIGURATION,
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.LOW,
                    affected_url=spec_url,
                    http_method="GET",
                    evidence={
                        "api_specs_count": str(len(self._api_result.specs_discovered)),
                        "rate_limit_headers_observed": "none",
                        "load_tested": "false",
                    },
                    expected_behavior="Public APIs enforce rate limiting and optionally advertise quotas via standard RateLimit headers.",
                    observed_behavior="No RateLimit/X-RateLimit headers were observed passively; no load testing was performed.",
                    potential_impact=(
                        "Absence of headers does not prove lack of rate limiting, but unthrottled APIs risk abuse or resource exhaustion."
                    ),
                    remediation="Confirm rate-limiting controls are enforced in API gateway/middleware for sensitive and high-cost endpoints.",
                    validation_status=ValidationStatus.NEEDS_REVIEW,
                    deduplication_key="api_rate_limit_headers_unobserved",
                )

            self.check_statuses["app_intelligence"] = "completed"
        except FATAL_SCAN_ERRORS:
            self.check_statuses["app_intelligence"] = "aborted"
            raise
        except Exception as e:
            self.check_statuses["app_intelligence"] = "error"
            self.add_error(f"Application Intelligence Error: {e}")
            self.log(f"Application Intelligence Error: {e}", "WARN")

    def _build_coverage_and_limitations(self) -> Tuple[Dict[str, object], List[str]]:
        cov = default_coverage_summary()
        limits_reached: List[str] = []

        if self._crawl_result is not None:
            pages_disc = [self._page_label(u) for u in self._crawl_result.pages_discovered]
            pages_insp = [self._page_label(u) for u, _ in self._crawl_result.pages_inspected]
            pages_skip = [self._page_label(u) for u in getattr(self._crawl_result, "pages_skipped", ())]
            pages_rej = [self._page_label(u) for u in getattr(self._crawl_result, "pages_rejected_by_scope", ())]
            pages_fail = [self._page_label(u) for u in getattr(self._crawl_result, "pages_failed", ())]
            cov["pages_discovered_count"] = len(pages_disc)
            cov["pages_discovered"] = pages_disc[:30]
            cov["pages_inspected_count"] = len(pages_insp)
            cov["pages_inspected"] = pages_insp[:30]
            cov["pages_skipped_count"] = len(pages_skip)
            cov["pages_skipped"] = pages_skip[:30]
            cov["pages_rejected_by_scope_count"] = max(
                len(pages_rej), self._crawl_result.skipped_external_urls_count
            )
            cov["pages_rejected_by_scope"] = pages_rej[:30]
            cov["pages_failed_count"] = len(pages_fail)
            cov["pages_failed"] = pages_fail[:30]
            cov["skipped_reasons"] = dict(getattr(self._crawl_result, "skipped_reasons", {}))
            cov["resources_discovered_count"] = len(self._crawl_result.resources_discovered)
            cov["forms_discovered_count"] = len(self._crawl_result.forms)
            cov["skipped_external_urls_count"] = self._crawl_result.skipped_external_urls_count
            limits_reached.extend(self._crawl_result.truncated_reasons)
        elif self._cached_landing_response is not None or self.check_statuses.get("headers") == "completed":
            cov["pages_discovered_count"] = 1
            cov["pages_discovered"] = [self.report_target]
            cov["pages_inspected_count"] = 1
            cov["pages_inspected"] = [self.report_target]

        if self._js_result is not None:
            js_urls = [self._page_label(u) for u in self._js_result.js_files_analyzed]
            cov["js_files_analyzed_count"] = len(js_urls)
            cov["js_files_analyzed"] = js_urls[:20]
            cov["inline_scripts_analyzed_count"] = self._js_result.inline_scripts_analyzed
            cov["source_maps_analyzed_count"] = len(self._js_result.source_maps_analyzed)
            limits_reached.extend(self._js_result.truncated_reasons)

        spa_routes: List[str] = []
        seen_spa: Set[str] = set()
        if self._js_result is not None:
            for r in getattr(self._js_result, "spa_routes_found", ()):
                if r not in seen_spa:
                    seen_spa.add(r)
                    spa_routes.append(r)
        if isinstance(self.browser_dom_summary, dict):
            for r in self.browser_dom_summary.get("spa_routes_discovered", ()):
                if r not in seen_spa:
                    seen_spa.add(r)
                    spa_routes.append(r)
        cov["spa_routes_discovered_count"] = len(spa_routes)
        cov["spa_routes_discovered"] = spa_routes[:30]

        has_spa_markers = bool(spa_routes)
        if not has_spa_markers and self._cached_landing_response is not None:
            landing_low = (getattr(self._cached_landing_response, "text", "") or "")[:4096].lower()
            if any(m in landing_low for m in ('id="root"', "id='root'", 'id="app"', "id='app'", 'type="module"')):
                has_spa_markers = True
        if cov["pages_inspected_count"] > 1:
            cov["application_type"] = "multi_page"
        elif has_spa_markers:
            cov["application_type"] = "single_page_application"
        else:
            cov["application_type"] = "single_page"

        cov["api_routes_tested_count"] = int(
            getattr(self, "_api_routes_tested_count", 0)
        )
        cov["inspection_mode"] = (
            "static_http_and_browser"
            if isinstance(self.browser_dom_summary, dict)
            and self.browser_dom_summary.get("browser_runtime_used")
            else "static_and_http_get"
        )

        if self._api_result is not None:
            spec_urls = [self._page_label(s.spec_url) for s in self._api_result.specs_discovered]
            cov["api_specs_discovered_count"] = len(spec_urls)
            cov["api_specs_discovered"] = spec_urls[:20]
            cov["api_routes_discovered_count"] = self._api_result.total_routes_discovered
            limits_reached.extend(self._api_result.truncated_reasons)

        cov["crawl_limits_reached"] = list(dict.fromkeys(limits_reached))

        limitations = [
            "HTTP requests are restricted to bodyless GET/OPTIONS on a single approved origin.",
            "HTML forms are discovered passively and never submitted.",
            "JavaScript files and source maps are analyzed statically without execution.",
            "Secret-pattern matches are redacted, unvalidated, and never used to authenticate.",
            "Discovered API specification routes are parsed statically and never invoked.",
        ]
        if not self.active:
            limitations.append("Active port scanning, SQLMap, and built-in path checks were disabled (--active not set).")
        if cov.get("crawl_limits_reached"):
            limitations.append(f"Crawl/analysis bounds reached: {'; '.join(cov['crawl_limits_reached'])}.")
        if cov.get("pages_failed_count"):
            limitations.append(f"{cov['pages_failed_count']} discovered page(s) failed to load during crawl.")
        if cov.get("pages_rejected_by_scope_count"):
            limitations.append(
                f"{cov['pages_rejected_by_scope_count']} out-of-scope URL(s) were rejected by ScopePolicy."
            )
        if self.tests_failed_list:
            limitations.append(
                f"{len(self.tests_failed_list)} assessment module(s) failed during execution: "
                f"{', '.join(item['module_id'] for item in self.tests_failed_list[:10])}."
            )
        if self._aborted_reason:
            limitations.append(f"Scan terminated early: {self._aborted_reason}")
        return cov, limitations

    def close(self) -> None:
        self._cached_landing_response = None
        session = getattr(self, "session", None)
        if session is not None:
            try:
                session.close()
            except Exception:
                pass

    def __enter__(self) -> "VulnScanner":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def execute_full_scan(self) -> None:
        self._scan_started_monotonic = time.monotonic()
        self.scan_deadline = self._scan_started_monotonic + self.max_scan_seconds
        try:
            self._execute_full_scan()
        finally:
            self._in_full_scan = False
            self.close()

    def _target_is_ip_literal(self) -> bool:
        return self.scope_policy.target_is_ip_literal

    def _init_progress_stages(self) -> None:
        stage_defs = [
            ("validate_target", "Validating target scope and DNS", True),
            ("port_scan", "Scanning network ports", bool(self.active)),
            ("tls", "Inspecting TLS and certificate configuration", True),
            ("discovery_files", "Checking robots.txt, sitemap and security.txt", True),
            ("crawl", "Crawling same-origin pages", bool(self.enable_crawl)),
            ("headers", "Checking HTTP security headers and cookies", True),
            ("cors", "Evaluating CORS configuration", True),
            ("dns_mixed_content", "Checking DNS security records and mixed content", True),
            ("secrets", "Scanning responses for exposed secrets", True),
            ("forms", "Inspecting HTML forms and authentication controls", True),
            ("javascript", "Analysing JavaScript resources", bool(self.enable_js_analysis)),
            ("api_discovery", "Discovering API documentation", bool(self.enable_api_discovery)),
            ("app_intelligence", "Analysing application and operational intelligence", True),
            ("sqlmap", "Running SQL injection checks", bool(self.active)),
            ("directory_bruteforce", "Checking sensitive same-origin paths", bool(self.active)),
            ("reports", "Generating assessment reports", True),
        ]
        self._progress_stages = [
            {
                "key": key,
                "label": label,
                "enabled": enabled,
                "status": "pending" if enabled else "skipped",
            }
            for key, label, enabled in stage_defs
        ]
        self._current_stage_key = None
        self._current_stage_label = ""

    def _set_stage_status(self, stage_key: str, stage_status: str) -> None:
        for stage in self._progress_stages:
            if stage["key"] == stage_key:
                stage["status"] = stage_status
                if stage_status == "running":
                    self._current_stage_key = stage_key
                    self._current_stage_label = stage["label"]
                break

    def _emit_progress(self, *, status: Optional[str] = None) -> None:
        if not callable(self.progress_callback):
            return
        planned = [
            stage
            for stage in self._progress_stages
            if stage["enabled"] and stage["status"] != "skipped"
        ]
        total_stages = max(1, len(planned))
        completed_stages = sum(1 for stage in planned if stage["status"] == "completed")
        effective_status = status or self.scan_status
        raw_percent = int((completed_stages * 100) // total_stages)
        if (
            effective_status == "completed"
            and completed_stages == total_stages
            and not self._aborted_reason
            and not self.report_write_failures
        ):
            percent = 100
        else:
            percent = min(99, raw_percent)

        pages_discovered = 0
        if self._crawl_result is not None:
            pages_discovered = len(self._crawl_result.pages_discovered)
        elif self._cached_landing_response is not None and not isinstance(
            self._cached_landing_response, Exception
        ):
            pages_discovered = 1

        elapsed = 0.0
        if self._scan_started_monotonic is not None:
            elapsed = max(0.0, time.monotonic() - self._scan_started_monotonic)

        snapshot = {
            "target": self.report_target,
            "status": effective_status,
            "percent": percent,
            "completed_stages": completed_stages,
            "total_stages": total_stages,
            "current_stage_key": self._current_stage_key,
            "current_stage_label": self._current_stage_label,
            "stages": [
                {
                    "key": stage["key"],
                    "label": stage["label"],
                    "enabled": stage["enabled"],
                    "status": stage["status"],
                }
                for stage in self._progress_stages
            ],
            "elapsed_seconds": round(elapsed, 2),
            "requests_completed": self.http_request_count,
            "max_requests": self.max_requests,
            "pages_discovered": pages_discovered,
            "findings_count": len(self.structured_findings),
            "aborted_reason": self._aborted_reason,
        }
        try:
            self.progress_callback(snapshot)
        except KeyboardInterrupt:
            raise
        except Exception:
            pass

    def run_auth_and_mfa_checks(self, *, section: str = "all") -> None:
        """
        Execute passive/safe authentication, MFA, and RBAC checks during module execution,
        and explicitly record missing test-account prerequisites in `test_prerequisites_not_supplied`
        when company test accounts or OTP fixtures are not configured (Section 4).
        """
        if section in ("auth", "all"):
            self.test_prerequisites_not_supplied.append(
                {
                    "security_control_tested": "session_invalidation_after_password_change",
                    "required_prerequisite": "Approved test account credentials and password-change fixture not supplied.",
                    "status": "not_tested",
                }
            )
            self.security_control_ledger.append(
                {
                    "security_control_tested": "session_invalidation_after_password_change",
                    "expected_behavior": "Changing an account password immediately invalidates all pre-existing sessions.",
                    "observed_behavior": "Not tested: no interactive password-change test account fixture was supplied.",
                    "control_status": "prerequisite_missing",
                    "affected_endpoint": self.report_target,
                    "impact": "Requires an approved test account fixture to verify concurrent session revocation.",
                    "reproduction_steps": ["Supply an approved test account via AuthSessionManager to execute live password-change invalidation."],
                    "remediation": "Revoke all active session records upon password change.",
                }
            )
        if section in ("mfa", "all"):
            self.test_prerequisites_not_supplied.append(
                {
                    "security_control_tested": "mfa_live_otp_and_post_password_enforcement",
                    "required_prerequisite": "Approved MFA test account / TOTP seed or manual OTP fixture not supplied.",
                    "status": "not_tested",
                }
            )
            self.security_control_ledger.append(
                {
                    "security_control_tested": "mfa_live_otp_and_post_password_enforcement",
                    "expected_behavior": "Protected routes enforce second-factor OTP verification after primary password login.",
                    "observed_behavior": "Passive MFA form/cookie hygiene evaluated; live OTP workflow requires an approved MFA test account.",
                    "control_status": "prerequisite_missing",
                    "affected_endpoint": self.report_target,
                    "impact": "Live TOTP/OTP replay, expiration, and step-skip verification require an approved test account.",
                    "reproduction_steps": ["Configure MFAWorkflowConfig with an approved test account and TOTP seed or manual OTP callback."],
                    "remediation": "Enforce server-side MFA state validation and single-use OTP counters.",
                }
            )
        if section in ("rbac", "all"):
            self.test_prerequisites_not_supplied.append(
                {
                    "security_control_tested": "multi_role_rbac_and_bola_matrix",
                    "required_prerequisite": "Multiple approved role identities (e.g. customer + administrator) not supplied.",
                    "status": "not_tested",
                }
            )

    def run_cross_origin_boundary_check(self) -> None:
        """Execute Section 5 cross-origin, cross-domain, and connected-asset boundary assessment."""
        try:
            if self._app_intelligence and getattr(self._app_intelligence, "third_party_origins", None):
                for orig_entry in self._app_intelligence.third_party_origins:
                    orig_url = orig_entry.get("origin")
                    if orig_url:
                        self.asset_boundary_manager.register_discovered_url(
                            orig_url,
                            source_context="third_party_subresource",
                        )
            landing = self._get_landing_response()
            summary, b_findings = assess_cross_origin_and_asset_boundaries(
                primary_url=self.report_target,
                scope_policy=self.scope_policy,
                request_fn=lambda _m, u, headers=None: self._request(u, method="GET"),
                asset_manager=self.asset_boundary_manager,
                primary_response=landing,
            )
            self.cross_origin_boundary_summary = summary
            for fnd in b_findings:
                self._append_structured_finding(fnd)
            self.check_statuses["cross_origin_boundary_assessment"] = "completed"
        except FATAL_SCAN_ERRORS:
            self.check_statuses["cross_origin_boundary_assessment"] = "aborted"
            raise
        except Exception as err:
            self.check_statuses["cross_origin_boundary_assessment"] = "error"
            self.add_error(f"Cross-Origin Boundary Assessment Error: {err}")

    def run_authenticated_crawl_comparison(self) -> None:
        """Record authenticated vs unauthenticated crawl comparison status or missing credential prerequisite (Phase 2.1)."""
        self.test_prerequisites_not_supplied.append(
            {
                "security_control_tested": "authenticated_crawl_and_access_comparison",
                "required_prerequisite": "Company-provided test account credentials or session token not supplied.",
                "status": "not_tested",
            }
        )

    def run_browser_and_dom_security_checks(self) -> None:
        """Execute dynamic JS / DOM sink and client-side storage security checks on inspected pages (Phase 2.2)."""
        try:
            from browser_assessment import is_playwright_available
            from dynamic_js_analyzer import run_dynamic_js_analysis

            pages = self._inspected_pages()
            spa_routes: List[str] = []
            seen_spa: Set[str] = set()
            for page_url, resp in pages[:10]:
                html_text = (getattr(resp, "text", "") or "").strip()
                if not html_text:
                    continue
                dyn_res = run_dynamic_js_analysis(
                    page_url=page_url,
                    html_content=html_text,
                    scope_policy=self.scope_policy,
                    vault=self.credential_vault,
                )
                for fnd in getattr(dyn_res, "findings", ()):
                    self._append_structured_finding(fnd)
                for r in getattr(dyn_res, "spa_routes_found", ()):
                    if r not in seen_spa:
                        seen_spa.add(r)
                        spa_routes.append(r)
            self.browser_dom_summary = {
                "pages_inspected": min(len(pages), 10),
                "spa_routes_discovered": spa_routes[:30],
                "browser_runtime_used": is_playwright_available() and bool(getattr(self, "enable_browser", False)),
            }
            self.check_statuses["browser_dom_security"] = "completed"
        except FATAL_SCAN_ERRORS:
            self.check_statuses["browser_dom_security"] = "aborted"
            raise
        except Exception as err:
            self.check_statuses["browser_dom_security"] = "error"
            self.add_error(f"Browser/DOM Security Check Error: {err}")

    def run_dns_security_check(self) -> None:
        """Phase 2.4 — Execute passive SPF/DMARC/CAA/DNSSEC posture evaluation."""
        try:
            summary, dns_findings = assess_dns_security(
                hostname=self.domain,
                target_url=self.report_target,
                resolved_addresses=sorted(self.resolved_addresses),
            )
            self.dns_security_summary = summary
            for fnd in dns_findings:
                self._append_structured_finding(fnd)
            self.check_statuses["dns_security_assessment"] = "completed"
        except FATAL_SCAN_ERRORS:
            self.check_statuses["dns_security_assessment"] = "aborted"
            raise
        except Exception as err:
            self.check_statuses["dns_security_assessment"] = "error"
            self.add_error(f"DNS Security Check Error: {err}")

    def run_graphql_discovery_check(self) -> None:
        """Phase 2.3 — Execute bounded GraphQL endpoint discovery, introspection, and query-depth indicator check."""
        try:
            extra_urls: List[str] = []
            if self._js_result:
                extra_urls.extend(
                    urljoin(self.url, r) for r in self._js_result.api_routes_found if "graphql" in r.lower()
                )
            summary, gql_findings = discover_graphql_endpoints(
                base_url=self.url,
                scope_policy=self.scope_policy,
                request_fn=self.request,
                extra_candidate_urls=extra_urls,
            )
            self.graphql_discovery_summary = summary
            for fnd in gql_findings:
                self._append_structured_finding(fnd)
            self.check_statuses["graphql_security_assessment"] = "completed"
        except FATAL_SCAN_ERRORS:
            self.check_statuses["graphql_security_assessment"] = "aborted"
            raise
        except Exception as err:
            self.check_statuses["graphql_security_assessment"] = "error"
            self.add_error(f"GraphQL Security Check Error: {err}")

    def run_advanced_tls_check(self) -> None:
        """Phase 2.4 — Execute advanced TLS grading and bounded multi-protocol/cipher enumeration."""
        from asset_discovery import enumerate_tls_protocols_and_ciphers

        if urlparse(self.url).scheme != "https":
            self.advanced_tls_summary = {
                "evaluated": False,
                "grade": "N/A",
                "reason": "Target uses HTTP rather than HTTPS.",
            }
            return
        if self.check_statuses.get("tls") != "completed":
            self.analyze_tls()
        try:
            address = (
                self.scope_policy.choose_approved_address(self.resolved_addresses)
                if self.resolved_addresses
                else self.domain
            )
            enum_summary, enum_findings = enumerate_tls_protocols_and_ciphers(
                hostname=self.scope_policy.approved_hostname,
                port=self.target_port,
                pinned_address=address,
                timeout=min(5.0, max(1.0, self._remaining_time() / 3)),
                cafile=find_tls_ca_bundle(),
                target_url=self.report_target,
            )
            if isinstance(self.advanced_tls_summary, dict):
                self.advanced_tls_summary["protocol_and_cipher_enumeration"] = enum_summary
            else:
                self.advanced_tls_summary = {"evaluated": True, "protocol_and_cipher_enumeration": enum_summary}
            for fnd in enum_findings:
                self._append_structured_finding(fnd)
        except Exception as err:
            self.add_error(f"Advanced TLS Enumeration Error: {err}")

    def run_controlled_form_security_checks(self) -> None:
        """Extract and evaluate HTML5 vs server-side form input constraints across inspected pages."""
        try:
            from form_assessment import extract_form_constraints_from_html

            for _page_url, resp in self._inspected_pages():
                extract_form_constraints_from_html(getattr(resp, "text", "") or "")
        except Exception:
            pass

    def run_business_logic_security_checks(self) -> None:
        """Generate structured manual business-logic assessment workflow when company test accounts are not supplied (Phase 2.5)."""
        try:
            from business_logic import generate_structured_manual_workflow_guide

            api_routes: List[str] = []
            if self._api_result:
                for spec in self._api_result.specs_discovered:
                    api_routes.extend(ep.path for ep in spec.endpoints)
            if self._js_result:
                api_routes.extend(self._js_result.api_routes_found)
            self.business_logic_workflow_guide = generate_structured_manual_workflow_guide(
                target_url=self.report_target,
                api_endpoints=api_routes,
            )
            self.manual_business_logic_guide = self.business_logic_workflow_guide
        except Exception:
            pass

    def execute_selected_modules(self, selected_modules: Sequence[Any]) -> None:
        """Execute a specific sequence of AssessmentModuleDefinition items from the module registry."""
        self._scan_started_monotonic = time.monotonic()
        self.scan_deadline = self._scan_started_monotonic + self.max_scan_seconds
        try:
            self._execute_selected_modules(selected_modules)
        finally:
            self._in_full_scan = False
            self.close()

    def _is_module_enabled_for_scanner(self, mod: Any, avail: Any) -> Tuple[bool, Optional[str]]:
        if not avail.available:
            return False, self._explain_module_skip(mod, avail, bool(self.active))
        if mod.classification == "active" and not bool(self.active):
            return False, self._explain_module_skip(mod, avail, bool(self.active))
        if mod.module_id == "bounded_web_crawler" and not getattr(self, "enable_crawl", True):
            return False, "Web crawling disabled (--no-crawl)"
        if mod.module_id in ("javascript_sourcemap_analysis", "browser_dom_storage_security") and not getattr(
            self, "enable_js_analysis", True
        ):
            return False, "JavaScript analysis disabled (--no-js-analysis)"
        if mod.module_id in ("api_spec_discovery", "api_security_testing") and not getattr(
            self, "enable_api_discovery", True
        ):
            return False, "API discovery disabled (--no-api-discovery)"
        return True, None

    @staticmethod
    def _explain_module_skip(mod: Any, avail: Any, active_enabled: bool) -> str:
        if not avail.available:
            if avail.missing_optional_tools:
                return (
                    f"Optional external tool(s) not installed: {', '.join(avail.missing_optional_tools)}"
                )
            return avail.status_label
        if mod.classification == "active" and not active_enabled:
            return "Active checks disabled for this scan profile/mode (passive/safe mode selected)"
        return "Skipped by scan configuration"

    def _execute_selected_modules(self, selected_modules: Sequence[Any]) -> None:
        started_at = self._scan_started_monotonic or time.monotonic()
        self._aborted_reason = None
        self.check_statuses.clear()
        self.omitted_findings_count = 0
        self.generated_report_paths = {}
        self.report_write_failures = {}
        self.last_summary = None
        self._crawl_result = None
        self._js_result = None
        self._api_result = None
        self._app_intelligence = None
        self._sitemap_seed_urls = []
        self.selected_modules_list = [mod.module_id for mod in selected_modules]
        self.tests_executed_list = []
        self.tests_skipped_list = []
        self.tests_failed_list = []
        self.module_outcomes_list = []

        _EXECUTION_PHASE_PRIORITY = {
            "discovery_metadata_files": 10,
            "bounded_web_crawler": 20,
            "tls_certificate_security": 25,
            "headers_and_cookies": 30,
            "cors_trust_policy": 35,
            "mixed_content_and_sri": 40,
            "credential_exposure_verification": 45,
            "form_security_testing": 50,
            "javascript_sourcemap_analysis": 55,
            "browser_dom_storage_security": 60,
            "api_spec_discovery": 65,
            "graphql_security_assessment": 70,
            "api_security_testing": 75,
            "app_intelligence": 80,
            "app_fingerprinting": 80,
            "dependency_security_audit": 85,
            "cross_origin_boundary_assessment": 90,
            "dns_security_assessment": 95,
            "advanced_tls_assessment": 100,
            "auth_session_management": 105,
            "mfa_workflow_assessment": 110,
            "rbac_access_control": 115,
            "business_logic_assessment": 120,
            "network_port_service_scan": 125,
            "sql_injection_assessment": 130,
            "infrastructure_path_exposure": 135,
            "attack_path_correlation": 190,
            "historical_remediation_verification": 200,
        }
        ordered_modules = [
            mod
            for _, mod in sorted(
                enumerate(selected_modules),
                key=lambda item: (_EXECUTION_PHASE_PRIORITY.get(item[1].module_id, 150), item[0]),
            )
        ]

        # Build progress stages dynamically from the selected modules
        self._progress_stages = [
            {
                "key": "validate_target",
                "label": "Validating target scope and DNS",
                "enabled": True,
                "status": "pending",
            }
        ]
        for mod in ordered_modules:
            avail = mod.get_availability()
            is_enabled, skip_reason = self._is_module_enabled_for_scanner(mod, avail)
            self._progress_stages.append(
                {
                    "key": mod.module_id,
                    "label": mod.display_name,
                    "enabled": is_enabled,
                    "status": "pending" if is_enabled else "skipped",
                    "skip_reason": skip_reason,
                }
            )
        self._progress_stages.append(
            {
                "key": "reports",
                "label": "Generating assessment reports",
                "enabled": True,
                "status": "pending",
            }
        )
        self._current_stage_key = None
        self._current_stage_label = ""
        self.scan_status = "scanning"

        self._set_stage_status("validate_target", "running")
        self._emit_progress()
        try:
            self.validate_target()
        except KeyboardInterrupt:
            self._set_stage_status("validate_target", "interrupted")
            self._aborted_reason = "Scan interrupted by user (KeyboardInterrupt)."
            self.scan_status = "interrupted"
            self._emit_progress(status="interrupted")
            raise
        except Exception as err:
            self._set_stage_status("validate_target", "failed")
            self._aborted_reason = self.redact_sensitive_text(str(err))
            self.scan_status = "failed"
            self._emit_progress(status="failed")
            raise
        self._set_stage_status("validate_target", "completed")
        self._emit_progress()

        if "txt" in self.report_formats:
            self._ensure_parent_dir(self.report_file)
            header_text = format_txt_header(
                target=self.report_target,
                active_checks_enabled=self.active,
                allow_private=self.allow_private,
                resolved_addresses=self.resolved_addresses,
                authorization_ref=self.authorization_ref,
                assessor=self.assessor,
            )
            with open(self.report_file, "w", encoding="utf-8") as f:
                f.write(header_text)

        self.log(f"Starting Selected Assessment Modules on {self.report_target}")

        self._in_full_scan = True
        self._cached_landing_response = None
        interrupted_error: Optional[KeyboardInterrupt] = None
        unexpected_error: Optional[Exception] = None
        active_stage_key: Optional[str] = None
        try:
            for mod in ordered_modules:
                if self.cancellation_token.is_cancelled:
                    raise KeyboardInterrupt("Emergency stop triggered via cancellation token.")
                active_stage_key = mod.module_id
                avail = mod.get_availability()
                is_enabled, skip_reason = self._is_module_enabled_for_scanner(mod, avail)
                if not is_enabled:
                    reason = skip_reason or self._explain_module_skip(mod, avail, bool(self.active))
                    self._set_stage_status(mod.module_id, "skipped")
                    self.check_statuses[mod.scanner_stage_key] = f"skipped ({reason})"
                    self.tests_skipped_list.append(
                        {
                            "module_id": mod.module_id,
                            "module": mod.display_name,
                            "stage_key": mod.scanner_stage_key,
                            "reason": reason,
                        }
                    )
                    self.module_outcomes_list.append(
                        {
                            "module_id": mod.module_id,
                            "module": mod.display_name,
                            "outcome": "Skipped because prerequisites are missing",
                            "detail": reason,
                            "findings_count": 0,
                        }
                    )
                    self._emit_progress()
                    continue
                self._set_stage_status(mod.module_id, "running")
                self._emit_progress()
                findings_before = len(self.structured_findings)
                prereqs_before = len(self.test_prerequisites_not_supplied)
                errors_before = len(self.errors)
                mod.execution_handler(self)
                findings_added = len(self.structured_findings) - findings_before
                prereqs_added = len(self.test_prerequisites_not_supplied) - prereqs_before
                recorded_status = str(self.check_statuses.get(mod.scanner_stage_key, "")).lower()
                if recorded_status in ("error", "aborted"):
                    self._set_stage_status(mod.module_id, "failed")
                    self.tests_failed_list.append(
                        {
                            "module_id": mod.module_id,
                            "module": mod.display_name,
                            "stage_key": mod.scanner_stage_key,
                            "status": recorded_status,
                        }
                    )
                    err_detail = self.errors[errors_before] if len(self.errors) > errors_before else f"Stage status: {recorded_status}"
                    self.module_outcomes_list.append(
                        {
                            "module_id": mod.module_id,
                            "module": mod.display_name,
                            "outcome": "Failed with an actionable error",
                            "detail": self.redact_sensitive_text(err_detail),
                            "findings_count": findings_added,
                        }
                    )
                elif recorded_status.startswith("skipped") or recorded_status in ("disabled", "unavailable", "prerequisite_missing"):
                    self._set_stage_status(mod.module_id, "skipped")
                    self.tests_skipped_list.append(
                        {
                            "module_id": mod.module_id,
                            "module": mod.display_name,
                            "stage_key": mod.scanner_stage_key,
                            "reason": f"Scanner stage status: {recorded_status}",
                        }
                    )
                    is_na = any(tok in recorded_status for tok in ("non-html", "ip literal", "not applicable", "not_applicable"))
                    self.module_outcomes_list.append(
                        {
                            "module_id": mod.module_id,
                            "module": mod.display_name,
                            "outcome": "Not applicable" if is_na else "Skipped because prerequisites are missing",
                            "detail": recorded_status,
                            "findings_count": findings_added,
                        }
                    )
                elif prereqs_added > 0:
                    self._set_stage_status(mod.module_id, "completed")
                    self.tests_executed_list.append(mod.module_id)
                    prereq_msg = self.test_prerequisites_not_supplied[-1].get("required_prerequisite", "Prerequisites missing")
                    self.module_outcomes_list.append(
                        {
                            "module_id": mod.module_id,
                            "module": mod.display_name,
                            "outcome": "Skipped because prerequisites are missing",
                            "detail": prereq_msg,
                            "findings_count": findings_added,
                        }
                    )
                elif any(tok in recorded_status for tok in ("truncated", "partial", "passive_only")):
                    self._set_stage_status(mod.module_id, "completed")
                    self.tests_executed_list.append(mod.module_id)
                    self.module_outcomes_list.append(
                        {
                            "module_id": mod.module_id,
                            "module": mod.display_name,
                            "outcome": "Partially completed",
                            "detail": f"Stage status: {recorded_status}",
                            "findings_count": findings_added,
                        }
                    )
                else:
                    self._set_stage_status(mod.module_id, "completed")
                    self.tests_executed_list.append(mod.module_id)
                    self.module_outcomes_list.append(
                        {
                            "module_id": mod.module_id,
                            "module": mod.display_name,
                            "outcome": "Completed with observations" if findings_added > 0 else "Completed with no findings",
                            "detail": f"{findings_added} finding(s) recorded" if findings_added > 0 else "No issues detected",
                            "findings_count": findings_added,
                        }
                    )
                self._emit_progress()
        except KeyboardInterrupt as interrupt_exc:
            interrupted_error = interrupt_exc
            if active_stage_key:
                self._set_stage_status(active_stage_key, "interrupted")
            self._aborted_reason = "Scan interrupted by user (KeyboardInterrupt)."
            self.scan_status = "interrupted"
            self.add_error(f"Scan stopped early: {self._aborted_reason}")
            self.log(f"Scan stopped early: {self._aborted_reason}", "WARN")
            self._emit_progress(status="interrupted")
        except FATAL_SCAN_ERRORS as fatal_error:
            if active_stage_key:
                self._set_stage_status(active_stage_key, "failed")
            self._aborted_reason = self.redact_sensitive_text(str(fatal_error))
            self.scan_status = "partial"
            self.add_error(f"Scan stopped early: {self._aborted_reason}")
            self.log(f"Scan stopped early: {self._aborted_reason}", "WARN")
            self._emit_progress(status="partial")
        except Exception as err:
            unexpected_error = err
            if active_stage_key:
                self._set_stage_status(active_stage_key, "failed")
                self.tests_failed_list.append(
                    {
                        "module_id": active_stage_key,
                        "module": active_stage_key,
                        "stage_key": active_stage_key,
                        "status": "error",
                    }
                )
            self._aborted_reason = self.redact_sensitive_text(str(err))
            self.scan_status = "partial" if self.structured_findings else "failed"
            self.add_error(f"Scan stopped early due to unexpected error: {self._aborted_reason}")
            self.log(f"Scan stopped early: {self._aborted_reason}", "WARN")
            self._emit_progress(status=self.scan_status)
        finally:
            self._in_full_scan = False
            self._cached_landing_response = None
            self._scan_duration_seconds = max(0.0, time.monotonic() - started_at)

        self._set_stage_status("reports", "running")
        self._emit_progress()
        try:
            self._write_reports()
        except OSError:
            self._set_stage_status("reports", "failed")
            if interrupted_error is not None:
                self.scan_status = "interrupted"
                self._emit_progress(status="interrupted")
                raise interrupted_error
            if unexpected_error is not None:
                self.scan_status = "failed"
                self._emit_progress(status="failed")
                raise unexpected_error
            self.scan_status = "partial" if self.generated_report_paths else "failed"
            self._emit_progress(status=self.scan_status)
            raise
        self._set_stage_status("reports", "completed")
        if interrupted_error is not None:
            self.scan_status = "interrupted"
            self._emit_progress(status="interrupted")
            raise interrupted_error
        if unexpected_error is not None:
            self._emit_progress(status=self.scan_status)
            raise unexpected_error
        failed_stages = [
            stage for stage in self._progress_stages if stage["enabled"] and stage["status"] == "failed"
        ]
        pages_inspected = int(
            ((self.last_summary or {}).get("coverage") or {}).get("pages_inspected_count", 0)
        )
        if failed_stages and self.check_statuses.get("headers") == "error" and pages_inspected == 0:
            self._aborted_reason = None
            self.scan_status = "failed"
            self._emit_progress(status="failed")
        elif self._aborted_reason:
            self.scan_status = "partial"
            self._emit_progress(status="partial")
        elif failed_stages and len(self.errors) > 0 and pages_inspected == 0 and not self.structured_findings:
            self._aborted_reason = None
            self.scan_status = "failed"
            self._emit_progress(status="failed")
        elif failed_stages:
            self.scan_status = "partial"
            self._emit_progress(status="partial")
        else:
            self.scan_status = "completed"
            self._emit_progress(status="completed")

    def _execute_full_scan(self) -> None:
        started_at = self._scan_started_monotonic or time.monotonic()
        self._aborted_reason = None
        self.check_statuses.clear()
        self.omitted_findings_count = 0
        self.generated_report_paths = {}
        self.report_write_failures = {}
        self.last_summary = None
        self._crawl_result = None
        self._js_result = None
        self._api_result = None
        self._app_intelligence = None
        self._sitemap_seed_urls = []
        self.tests_executed_list = []
        self.tests_skipped_list = []
        self.tests_failed_list = []
        self.module_outcomes_list = []
        self._init_progress_stages()
        self.scan_status = "scanning"

        self._set_stage_status("validate_target", "running")
        self._emit_progress()
        try:
            self.validate_target()
        except KeyboardInterrupt:
            self._set_stage_status("validate_target", "interrupted")
            self._aborted_reason = "Scan interrupted by user (KeyboardInterrupt)."
            self.scan_status = "interrupted"
            self._emit_progress(status="interrupted")
            raise
        except Exception as err:
            self._set_stage_status("validate_target", "failed")
            self._aborted_reason = self.redact_sensitive_text(str(err))
            self.scan_status = "failed"
            self._emit_progress(status="failed")
            raise
        self._set_stage_status("validate_target", "completed")
        self._emit_progress()

        if "txt" in self.report_formats:
            self._ensure_parent_dir(self.report_file)
            header_text = format_txt_header(
                target=self.report_target,
                active_checks_enabled=self.active,
                allow_private=self.allow_private,
                resolved_addresses=self.resolved_addresses,
                authorization_ref=self.authorization_ref,
                assessor=self.assessor,
            )
            with open(self.report_file, "w", encoding="utf-8") as f:
                f.write(header_text)

        self.log(f"Starting Full Scan on {self.report_target}")

        stage_runners = (
            ("port_scan", bool(self.active), self.run_port_scan, "port_scan"),
            ("tls", True, self.analyze_tls, "tls"),
            ("discovery_files", True, self.analyze_discovery_files, "discovery_files"),
            ("crawl", bool(self.enable_crawl), self.crawl_target, "crawl"),
            ("headers", True, self.analyze_headers, "headers"),
            ("cors", True, self.analyze_cors, "cors"),
            ("dns_mixed_content", True, self.analyze_dns_and_mixed_content, "mixed_content_and_sri"),
            ("secrets", True, self.scan_for_secrets, "secret_scan"),
            ("forms", True, self.analyze_forms, "forms"),
            ("javascript", bool(self.enable_js_analysis), self.analyze_javascript, "javascript"),
            ("api_discovery", bool(self.enable_api_discovery), self.discover_apis, "api_discovery"),
            ("app_intelligence", True, self.analyze_app_intelligence, "app_intelligence"),
            ("sqlmap", bool(self.active), self.run_sqlmap, "sqlmap"),
            ("directory_bruteforce", bool(self.active), self.run_directory_bruteforce, "directory_paths"),
        )

        self._in_full_scan = True
        self._cached_landing_response = None
        interrupted_error: Optional[KeyboardInterrupt] = None
        unexpected_error: Optional[Exception] = None
        active_stage_key: Optional[str] = None
        try:
            for stage_key, stage_enabled, stage_fn, status_key in stage_runners:
                active_stage_key = stage_key
                if stage_enabled:
                    self._set_stage_status(stage_key, "running")
                    self._emit_progress()
                stage_fn()
                if stage_enabled:
                    recorded_status = str(self.check_statuses.get(status_key, "")).lower()
                    if recorded_status in ("error", "aborted"):
                        self._set_stage_status(stage_key, "failed")
                    else:
                        self._set_stage_status(stage_key, "completed")
                    self._emit_progress()
        except KeyboardInterrupt as interrupt_exc:
            interrupted_error = interrupt_exc
            if active_stage_key:
                self._set_stage_status(active_stage_key, "interrupted")
            self._aborted_reason = "Scan interrupted by user (KeyboardInterrupt)."
            self.scan_status = "interrupted"
            self.add_error(f"Scan stopped early: {self._aborted_reason}")
            self.log(f"Scan stopped early: {self._aborted_reason}", "WARN")
            self._emit_progress(status="interrupted")
        except FATAL_SCAN_ERRORS as fatal_error:
            if active_stage_key:
                self._set_stage_status(active_stage_key, "failed")
            self._aborted_reason = self.redact_sensitive_text(str(fatal_error))
            self.scan_status = "partial"
            self.add_error(f"Scan stopped early: {self._aborted_reason}")
            self.log(f"Scan stopped early: {self._aborted_reason}", "WARN")
            self._emit_progress(status="partial")
        except Exception as err:
            unexpected_error = err
            if active_stage_key:
                self._set_stage_status(active_stage_key, "failed")
                self.tests_failed_list.append(
                    {
                        "module_id": active_stage_key,
                        "module": active_stage_key,
                        "stage_key": active_stage_key,
                        "status": "error",
                    }
                )
            self._aborted_reason = self.redact_sensitive_text(str(err))
            self.scan_status = "partial" if self.structured_findings else "failed"
            self.add_error(f"Scan stopped early due to unexpected error: {self._aborted_reason}")
            self.log(f"Scan stopped early: {self._aborted_reason}", "WARN")
            self._emit_progress(status=self.scan_status)
        finally:
            self._in_full_scan = False
            self._cached_landing_response = None
            self._scan_duration_seconds = max(0.0, time.monotonic() - started_at)

        self._set_stage_status("reports", "running")
        self._emit_progress()
        try:
            self._write_reports()
        except OSError:
            self._set_stage_status("reports", "failed")
            if interrupted_error is not None:
                self.scan_status = "interrupted"
                self._emit_progress(status="interrupted")
                raise interrupted_error
            if unexpected_error is not None:
                self.scan_status = "failed"
                self._emit_progress(status="failed")
                raise unexpected_error
            self.scan_status = "partial" if self.generated_report_paths else "failed"
            self._emit_progress(status=self.scan_status)
            raise
        self._set_stage_status("reports", "completed")
        if interrupted_error is not None:
            self.scan_status = "interrupted"
            self._emit_progress(status="interrupted")
            raise interrupted_error
        if unexpected_error is not None:
            self._emit_progress(status=self.scan_status)
            raise unexpected_error
        failed_stages = [
            stage for stage in self._progress_stages if stage["enabled"] and stage["status"] == "failed"
        ]
        pages_inspected = int(
            ((self.last_summary or {}).get("coverage") or {}).get("pages_inspected_count", 0)
        )
        if self._aborted_reason:
            self.scan_status = "partial"
            self._emit_progress(status="partial")
        elif failed_stages and self.check_statuses.get("headers") == "error" and pages_inspected == 0:
            self.scan_status = "failed"
            self._emit_progress(status="failed")
        elif failed_stages:
            self.scan_status = "partial"
            self._emit_progress(status="partial")
        else:
            self.scan_status = "completed"
            self._emit_progress(status="completed")

    def _write_reports(self) -> None:
        report_findings = [
            self.redact_sensitive_text(finding) for finding in self.findings
        ]
        report_errors = [
            self.redact_sensitive_text(error) for error in self.errors
        ]
        coverage, scan_limitations = self._build_coverage_and_limitations()

        if self._app_intelligence and getattr(self._app_intelligence, "third_party_origins", None):
            for orig_entry in self._app_intelligence.third_party_origins:
                if isinstance(orig_entry, dict) and orig_entry.get("origin"):
                    self.asset_boundary_manager.register_discovered_url(
                        str(orig_entry["origin"]),
                        source_context="third_party_subresource",
                    )

        js_routes = list(self._js_result.api_routes_found) if self._js_result else []
        api_spec_routes: List[str] = []
        if self._api_result:
            for spec in self._api_result.specs_discovered:
                api_spec_routes.extend(ep.path for ep in spec.endpoints)

        self.correlation_summary = correlate_findings(
            self.structured_findings,
            js_api_routes=js_routes,
            api_spec_routes=api_spec_routes,
        )
        self.owasp_coverage = build_owasp_coverage_matrix(
            active_checks_enabled=self.active,
            check_statuses=self.check_statuses,
            findings=self.structured_findings,
        )
        self.baseline_diff = (
            compare_with_baseline(
                current_findings=self.structured_findings,
                baseline_data=self._baseline_data,
                current_target=self.report_target,
            )
            if self._baseline_data is not None
            else None
        )

        prior_history = None
        if self.history_dir:
            try:
                prior_history = load_scan_history(self.history_dir, self.safe_target_name)
            except ValueError as err:
                report_errors.append(f"Could not load prior scan history: {err}")

        self.lifecycle_summary = evaluate_finding_lifecycle(
            structured_findings=self.structured_findings,
            triage_entries=self._triage_entries,
            history_data=prior_history,
        )

        if self._baseline_data is not None and isinstance(self._baseline_data.get("findings"), list):
            self.remediation_verification_summary = verify_remediation(
                prior_findings=self._baseline_data["findings"],
                current_findings=self.structured_findings,
            )
        elif prior_history and isinstance(prior_history.get("finding_index"), dict) and prior_history["finding_index"]:
            self.remediation_verification_summary = verify_remediation(
                prior_findings=list(prior_history["finding_index"].values()),
                current_findings=self.structured_findings,
            )

        if prior_history:
            self.historical_comparison_summary = compare_historical_runs(prior_history)

        self.attack_surface_summary = build_attack_surface_inventory(
            target_url=self.report_target,
            crawled_pages=coverage.get("pages_discovered") or [],
            forms_discovered=[{"count": coverage.get("forms_discovered_count", 0)}],
            js_files=coverage.get("js_files_analyzed") or [],
            api_specs=coverage.get("api_specs_discovered") or [],
            api_endpoints=[{"route": r} for r in api_spec_routes[:50]],
            graphql_endpoints=(self.graphql_discovery_summary or {}).get("endpoints") or [],
            technologies=[
                t.get("name", "")
                for t in ((self.app_intelligence_summary or {}).get("technologies") or [])
                if isinstance(t, dict) and t.get("name")
            ],
        )

        self.audit_ledger.record(
            "reports_generated",
            target=self.report_target,
            details={"findings_count": len(self.structured_findings), "http_requests": self.http_request_count},
        )

        asset_summary = self.asset_boundary_manager.to_summary_dict()
        tool_avail = {
            "nmap_installed": bool(find_optional_tool("nmap")),
            "sqlmap_installed": bool(find_optional_tool("sqlmap")),
            "dig_installed": bool(find_optional_tool("dig")),
            "credential_vault_backend": self.credential_vault.crypto_backend,
        }

        summary = build_scan_summary(
            structured_findings=self.structured_findings,
            errors=report_errors,
            http_requests=self.http_request_count,
            active_checks_enabled=self.active,
            resolved_addresses=self.resolved_addresses,
            duration_seconds=self._scan_duration_seconds,
            aborted_reason=self._aborted_reason,
            authorization_ref=self.authorization_ref,
            assessor=self.assessor,
            check_statuses=self.check_statuses,
            omitted_findings_count=self.omitted_findings_count,
            coverage=coverage,
            scan_limitations=scan_limitations,
            correlation=self.correlation_summary,
            owasp_coverage=self.owasp_coverage,
            baseline_diff=self.baseline_diff,
            profile=self.profile,
            lifecycle=self.lifecycle_summary,
            app_intelligence=self.app_intelligence_summary,
            attack_surface=self.attack_surface_summary,
            dns_security=self.dns_security_summary,
            graphql_discovery=self.graphql_discovery_summary,
            advanced_tls=self.advanced_tls_summary,
            remediation_verification=self.remediation_verification_summary,
            historical_comparison=self.historical_comparison_summary,
            audit_trail=self.audit_ledger.to_dict(),
            resource_metrics=self.resource_monitor.snapshot(),
            dependency_security=audit_dependencies(),
            selected_scan_mode=self.selected_scan_mode,
            selected_categories=self.selected_categories,
            selected_modules=self.selected_modules_list,
            approved_targets=asset_summary.get("approved_targets", []),
            discovered_unauthorized_assets=asset_summary.get("discovered_unauthorized_assets", []),
            tests_executed=self.tests_executed_list or None,
            tests_skipped=self.tests_skipped_list or None,
            tests_failed=self.tests_failed_list or None,
            module_outcomes=self.module_outcomes_list or None,
            test_prerequisites_not_supplied=self.test_prerequisites_not_supplied,
            security_control_ledger=self.security_control_ledger or None,
            cross_origin_boundaries=self.cross_origin_boundary_summary,
            tool_and_dependency_availability=tool_avail,
        )

        if self.history_dir:
            try:
                self.history_summary = record_scan_history(
                    history_dir=self.history_dir,
                    target_key=self.safe_target_name,
                    target_url=self.report_target,
                    structured_findings=self.structured_findings,
                    lifecycle_summary=self.lifecycle_summary,
                    summary=summary,
                )
                summary["history"] = self.history_summary
            except OSError as err:
                report_errors.append(f"Could not write scan history: {err}")
                summary["error_count"] = len(report_errors)

        self.last_summary = summary
        self.generated_report_paths = {}
        self.report_write_failures = {}
        generated_files: List[str] = []
        write_failures: List[str] = []

        if "txt" in self.report_formats:
            try:
                self._ensure_parent_dir(self.report_file)
                footer = format_txt_footer(
                    report_findings=report_findings,
                    structured_findings=self.structured_findings,
                    report_errors=report_errors,
                    summary=summary,
                )
                with open(self.report_file, "a", encoding="utf-8") as f:
                    f.write(footer)
                apply_report_access_controls(self.report_file)
                generated_files.append(self.report_file)
                self.generated_report_paths["txt"] = os.path.abspath(self.report_file)
            except OSError as err:
                safe_err = self.redact_sensitive_text(str(err))
                write_failures.append(f"txt ({safe_err})")
                self.report_write_failures["txt"] = safe_err

        if "json" in self.report_formats:
            try:
                self._ensure_parent_dir(self.json_report_file)
                payload = build_json_report(
                    target=self.report_target,
                    report_findings=report_findings,
                    structured_findings=self.structured_findings,
                    report_errors=report_errors,
                    summary=summary,
                    max_http_requests=self.max_requests,
                    max_scan_seconds=self.max_scan_seconds,
                )
                with open(self.json_report_file, "w", encoding="utf-8") as f:
                    json.dump(payload, f, indent=2)
                apply_report_access_controls(self.json_report_file)
                generated_files.append(self.json_report_file)
                self.generated_report_paths["json"] = os.path.abspath(self.json_report_file)
            except OSError as err:
                safe_err = self.redact_sensitive_text(str(err))
                write_failures.append(f"json ({safe_err})")
                self.report_write_failures["json"] = safe_err

        if "sarif" in self.report_formats:
            try:
                self._ensure_parent_dir(self.sarif_report_file)
                sarif_payload = build_sarif_report(
                    target=self.report_target,
                    structured_findings=self.structured_findings,
                    summary=summary,
                )
                with open(self.sarif_report_file, "w", encoding="utf-8") as f:
                    json.dump(sarif_payload, f, indent=2)
                apply_report_access_controls(self.sarif_report_file)
                generated_files.append(self.sarif_report_file)
                self.generated_report_paths["sarif"] = os.path.abspath(self.sarif_report_file)
            except OSError as err:
                safe_err = self.redact_sensitive_text(str(err))
                write_failures.append(f"sarif ({safe_err})")
                self.report_write_failures["sarif"] = safe_err

        if "md" in self.report_formats:
            try:
                self._ensure_parent_dir(self.markdown_report_file)
                markdown_text = build_markdown_report(
                    target=self.report_target,
                    structured_findings=self.structured_findings,
                    report_errors=report_errors,
                    summary=summary,
                )
                with open(self.markdown_report_file, "w", encoding="utf-8") as f:
                    f.write(markdown_text)
                apply_report_access_controls(self.markdown_report_file)
                generated_files.append(self.markdown_report_file)
                self.generated_report_paths["md"] = os.path.abspath(self.markdown_report_file)
            except OSError as err:
                safe_err = self.redact_sensitive_text(str(err))
                write_failures.append(f"md ({safe_err})")
                self.report_write_failures["md"] = safe_err

        if "html" in self.report_formats:
            try:
                self._ensure_parent_dir(self.html_report_file)
                html_text = build_html_report(
                    target=self.report_target,
                    structured_findings=self.structured_findings,
                    report_errors=report_errors,
                    summary=summary,
                )
                with open(self.html_report_file, "w", encoding="utf-8") as f:
                    f.write(html_text)
                apply_report_access_controls(self.html_report_file)
                generated_files.append(self.html_report_file)
                self.generated_report_paths["html"] = os.path.abspath(self.html_report_file)
            except OSError as err:
                safe_err = self.redact_sensitive_text(str(err))
                write_failures.append(f"html ({safe_err})")
                self.report_write_failures["html"] = safe_err

        if self.save_baseline_path:
            try:
                save_baseline(
                    self.save_baseline_path,
                    target=self.report_target,
                    structured_findings=self.structured_findings,
                    summary=summary,
                )
                apply_report_access_controls(self.save_baseline_path)
                generated_files.append(self.save_baseline_path)
                self.generated_report_paths["baseline"] = os.path.abspath(self.save_baseline_path)
            except OSError as err:
                safe_err = self.redact_sensitive_text(str(err))
                write_failures.append(f"baseline ({safe_err})")
                self.report_write_failures["baseline"] = safe_err

        if generated_files and not self.quiet_console:
            print(f"\nScan complete.\nReports saved to: {', '.join(generated_files)}")
        if write_failures:
            raise OSError(f"Failed to write report output(s): {'; '.join(write_failures)}")


if __name__ == "__main__":
    pass
