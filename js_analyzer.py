import base64
from dataclasses import dataclass, field
import json
import re
from typing import Any, Callable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from scope import ScopePolicy, ScopeViolation

DEFAULT_MAX_JS_FILES = 6
DEFAULT_MAX_SOURCE_MAPS = 4
MAX_JS_FILE_BYTES = 512 * 1024
MAX_JS_TOTAL_BYTES = 2 * 1024 * 1024

# Supports both line comments (//# sourceMappingURL=...) and Source Map v3 block comments (/*# sourceMappingURL=... */)
_SOURCE_MAP_COMMENT_RE = re.compile(
    r"(?m)(?:^\s*//[#@]\s*sourceMappingURL\s*=\s*(\S+)\s*$|/\*[#@]\s*sourceMappingURL\s*=\s*([^\s*]+)\s*\*/)"
)
_TEMPLATE_EXPR_RE = re.compile(r"\$\{[^}]{1,80}\}")
_API_ROUTE_PATTERNS = (
    re.compile(
        r"""['"]((?:/api|/v[0-9]+|/graphql|/admin|/internal|/debug)[A-Za-z0-9_./{}-]{0,120})['"]"""
    ),
    re.compile(
        r"""\b(?:fetch|axios\.(?:get|post|put|delete|patch))\(\s*['"](/[A-Za-z0-9_./{}-]{1,120})['"]"""
    ),
    re.compile(
        r"""\b(?:fetch|axios\.(?:get|post|put|delete|patch))\(\s*`(/[A-Za-z0-9_./{}${-]{1,140})`"""
    ),
    re.compile(
        r"""\.open\(\s*['"](?:GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)['"]\s*,\s*['"`](/[A-Za-z0-9_./{}${-]{1,140})['"`]""",
        re.IGNORECASE,
    ),
    re.compile(
        r"""\b(?:fetch|axios\.(?:get|post|put|delete|patch))\(\s*['"]https?://[^/'"]+((?:/api|/v[0-9]+|/graphql|/admin|/internal|/debug)[A-Za-z0-9_./{}-]{0,120})['"]""",
        re.IGNORECASE,
    ),
)
_INTERNAL_ENDPOINT_RE = re.compile(
    r"""https?://(?:localhost(?::\d+)?|127\.0\.0\.1(?::\d+)?|10\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d+)?|192\.168\.\d{1,3}\.\d{1,3}(?::\d+)?|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}(?::\d+)?|[A-Za-z0-9.-]+\.(?:internal|local|corp|lan|intranet)(?::\d+)?)""",
    re.IGNORECASE,
)
_DEBUG_ENV_RE = re.compile(
    r"""(?:NODE_ENV\s*[:=]\s*['"]development['"]|\b__DEV__\s*[:=]\s*true\b|\bDEBUG\s*[:=]\s*true\b|process\.env\.[A-Z0-9_]{2,40})"""
)
_CLIENT_SINK_PATTERNS = (
    (
        "postmessage_wildcard_origin",
        re.compile(r"""\.postMessage\s*\([^,\n]{1,120},\s*['"]\*['"]\s*\)"""),
    ),
    (
        "dynamic_eval_or_function",
        re.compile(r"""(?:\beval\s*\(|\bnew\s+Function\s*\()"""),
    ),
    (
        "unsafe_dom_html_sink",
        re.compile(r"""(?:\.innerHTML\s*=|\bdangerouslySetInnerHTML\b|\bdocument\.write\s*\()"""),
    ),
)

JS_SECRET_PATTERNS = (
    (
        "aws_access_key_id",
        "high_signal",
        re.compile(r"(?P<value>(?:AKIA|ASIA)[0-9A-Z]{16})"),
    ),
    (
        "github_token",
        "high_signal",
        re.compile(r"(?P<value>(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"),
    ),
    (
        "slack_token",
        "high_signal",
        re.compile(r"(?P<value>xox[baprs]-[0-9A-Za-z-]{10,})"),
    ),
    (
        "stripe_secret_key",
        "high_signal",
        re.compile(r"(?P<value>(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,})"),
    ),
    (
        "google_api_key",
        "high_signal",
        re.compile(r"(?P<value>AIza[0-9A-Za-z_-]{35})"),
    ),
    (
        "private_key_pem",
        "high_signal",
        re.compile(
            r"(?P<value>-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----)"
        ),
    ),
    (
        "jwt_token",
        "high_signal",
        re.compile(r"(?P<value>eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"),
    ),
    (
        "connection_string_credentials",
        "high_signal",
        re.compile(
            r"(?P<value>(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?)://[^\s/'\":@]{1,64}:[^\s/'\"@]{4,128}@[^\s/'\"]+)",
            re.IGNORECASE,
        ),
    ),
    (
        "api_key",
        "heuristic",
        re.compile(
            r"(?P<label>api[_-]?key|apikey|client[_-]?secret)\s*[:=]\s*"
            r"['\"](?P<value>[A-Za-z0-9_-]{16,})['\"]",
            re.IGNORECASE,
        ),
    ),
    (
        "token_or_secret",
        "heuristic",
        re.compile(
            r"(?P<label>secret|auth[_-]?token|access[_-]?token|token)\s*[:=]\s*"
            r"['\"](?P<value>[A-Za-z0-9_.-]{12,})['\"]",
            re.IGNORECASE,
        ),
    ),
    (
        "password",
        "heuristic",
        re.compile(
            r"(?P<label>password|passwd|pwd)\s*[:=]\s*"
            r"['\"](?P<value>[^\"'\r\n]{6,})['\"]",
            re.IGNORECASE,
        ),
    ),
)


@dataclass(frozen=True)
class SecretMatchObservation:
    pattern_name: str
    signal_tier: str
    matched_label: str
    source_url: str
    source_kind: str
    value_length: int


@dataclass(frozen=True)
class SourceMapObservation:
    source_js_url: str
    map_url: str
    sources_count: int
    sample_sources: Tuple[str, ...]
    has_sources_content: bool


@dataclass
class JSAnalysisResult:
    js_files_analyzed: List[str] = field(default_factory=list)
    inline_scripts_analyzed: int = 0
    source_maps_analyzed: List[SourceMapObservation] = field(default_factory=list)
    api_routes_found: List[str] = field(default_factory=list)
    spa_routes_found: List[str] = field(default_factory=list)
    api_doc_hints: List[str] = field(default_factory=list)
    secret_matches: List[SecretMatchObservation] = field(default_factory=list)
    internal_endpoints: List[Tuple[str, str]] = field(default_factory=list)
    debug_references: List[Tuple[str, str]] = field(default_factory=list)
    client_sink_observations: List[Tuple[str, str]] = field(default_factory=list)
    skipped_oversized_js: List[str] = field(default_factory=list)
    skipped_external_maps: int = 0
    truncated_reasons: List[str] = field(default_factory=list)


def _is_javascript_response(response, url: str) -> bool:
    content_type = (response.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
    if content_type in (
        "application/javascript",
        "text/javascript",
        "application/x-javascript",
        "application/ecmascript",
        "text/ecmascript",
    ):
        return True
    path = urlsplit(url).path.lower()
    if content_type in ("", "text/plain", "application/octet-stream") and path.endswith((".js", ".mjs")):
        return True
    return False


def _normalize_extracted_route(raw_route: str) -> str:
    normalized = _TEMPLATE_EXPR_RE.sub("{param}", raw_route.strip())
    return normalized[:140]


_SPA_NAV_ROUTE_PATTERNS = (
    re.compile(r"""\bpath\s*:\s*["'](/[a-zA-Z0-9_\-/:*{}]+)["']"""),
    re.compile(r"""<Route[^>]+path\s*=\s*["'](/[a-zA-Z0-9_\-/:*{}]+)["']""", re.IGNORECASE),
    re.compile(
        r"""(?:navigate|router\.push|router\.replace|history\.pushState|history\.replaceState)\([^)]*["'](/[a-zA-Z0-9_\-/?=&]+)["']"""
    ),
    re.compile(r"""\bto\s*[:=]\s*["'](/[a-zA-Z0-9_\-/]+)["']"""),
)
_SPA_STATIC_EXT_RE = re.compile(
    r"\.(?:js|mjs|css|map|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|eot|pdf|zip)$",
    re.IGNORECASE,
)


def _inspect_js_text(
    *,
    text: str,
    source_url: str,
    source_kind: str,
    is_placeholder_fn: Callable[[str], bool],
    result: JSAnalysisResult,
    seen_routes: Set[str],
    seen_secrets: Set[Tuple[str, str]],
    seen_internals: Set[Tuple[str, str]],
    seen_debug: Set[Tuple[str, str]],
    seen_sinks: Optional[Set[Tuple[str, str]]] = None,
) -> None:
    if seen_sinks is None:
        seen_sinks = set()

    for route_re in _API_ROUTE_PATTERNS:
        for match in route_re.finditer(text):
            route = _normalize_extracted_route(match.group(1))
            if route and route not in seen_routes:
                seen_routes.add(route)
                result.api_routes_found.append(route)
                lowered = route.lower()
                if any(tok in lowered for tok in ("openapi", "swagger", "api-docs")):
                    result.api_doc_hints.append(route)
            if len(result.api_routes_found) >= 100:
                break

    seen_spa = set(result.spa_routes_found)
    for spa_re in _SPA_NAV_ROUTE_PATTERNS:
        for match in spa_re.finditer(text):
            spa_route = _normalize_extracted_route(match.group(1))
            if (
                not spa_route
                or spa_route in seen_spa
                or spa_route in seen_routes
                or _SPA_STATIC_EXT_RE.search(spa_route.split("?", 1)[0])
            ):
                continue
            seen_spa.add(spa_route)
            result.spa_routes_found.append(spa_route)
            if len(result.spa_routes_found) >= 100:
                break

    for pattern_name, signal_tier, pattern in JS_SECRET_PATTERNS:
        for match in pattern.finditer(text):
            candidate = match.group("value")
            if is_placeholder_fn(candidate):
                continue
            label = (match.groupdict().get("label") or "").strip() or pattern_name
            key = (pattern_name, source_url)
            if key not in seen_secrets:
                seen_secrets.add(key)
                result.secret_matches.append(
                    SecretMatchObservation(
                        pattern_name=pattern_name,
                        signal_tier=signal_tier,
                        matched_label=label,
                        source_url=source_url,
                        source_kind=source_kind,
                        value_length=len(candidate),
                    )
                )
            break

    for match in _INTERNAL_ENDPOINT_RE.finditer(text):
        endpoint = match.group(0)
        key = (source_url, endpoint.lower())
        if key not in seen_internals and len(result.internal_endpoints) < 50:
            seen_internals.add(key)
            result.internal_endpoints.append((source_url, endpoint))

    for match in _DEBUG_ENV_RE.finditer(text):
        marker = match.group(0)[:64]
        key = (source_url, marker)
        if key not in seen_debug and len(result.debug_references) < 50:
            seen_debug.add(key)
            result.debug_references.append((source_url, marker))

    for sink_name, sink_re in _CLIENT_SINK_PATTERNS:
        if sink_re.search(text):
            key = (source_url, sink_name)
            if key not in seen_sinks and len(result.client_sink_observations) < 50:
                seen_sinks.add(key)
                result.client_sink_observations.append((source_url, sink_name))


def _parse_source_map_payload(
    *,
    raw_text: str,
    source_js_url: str,
    map_url: str,
    is_placeholder_fn: Callable[[str], bool],
    result: JSAnalysisResult,
    seen_routes: Set[str],
    seen_secrets: Set[Tuple[str, str]],
    seen_internals: Set[Tuple[str, str]],
    seen_debug: Set[Tuple[str, str]],
    remaining_bytes: int,
    seen_sinks: Optional[Set[Tuple[str, str]]] = None,
) -> int:
    if len(raw_text.encode("utf-8", errors="ignore")) > MAX_JS_FILE_BYTES:
        return 0
    try:
        parsed = json.loads(raw_text)
    except (json.JSONDecodeError, ValueError):
        return 0
    if not isinstance(parsed, dict) or ("sources" not in parsed and "mappings" not in parsed):
        return 0

    raw_sources = parsed.get("sources") if isinstance(parsed.get("sources"), list) else []
    sources = [str(item)[:160] for item in raw_sources if isinstance(item, str)]
    sources_content = parsed.get("sourcesContent")
    has_content = isinstance(sources_content, list) and any(
        isinstance(item, str) and bool(item.strip()) for item in sources_content
    )

    result.source_maps_analyzed.append(
        SourceMapObservation(
            source_js_url=source_js_url,
            map_url=map_url,
            sources_count=len(sources),
            sample_sources=tuple(sources[:10]),
            has_sources_content=has_content,
        )
    )

    consumed = 0
    if has_content:
        for idx, content_item in enumerate(sources_content):
            if not isinstance(content_item, str) or not content_item:
                continue
            item_bytes = len(content_item.encode("utf-8", errors="ignore"))
            if consumed + item_bytes > min(MAX_JS_FILE_BYTES, remaining_bytes):
                break
            consumed += item_bytes
            src_name = sources[idx] if idx < len(sources) else "embedded-source"
            _inspect_js_text(
                text=content_item,
                source_url=f"{map_url} ({src_name})",
                source_kind="source_map",
                is_placeholder_fn=is_placeholder_fn,
                result=result,
                seen_routes=seen_routes,
                seen_secrets=seen_secrets,
                seen_internals=seen_internals,
                seen_debug=seen_debug,
                seen_sinks=seen_sinks,
            )
    return consumed


def run_js_analysis(
    *,
    pages_inspected: Sequence[Tuple[str, Any]],
    same_origin_scripts: Sequence[str],
    scope_policy: ScopePolicy,
    request_fn: Callable[..., Any],
    remaining_budget_fn: Callable[[], int],
    budget_exception_cls: type,
    fatal_exceptions: Tuple[type, ...],
    is_placeholder_fn: Callable[[str], bool],
    max_js_files: int = DEFAULT_MAX_JS_FILES,
    max_source_maps: int = DEFAULT_MAX_SOURCE_MAPS,
    max_file_bytes: int = MAX_JS_FILE_BYTES,
    max_total_bytes: int = MAX_JS_TOTAL_BYTES,
    reserved_requests: int = 0,
    on_error: Optional[Callable[[str], None]] = None,
) -> JSAnalysisResult:
    """
    Perform strictly static, bounded analysis of inline scripts, same-origin JS files, and source maps.
    """
    result = JSAnalysisResult()
    seen_routes: Set[str] = set()
    seen_secrets: Set[Tuple[str, str]] = set()
    seen_internals: Set[Tuple[str, str]] = set()
    seen_debug: Set[Tuple[str, str]] = set()
    seen_sinks: Set[Tuple[str, str]] = set()
    analyzed_bytes = 0
    candidate_maps: List[Tuple[str, str]] = []

    def check_source_map_ref(js_url: str, js_text: str) -> None:
        nonlocal analyzed_bytes
        for match in _SOURCE_MAP_COMMENT_RE.finditer(js_text):
            raw_ref = (match.group(1) or match.group(2) or "").strip()
            if not raw_ref:
                continue
            if raw_ref.startswith("data:application/json"):
                if ";base64," in raw_ref and len(result.source_maps_analyzed) < max_source_maps:
                    b64_part = raw_ref.split(";base64,", 1)[1]
                    if len(b64_part) <= (max_file_bytes * 2):
                        try:
                            decoded = base64.b64decode(b64_part, validate=True).decode(
                                "utf-8", errors="replace"
                            )
                            consumed = _parse_source_map_payload(
                                raw_text=decoded,
                                source_js_url=js_url,
                                map_url="inline-data-sourcemap",
                                is_placeholder_fn=is_placeholder_fn,
                                result=result,
                                seen_routes=seen_routes,
                                seen_secrets=seen_secrets,
                                seen_internals=seen_internals,
                                seen_debug=seen_debug,
                                seen_sinks=seen_sinks,
                                remaining_bytes=max(0, max_total_bytes - analyzed_bytes),
                            )
                            analyzed_bytes += consumed
                        except (ValueError, UnicodeDecodeError):
                            pass
                continue

            try:
                resolved = urljoin(js_url, raw_ref)
                parts = urlsplit(resolved)
                clean_map_url = urlunsplit((parts.scheme.lower(), parts.netloc, parts.path or "/", parts.query, ""))
                scope_policy.validate_url(clean_map_url)
            except (ScopeViolation, ValueError):
                result.skipped_external_maps += 1
                continue
            candidate_maps.append((js_url, clean_map_url))

    # 1. Analyze inline scripts from inspected HTML pages (no network requests).
    for page_url, response in pages_inspected:
        content_type = (response.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
        if content_type not in ("text/html", "application/xhtml+xml"):
            continue
        soup = BeautifulSoup(response.text or "", "html.parser")
        for script_tag in soup.find_all("script"):
            if script_tag.get("src"):
                continue
            script_text = script_tag.get_text() or ""
            if not script_text.strip():
                continue
            script_bytes = len(script_text.encode("utf-8", errors="ignore"))
            if script_bytes > max_file_bytes:
                result.skipped_oversized_js.append(f"{page_url} (inline script)")
                continue
            if analyzed_bytes + script_bytes > max_total_bytes:
                if "JS total analysis byte limit reached" not in result.truncated_reasons:
                    result.truncated_reasons.append("JS total analysis byte limit reached")
                break
            analyzed_bytes += script_bytes
            result.inline_scripts_analyzed += 1
            _inspect_js_text(
                text=script_text,
                source_url=page_url,
                source_kind="inline_script",
                is_placeholder_fn=is_placeholder_fn,
                result=result,
                seen_routes=seen_routes,
                seen_secrets=seen_secrets,
                seen_internals=seen_internals,
                seen_debug=seen_debug,
                seen_sinks=seen_sinks,
            )
            check_source_map_ref(page_url, script_text)

    # 2. Fetch and analyze external same-origin JS files within bounds.
    for js_url in same_origin_scripts:
        if len(result.js_files_analyzed) >= max_js_files:
            reason = f"JS file limit ({max_js_files}) reached"
            if reason not in result.truncated_reasons:
                result.truncated_reasons.append(reason)
            break
        if analyzed_bytes >= max_total_bytes:
            if "JS total analysis byte limit reached" not in result.truncated_reasons:
                result.truncated_reasons.append("JS total analysis byte limit reached")
            break
        if remaining_budget_fn() <= reserved_requests:
            if "HTTP request budget reserved/reached during JS analysis" not in result.truncated_reasons:
                result.truncated_reasons.append("HTTP request budget reserved/reached during JS analysis")
            break
        try:
            response = request_fn("GET", js_url)
        except fatal_exceptions:
            raise
        except budget_exception_cls:
            result.truncated_reasons.append("HTTP request budget reached during JS analysis")
            break
        except Exception as error:
            if on_error:
                on_error(f"JS fetch error for {js_url}: {error}")
            continue

        if response.status_code != 200 or not _is_javascript_response(response, js_url):
            continue

        js_bytes = len(getattr(response, "content", b"") or b"")
        if js_bytes > max_file_bytes:
            result.skipped_oversized_js.append(js_url)
            continue
        if analyzed_bytes + js_bytes > max_total_bytes:
            if "JS total analysis byte limit reached" not in result.truncated_reasons:
                result.truncated_reasons.append("JS total analysis byte limit reached")
            break

        js_text = response.text or ""
        analyzed_bytes += js_bytes
        result.js_files_analyzed.append(js_url)
        _inspect_js_text(
            text=js_text,
            source_url=js_url,
            source_kind="external_js",
            is_placeholder_fn=is_placeholder_fn,
            result=result,
            seen_routes=seen_routes,
            seen_secrets=seen_secrets,
            seen_internals=seen_internals,
            seen_debug=seen_debug,
            seen_sinks=seen_sinks,
        )
        check_source_map_ref(js_url, js_text)

    # 3. Fetch same-origin source maps referenced by analyzed JS.
    seen_map_urls: Set[str] = set()
    for source_js_url, map_url in candidate_maps:
        if map_url in seen_map_urls:
            continue
        seen_map_urls.add(map_url)
        if len(result.source_maps_analyzed) >= max_source_maps:
            reason = f"source map limit ({max_source_maps}) reached"
            if reason not in result.truncated_reasons:
                result.truncated_reasons.append(reason)
            break
        if analyzed_bytes >= max_total_bytes or remaining_budget_fn() <= reserved_requests:
            break
        try:
            map_resp = request_fn("GET", map_url)
        except fatal_exceptions:
            raise
        except budget_exception_cls:
            result.truncated_reasons.append("HTTP request budget reached during source map check")
            break
        except Exception as error:
            if on_error:
                on_error(f"Source map fetch error for {map_url}: {error}")
            continue

        if map_resp.status_code != 200:
            continue
        map_bytes = len(getattr(map_resp, "content", b"") or b"")
        if map_bytes > max_file_bytes or analyzed_bytes + map_bytes > max_total_bytes:
            result.skipped_oversized_js.append(map_url)
            continue
        consumed = _parse_source_map_payload(
            raw_text=map_resp.text or "",
            source_js_url=source_js_url,
            map_url=map_url,
            is_placeholder_fn=is_placeholder_fn,
            result=result,
            seen_routes=seen_routes,
            seen_secrets=seen_secrets,
            seen_internals=seen_internals,
            seen_debug=seen_debug,
            seen_sinks=seen_sinks,
            remaining_bytes=max(0, max_total_bytes - analyzed_bytes),
        )
        analyzed_bytes += map_bytes + consumed

    return result
