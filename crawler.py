from collections import deque
from dataclasses import dataclass, field
import hashlib
import ipaddress
import posixpath
import re
from typing import Any, Callable, Deque, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup

from scope import ScopePolicy, ScopeViolation, canonical_ip_text

DEFAULT_CRAWL_MAX_DEPTH = 2
DEFAULT_CRAWL_MAX_PAGES = 8
DEFAULT_CRAWL_MAX_RESOURCES = 60
MAX_ALLOWED_CRAWL_DEPTH = 5
MAX_ALLOWED_CRAWL_PAGES = 30
MAX_ALLOWED_CRAWL_RESOURCES = 200

_NON_PAGE_EXTENSIONS = frozenset(
    {
        ".7z",
        ".avi",
        ".bmp",
        ".css",
        ".csv",
        ".doc",
        ".docx",
        ".eot",
        ".gif",
        ".gz",
        ".ico",
        ".jpeg",
        ".jpg",
        ".js",
        ".json",
        ".map",
        ".mjs",
        ".mov",
        ".mp3",
        ".mp4",
        ".otf",
        ".pdf",
        ".png",
        ".rar",
        ".svg",
        ".tar",
        ".ttf",
        ".txt",
        ".wav",
        ".webm",
        ".webp",
        ".woff",
        ".woff2",
        ".xml",
        ".yaml",
        ".yml",
        ".zip",
    }
)
_IGNORED_SCHEMES = ("#", "mailto:", "javascript:", "tel:", "data:", "blob:", "about:")
_API_DOC_HINT_RE = re.compile(r"(?:openapi|swagger|api-docs|\.ya?ml(?:\?|$))", re.IGNORECASE)


@dataclass(frozen=True)
class DiscoveredForm:
    """Immutable record of an HTML form discovered passively (never submitted)."""

    page_url: str
    action_url: str
    method: str
    input_names: Tuple[str, ...]
    has_password_input: bool
    has_file_input: bool
    hidden_input_names: Tuple[str, ...] = ()


@dataclass
class CrawlResult:
    """Aggregated output of a bounded same-origin crawl."""

    pages_discovered: List[str] = field(default_factory=list)
    pages_inspected: List[Tuple[str, Any]] = field(default_factory=list)
    pages_skipped: List[str] = field(default_factory=list)
    pages_rejected_by_scope: List[str] = field(default_factory=list)
    pages_failed: List[str] = field(default_factory=list)
    skipped_reasons: Dict[str, int] = field(default_factory=dict)
    resources_discovered: List[str] = field(default_factory=list)
    same_origin_scripts: List[str] = field(default_factory=list)
    forms: List[DiscoveredForm] = field(default_factory=list)
    api_hints: List[str] = field(default_factory=list)
    skipped_external_urls_count: int = 0
    duplicate_urls_skipped: int = 0
    duplicate_content_skipped: int = 0
    truncated_reasons: List[str] = field(default_factory=list)


def _normalize_url_path(raw_path: str) -> str:
    if not raw_path:
        return "/"
    trailing_slash = raw_path.endswith("/")
    normalized = posixpath.normpath(raw_path)
    if not normalized.startswith("/"):
        normalized = "/" + normalized
    if trailing_slash and normalized != "/" and not normalized.endswith("/"):
        normalized += "/"
    return normalized


def normalize_crawl_url(
    base_url: str,
    raw_ref: str,
    scope_policy: ScopePolicy,
) -> Tuple[Optional[str], bool]:
    """
    Resolve and normalize a candidate link against base_url and scope_policy.

    Returns (normalized_url, is_external_or_out_of_scope).
    """
    if not isinstance(raw_ref, str):
        return None, False
    cleaned = raw_ref.strip()
    if not cleaned or cleaned.lower().startswith(_IGNORED_SCHEMES):
        return None, False

    try:
        resolved = urljoin(base_url, cleaned)
        parts = urlsplit(resolved)
        port = parts.port
    except ValueError:
        return None, True
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname:
        return None, True

    path = _normalize_url_path(parts.path or "/")
    candidate = urlunsplit((scheme, parts.netloc, path, parts.query, ""))
    try:
        scope_policy.validate_url(candidate)
    except (ScopeViolation, ValueError):
        return None, True

    default_port = 443 if scheme == "https" else 80
    norm_host = scope_policy.normalize_hostname(parts.hostname)
    try:
        ip_obj = ipaddress.ip_address(norm_host)
        ip_text = canonical_ip_text(ip_obj)
        host_str = f"[{ip_text}]" if ip_obj.version == 6 else ip_text
    except ValueError:
        host_str = norm_host
    netloc = host_str if (port is None or port == default_port) else f"{host_str}:{port}"
    return urlunsplit((scheme, netloc, path, parts.query, "")), False


def _is_html_response(response) -> bool:
    content_type = (response.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
    if content_type in ("text/html", "application/xhtml+xml"):
        return True
    if content_type:
        return False
    snippet = (getattr(response, "text", "") or "")[:2048].lower()
    return any(marker in snippet for marker in ("<!doctype html", "<html", "<body", "<a ", "<form"))


def _looks_like_non_html_asset(url: str) -> bool:
    path = urlsplit(url).path.lower()
    for ext in _NON_PAGE_EXTENSIONS:
        if path.endswith(ext):
            return True
    return False


def _extract_forms(
    page_url: str,
    soup: BeautifulSoup,
    scope_policy: ScopePolicy,
    *,
    base_url: Optional[str] = None,
) -> List[DiscoveredForm]:
    forms: List[DiscoveredForm] = []
    action_base = base_url or page_url
    for form in soup.find_all("form"):
        raw_action = (form.get("action") or "").strip()
        if raw_action:
            try:
                resolved_action = urljoin(action_base, raw_action)
                parts = urlsplit(resolved_action)
                safe_netloc = parts.netloc.rsplit("@", 1)[-1]
                action_url = urlunsplit((parts.scheme.lower(), safe_netloc, parts.path or "/", "", ""))
            except ValueError:
                action_url = page_url
        else:
            action_url = page_url
        method = (form.get("method") or "GET").strip().upper() or "GET"

        names: List[str] = []
        hidden_names: List[str] = []
        seen_names: Set[str] = set()
        seen_hidden: Set[str] = set()
        has_password = False
        has_file = False
        for field_tag in form.find_all(["input", "select", "textarea"]):
            input_type = (field_tag.get("type") or "").strip().lower()
            if input_type == "password":
                has_password = True
            if input_type == "file":
                has_file = True
            name = (field_tag.get("name") or field_tag.get("id") or "").strip()
            if name and name not in seen_names:
                seen_names.add(name)
                names.append(name[:64])
            if input_type == "hidden" and name and name not in seen_hidden:
                seen_hidden.add(name)
                hidden_names.append(name[:64])

        forms.append(
            DiscoveredForm(
                page_url=page_url,
                action_url=action_url,
                method=method,
                input_names=tuple(names[:25]),
                has_password_input=has_password,
                has_file_input=has_file,
                hidden_input_names=tuple(hidden_names[:25]),
            )
        )
    return forms


def run_bounded_crawl(
    *,
    start_url: str,
    initial_response,
    scope_policy: ScopePolicy,
    request_fn: Callable[..., Any],
    remaining_budget_fn: Callable[[], int],
    budget_exception_cls: type,
    fatal_exceptions: Tuple[type, ...],
    seed_urls: Sequence[str] = (),
    max_depth: int = DEFAULT_CRAWL_MAX_DEPTH,
    max_pages: int = DEFAULT_CRAWL_MAX_PAGES,
    max_resources: int = DEFAULT_CRAWL_MAX_RESOURCES,
    reserved_requests: int = 0,
    on_error: Optional[Callable[[str], None]] = None,
) -> CrawlResult:
    """
    Crawl same-origin HTML links safely within strict depth, page, resource, and request bounds.
    """
    result = CrawlResult()
    start_norm, out_of_scope = normalize_crawl_url(start_url, start_url, scope_policy)
    if not start_norm or out_of_scope:
        return result

    queued_urls: Set[str] = {start_norm}
    visited_urls: Set[str] = set()
    seen_hashes: Set[str] = set()
    resources_set: Set[str] = set()
    scripts_set: Set[str] = set()
    api_hints_set: Set[str] = set()
    skipped_set: Set[str] = set()
    rejected_set: Set[str] = set()
    failed_set: Set[str] = set()

    result.pages_discovered.append(start_norm)

    def record_page_skipped(url: str, reason_key: str) -> None:
        result.skipped_reasons[reason_key] = result.skipped_reasons.get(reason_key, 0) + 1
        if url and url not in skipped_set and len(result.pages_skipped) < 100:
            skipped_set.add(url)
            result.pages_skipped.append(url)

    def record_scope_rejected(base: str, raw_ref: str) -> None:
        result.skipped_external_urls_count += 1
        try:
            resolved = urljoin(base, (raw_ref or "").strip())
            parts = urlsplit(resolved)
            safe_netloc = parts.netloc.rsplit("@", 1)[-1].lower()
            safe_label = urlunsplit((parts.scheme.lower(), safe_netloc, _normalize_url_path(parts.path or "/"), "", ""))
        except ValueError:
            safe_label = "(malformed-url)"
        if safe_label and safe_label not in rejected_set and len(result.pages_rejected_by_scope) < 100:
            rejected_set.add(safe_label)
            result.pages_rejected_by_scope.append(safe_label)

    def record_page_failed(url: str) -> None:
        if url and url not in failed_set and len(result.pages_failed) < 100:
            failed_set.add(url)
            result.pages_failed.append(url)

    def add_resource(raw_url: str, *, base_url: str = start_norm, is_script: bool = False) -> None:
        nonlocal resources_set
        cleaned = (raw_url or "").strip()
        if not cleaned or cleaned.lower().startswith(_IGNORED_SCHEMES):
            return
        try:
            resolved = urljoin(base_url, cleaned)
            parts = urlsplit(resolved)
        except ValueError:
            return
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            return
        safe_netloc = parts.netloc.rsplit("@", 1)[-1].lower()
        norm_res = urlunsplit((parts.scheme.lower(), safe_netloc, _normalize_url_path(parts.path or "/"), "", ""))
        if len(resources_set) < max_resources:
            if norm_res not in resources_set:
                resources_set.add(norm_res)
                result.resources_discovered.append(norm_res)
        elif "resource limit" not in " ".join(result.truncated_reasons):
            result.truncated_reasons.append(f"resource limit ({max_resources}) reached")

        if is_script:
            norm_script, external = normalize_crawl_url(base_url, cleaned, scope_policy)
            if external:
                record_scope_rejected(base_url, cleaned)
            elif norm_script and norm_script not in scripts_set:
                scripts_set.add(norm_script)
                result.same_origin_scripts.append(norm_script)

    queue: Deque[Tuple[str, int, Any]] = deque([(start_norm, 0, initial_response)])

    if max_depth >= 1 and seed_urls:
        for raw_seed in seed_urls:
            if len(result.pages_discovered) >= max_pages * 2:
                break
            norm_seed, is_ext = normalize_crawl_url(start_norm, str(raw_seed), scope_policy)
            if is_ext:
                record_scope_rejected(start_norm, str(raw_seed))
                continue
            if not norm_seed or _looks_like_non_html_asset(norm_seed) or norm_seed in queued_urls:
                continue
            queued_urls.add(norm_seed)
            result.pages_discovered.append(norm_seed)
            if 1 + len(queue) < max_pages:
                queue.append((norm_seed, 1, None))
            else:
                record_page_skipped(norm_seed, "page_limit")

    while queue:
        current_url, depth, prefetched_response = queue.popleft()
        if current_url in visited_urls:
            result.duplicate_urls_skipped += 1
            record_page_skipped(current_url, "duplicate_url")
            continue

        if len(result.pages_inspected) >= max_pages:
            reason = f"page limit ({max_pages}) reached"
            if reason not in result.truncated_reasons:
                result.truncated_reasons.append(reason)
            record_page_skipped(current_url, "page_limit")
            while queue:
                rem_url, _d, _r = queue.popleft()
                record_page_skipped(rem_url, "page_limit")
            break

        if prefetched_response is None:
            if remaining_budget_fn() <= reserved_requests:
                reason = "HTTP request budget reserved/reached during crawl"
                if reason not in result.truncated_reasons:
                    result.truncated_reasons.append(reason)
                record_page_skipped(current_url, "budget_limit")
                while queue:
                    rem_url, _d, _r = queue.popleft()
                    record_page_skipped(rem_url, "budget_limit")
                break
            try:
                response = request_fn("GET", current_url)
            except fatal_exceptions:
                raise
            except budget_exception_cls:
                reason = "HTTP request budget reached during crawl"
                if reason not in result.truncated_reasons:
                    result.truncated_reasons.append(reason)
                record_page_skipped(current_url, "budget_limit")
                while queue:
                    rem_url, _d, _r = queue.popleft()
                    record_page_skipped(rem_url, "budget_limit")
                break
            except Exception as error:
                if on_error:
                    on_error(f"Crawl fetch error for {current_url}: {error}")
                record_page_failed(current_url)
                visited_urls.add(current_url)
                continue
        else:
            response = prefetched_response

        visited_urls.add(current_url)
        final_url, final_out = normalize_crawl_url(
            current_url, getattr(response, "url", current_url) or current_url, scope_policy
        )
        if final_url and not final_out and final_url != current_url:
            if final_url not in queued_urls:
                queued_urls.add(final_url)
                result.pages_discovered.append(final_url)
            if final_url in visited_urls:
                result.duplicate_urls_skipped += 1
                record_page_skipped(final_url, "duplicate_url")
                continue
            visited_urls.add(final_url)

        body_bytes = getattr(response, "content", None)
        if body_bytes is None:
            body_bytes = (getattr(response, "text", "") or "").encode("utf-8", errors="replace")
        body_hash = hashlib.sha256(body_bytes).hexdigest()
        body_sig = f"{getattr(response, 'status_code', 200)}:{body_hash}"
        is_duplicate_body = body_sig in seen_hashes and len(result.pages_inspected) > 0
        if is_duplicate_body:
            result.duplicate_content_skipped += 1
            record_page_skipped(final_url if (final_url and not final_out) else current_url, "duplicate_content")
            continue
        seen_hashes.add(body_sig)

        inspected_url = final_url if (final_url and not final_out) else current_url
        result.pages_inspected.append((inspected_url, response))

        if not _is_html_response(response):
            record_page_skipped(inspected_url, "non_html")
            continue

        soup = BeautifulSoup(response.text or "", "html.parser")
        page_base_url = inspected_url
        base_tag = soup.find("base", href=True)
        if base_tag is not None:
            candidate_base, base_external = normalize_crawl_url(
                inspected_url, str(base_tag.get("href") or ""), scope_policy
            )
            if candidate_base and not base_external:
                page_base_url = candidate_base

        result.forms.extend(_extract_forms(inspected_url, soup, scope_policy, base_url=page_base_url))

        for script_tag in soup.find_all("script"):
            src = script_tag.get("src")
            if isinstance(src, str) and src.strip():
                add_resource(src, base_url=page_base_url, is_script=True)

        for attr, tags in (
            ("href", ("link",)),
            ("src", ("img", "iframe", "source", "video", "audio", "embed")),
            ("poster", ("video",)),
            ("data", ("object",)),
        ):
            for tag in soup.find_all(tags):
                raw_val = tag.get(attr)
                if isinstance(raw_val, str) and raw_val.strip():
                    add_resource(raw_val, base_url=page_base_url, is_script=False)

        candidate_page_tags = list(soup.find_all(["a", "area"]))
        for link_el in soup.find_all("link", href=True):
            rels = [r.lower() for r in (link_el.get("rel") or [])]
            if any(r in ("next", "prev") for r in rels):
                candidate_page_tags.append(link_el)

        for link_tag in candidate_page_tags:
            href = link_tag.get("href")
            if not isinstance(href, str) or not href.strip():
                continue
            norm_link, is_external = normalize_crawl_url(page_base_url, href, scope_policy)
            if is_external:
                record_scope_rejected(page_base_url, href)
                continue
            if not norm_link:
                continue

            if _API_DOC_HINT_RE.search(norm_link) and norm_link not in api_hints_set:
                api_hints_set.add(norm_link)
                result.api_hints.append(norm_link)

            if _looks_like_non_html_asset(norm_link):
                add_resource(
                    norm_link,
                    base_url=page_base_url,
                    is_script=urlsplit(norm_link).path.lower().endswith(".js"),
                )
                continue

            if norm_link in queued_urls:
                result.duplicate_urls_skipped += 1
                continue

            queued_urls.add(norm_link)
            result.pages_discovered.append(norm_link)

            if depth + 1 > max_depth:
                reason = f"depth limit ({max_depth}) reached"
                if reason not in result.truncated_reasons:
                    result.truncated_reasons.append(reason)
                record_page_skipped(norm_link, "depth_limit")
                continue

            if len(result.pages_inspected) + len(queue) < max_pages:
                queue.append((norm_link, depth + 1, None))
            else:
                reason = f"page limit ({max_pages}) reached"
                if reason not in result.truncated_reasons:
                    result.truncated_reasons.append(reason)
                record_page_skipped(norm_link, "page_limit")

    return result
