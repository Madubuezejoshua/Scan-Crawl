from dataclasses import dataclass, field
import re
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from scope import ScopePolicy, ScopeViolation

_RATE_LIMIT_HEADERS = (
    "ratelimit-limit",
    "ratelimit-remaining",
    "ratelimit-reset",
    "ratelimit-policy",
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "x-ratelimit-reset",
    "retry-after",
)

_COOKIE_TECH_SIGNATURES: Tuple[Tuple[str, str, str, str], ...] = (
    ("jsessionid", "Java Servlet / JSP", "runtime", "Medium"),
    ("phpsessid", "PHP", "runtime", "High"),
    ("asp.net_sessionid", "ASP.NET", "framework", "High"),
    (".aspxauth", "ASP.NET", "framework", "High"),
    ("laravel_session", "Laravel", "framework", "High"),
    ("xsrf-token", "CSRF-Cookie Framework (Laravel/Angular/Rails)", "framework", "Low"),
    ("csrftoken", "Django", "framework", "Medium"),
    ("connect.sid", "Express (Node.js)", "framework", "High"),
    ("_rails_session", "Ruby on Rails", "framework", "High"),
    ("wordpress_logged_in", "WordPress", "cms", "High"),
    ("wp-settings-", "WordPress", "cms", "High"),
    ("drupal.visitor", "Drupal", "cms", "High"),
    ("cf_clearance", "Cloudflare", "cdn_waf", "High"),
)

_HEADER_TECH_SIGNATURES: Tuple[Tuple[str, re.Pattern, str, str, str], ...] = (
    ("server", re.compile(r"\bnginx(?:/([\d.]+))?", re.I), "nginx", "web_server", "High"),
    ("server", re.compile(r"\bapache(?:/([\d.]+))?", re.I), "Apache HTTP Server", "web_server", "High"),
    ("server", re.compile(r"\bmicrosoft-iis(?:/([\d.]+))?", re.I), "Microsoft IIS", "web_server", "High"),
    ("server", re.compile(r"\bcloudflare\b", re.I), "Cloudflare", "cdn_waf", "High"),
    ("server", re.compile(r"\benvoy\b", re.I), "Envoy Proxy", "proxy", "High"),
    ("server", re.compile(r"\bgunicorn(?:/([\d.]+))?", re.I), "Gunicorn", "app_server", "High"),
    ("server", re.compile(r"\buvicorn\b", re.I), "Uvicorn", "app_server", "High"),
    ("server", re.compile(r"\bwerkzeug(?:/([\d.]+))?", re.I), "Werkzeug / Flask", "framework", "High"),
    ("server", re.compile(r"\bcaddy\b", re.I), "Caddy", "web_server", "High"),
    ("x-powered-by", re.compile(r"\bexpress\b", re.I), "Express (Node.js)", "framework", "High"),
    ("x-powered-by", re.compile(r"\bnext\.js(?:\s+([\d.]+))?", re.I), "Next.js", "framework", "High"),
    ("x-powered-by", re.compile(r"\bphp(?:/([\d.]+))?", re.I), "PHP", "runtime", "High"),
    ("x-powered-by", re.compile(r"\basp\.net\b", re.I), "ASP.NET", "framework", "High"),
    ("x-aspnet-version", re.compile(r"([\d.]+)", re.I), "ASP.NET", "framework", "High"),
    ("x-drupal-cache", re.compile(r".+", re.I), "Drupal", "cms", "High"),
    ("x-generator", re.compile(r"([A-Za-z0-9 ._/-]{2,64})", re.I), "{match}", "cms", "Medium"),
    ("cf-ray", re.compile(r".+", re.I), "Cloudflare", "cdn_waf", "High"),
    ("x-amz-cf-id", re.compile(r".+", re.I), "Amazon CloudFront", "cdn_waf", "High"),
    ("x-vercel-id", re.compile(r".+", re.I), "Vercel", "platform", "High"),
    ("x-served-by", re.compile(r"\bcache-", re.I), "Fastly", "cdn_waf", "Medium"),
)

_HTML_TECH_PATTERNS: Tuple[Tuple[re.Pattern, str, str, str], ...] = (
    (re.compile(r'id=["\']__NEXT_DATA__["\']', re.I), "Next.js", "framework", "High"),
    (re.compile(r"\bwindow\.__NUXT__\b", re.I), "Nuxt.js", "framework", "High"),
    (re.compile(r"\bng-version=[\"']([\d.]+)[\"']", re.I), "Angular", "frontend", "High"),
    (re.compile(r"\bdata-reactroot\b|\b__REACT_DEVTOOLS_GLOBAL_HOOK__\b", re.I), "React", "frontend", "Medium"),
    (re.compile(r"/wp-content/|/wp-includes/", re.I), "WordPress", "cms", "High"),
    (re.compile(r"\bDrupal\.settings\b|drupalSettings", re.I), "Drupal", "cms", "High"),
    (re.compile(r"\bjquery(?:[-.](\d+\.\d+(?:\.\d+)?))?(?:\.min)?\.js\b", re.I), "jQuery", "library", "Medium"),
    (re.compile(r"\bbootstrap(?:[-.](\d+\.\d+(?:\.\d+)?))?(?:\.min)?\.(?:js|css)\b", re.I), "Bootstrap", "library", "Medium"),
    (re.compile(r"\bvue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js\b", re.I), "Vue.js", "frontend", "Medium"),
)


@dataclass(frozen=True)
class HeaderInconsistency:
    header_name: str
    present_pages: Tuple[str, ...]
    missing_pages: Tuple[str, ...]


@dataclass
class AppIntelligenceReport:
    technologies: List[Dict[str, Any]] = field(default_factory=list)
    third_party_origins: List[Dict[str, Any]] = field(default_factory=list)
    sri_total_external_assets: int = 0
    sri_protected_assets: int = 0
    sri_coverage_percent: Optional[float] = None
    header_inconsistencies: List[HeaderInconsistency] = field(default_factory=list)
    rate_limit_headers_observed: List[str] = field(default_factory=list)
    uncached_sensitive_responses: List[str] = field(default_factory=list)

    @property
    def third_party_inventory(self) -> Dict[str, Any]:
        return {
            "external_origin_count": len(self.third_party_origins),
            "origins": list(self.third_party_origins),
            "sri_external_assets": self.sri_total_external_assets,
            "sri_protected_assets": self.sri_protected_assets,
            "sri_coverage_percent": self.sri_coverage_percent,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "technologies": list(self.technologies),
            "third_party_inventory": self.third_party_inventory,
            "header_inconsistencies": [
                {
                    "header": item.header_name,
                    "present_on_count": len(item.present_pages),
                    "missing_on_count": len(item.missing_pages),
                    "present_pages": list(item.present_pages[:10]),
                    "missing_pages": list(item.missing_pages[:10]),
                }
                for item in self.header_inconsistencies
            ],
            "rate_limit_headers_observed": list(self.rate_limit_headers_observed),
            "uncached_sensitive_responses": list(self.uncached_sensitive_responses[:15]),
        }


def _extract_raw_cookie_names(response: Any) -> List[str]:
    names: List[str] = []
    raw_headers: List[str] = []
    raw_obj = getattr(response, "raw", None)
    raw_hdrs = getattr(raw_obj, "headers", None) if raw_obj is not None else None
    if raw_hdrs is not None and hasattr(raw_hdrs, "getlist"):
        try:
            raw_headers = list(raw_hdrs.getlist("Set-Cookie"))
        except Exception:
            raw_headers = []
    if not raw_headers:
        header_val = response.headers.get("Set-Cookie")
        if isinstance(header_val, str) and header_val.strip():
            raw_headers = [header_val]

    for header_line in raw_headers:
        first_part = header_line.split(";", 1)[0]
        if "=" in first_part:
            cname = first_part.split("=", 1)[0].strip()
            if cname:
                names.append(cname)

    for cookie in getattr(response, "cookies", ()) or ():
        cname = getattr(cookie, "name", "")
        if cname and cname not in names:
            names.append(cname)
    return names


def _is_html(response: Any) -> bool:
    ctype = (response.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
    return ctype in ("text/html", "application/xhtml+xml")


def _is_json(response: Any) -> bool:
    ctype = (response.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
    return ctype == "application/json" or ctype.endswith("+json")


def _has_clickjacking_protection(headers: Mapping[str, Any]) -> bool:
    xfo = (headers.get("X-Frame-Options") or "").strip().upper()
    if xfo in ("DENY", "SAMEORIGIN"):
        return True
    csp = (headers.get("Content-Security-Policy") or "").strip().lower()
    if "frame-ancestors" in csp:
        match = re.search(r"frame-ancestors\s+([^;,]+)", csp)
        if match:
            tokens = match.group(1).strip().split()
            if tokens and not any(tok in ("*", "http:", "https:") for tok in tokens):
                return True
    return False


def analyze_application_intelligence(
    *,
    pages_inspected: Sequence[Tuple[str, Any]],
    scope_policy: ScopePolicy,
    target_is_https: bool,
    page_label_fn=None,
) -> AppIntelligenceReport:
    """
    Perform strictly passive application, third-party dependency, header consistency,
    and operational hygiene analysis across already-fetched responses (0 extra HTTP requests).
    """
    report = AppIntelligenceReport()
    if not pages_inspected:
        return report

    def label_for(url: str) -> str:
        return page_label_fn(url) if page_label_fn else url

    tech_map: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def record_tech(name: str, category: str, confidence: str, evidence: str, version: Optional[str] = None) -> None:
        clean_name = name.strip()[:80]
        if not clean_name:
            return
        key = (clean_name.lower(), category)
        existing = tech_map.get(key)
        conf_rank = {"High": 3, "Medium": 2, "Low": 1}
        if existing is None:
            tech_map[key] = {
                "name": clean_name,
                "category": category,
                "version": version.strip()[:32] if isinstance(version, str) and version.strip() else None,
                "confidence": confidence,
                "evidence": [evidence[:120]],
            }
        else:
            if version and not existing.get("version"):
                existing["version"] = version.strip()[:32]
            if conf_rank.get(confidence, 0) > conf_rank.get(existing["confidence"], 0):
                existing["confidence"] = confidence
            if evidence[:120] not in existing["evidence"] and len(existing["evidence"]) < 5:
                existing["evidence"].append(evidence[:120])

    third_party_map: Dict[str, Dict[str, Any]] = {}
    rate_limit_seen: Set[str] = set()
    uncached_sensitive: List[str] = []

    consistency_headers = [
        ("Content-Security-Policy", lambda h: bool((h.get("Content-Security-Policy") or "").strip())),
        ("X-Content-Type-Options", lambda h: (h.get("X-Content-Type-Options") or "").strip().lower() == "nosniff"),
        ("Clickjacking Protection (X-Frame-Options/CSP)", _has_clickjacking_protection),
        ("Referrer-Policy", lambda h: bool((h.get("Referrer-Policy") or "").strip())),
    ]
    if target_is_https:
        consistency_headers.insert(
            0,
            ("Strict-Transport-Security", lambda h: bool((h.get("Strict-Transport-Security") or "").strip())),
        )
    header_presence: Dict[str, Tuple[List[str], List[str]]] = {
        name: ([], []) for name, _ in consistency_headers
    }

    sri_assets_seen: Set[Tuple[str, str]] = set()
    sri_protected_seen: Set[Tuple[str, str]] = set()

    for raw_url, response in pages_inspected:
        page_lbl = label_for(raw_url)
        headers = response.headers or {}
        lower_headers = {str(k).lower(): str(v) for k, v in headers.items()}

        # 1. Rate-limit header visibility
        for rl_hdr in _RATE_LIMIT_HEADERS:
            if rl_hdr in lower_headers:
                rate_limit_seen.add(rl_hdr)

        # 2. Header consistency tracking (for 2xx/3xx pages)
        if 200 <= getattr(response, "status_code", 200) < 400:
            for hdr_label, predicate in consistency_headers:
                present_list, missing_list = header_presence[hdr_label]
                if predicate(headers):
                    present_list.append(page_lbl)
                else:
                    missing_list.append(page_lbl)

        # 3. Cache-Control hygiene on JSON / cookie-setting sensitive responses
        cc_value = lower_headers.get("cache-control", "").lower()
        cc_tokens = {tok.strip() for tok in cc_value.split(",") if tok.strip()}
        vary_tokens = {tok.strip().lower() for tok in lower_headers.get("vary", "").split(",") if tok.strip()}
        sets_cookie = bool(_extract_raw_cookie_names(response))
        if (_is_json(response) and (sets_cookie or "authorization" in vary_tokens or "cookie" in vary_tokens)) or (
            sets_cookie and "public" in cc_tokens
        ):
            if "no-store" not in cc_tokens and page_lbl not in uncached_sensitive:
                uncached_sensitive.append(page_lbl)

        # 4. Header-based technology fingerprinting
        for hdr_key, pattern, tech_name, category, confidence in _HEADER_TECH_SIGNATURES:
            hdr_val = lower_headers.get(hdr_key)
            if not hdr_val:
                continue
            match = pattern.search(hdr_val)
            if match:
                version = match.group(1) if match.lastindex else None
                resolved_name = match.group(1).strip() if tech_name == "{match}" and match.lastindex else tech_name
                if tech_name == "{match}":
                    version = None
                record_tech(resolved_name, category, confidence, f"header:{hdr_key}", version=version)

        # 5. Cookie-based technology fingerprinting
        for cookie_name in _extract_raw_cookie_names(response):
            lower_cname = cookie_name.lower()
            for prefix, tech_name, category, confidence in _COOKIE_TECH_SIGNATURES:
                if lower_cname == prefix or lower_cname.startswith(prefix):
                    record_tech(tech_name, category, confidence, f"cookie:{cookie_name}")

        # 6. HTML-based technology fingerprinting & third-party resource inventory
        if not _is_html(response):
            continue
        html_body = response.text or ""
        if not html_body:
            continue

        for pattern, tech_name, category, confidence in _HTML_TECH_PATTERNS:
            match = pattern.search(html_body)
            if match:
                version = match.group(1) if match.lastindex else None
                record_tech(tech_name, category, confidence, "html_marker", version=version)

        soup = BeautifulSoup(html_body, "html.parser")
        for meta in soup.find_all("meta"):
            if str(meta.get("name") or "").strip().lower() == "generator":
                gen_content = str(meta.get("content") or "").strip()
                if gen_content:
                    record_tech(gen_content[:64], "cms_or_generator", "High", "meta:generator")

        tag_attr_kinds = (
            ("script", "src", "script"),
            ("link", "href", "stylesheet"),
            ("iframe", "src", "iframe"),
            ("form", "action", "form_action"),
            ("img", "src", "media"),
        )
        for tag_name, attr, kind in tag_attr_kinds:
            for tag in soup.find_all(tag_name):
                if tag_name == "link":
                    rels = {tok.lower() for tok in (tag.get("rel") or [])}
                    if "stylesheet" not in rels:
                        continue
                raw_ref = tag.get(attr)
                ref = raw_ref.strip() if isinstance(raw_ref, str) else ""
                if not ref or not ref.lower().startswith(("http://", "https://")):
                    continue
                parsed = urlsplit(ref)
                if not parsed.hostname:
                    continue
                try:
                    ext_host = ScopePolicy.normalize_hostname(parsed.hostname)
                except ScopeViolation:
                    continue
                if ext_host == scope_policy.approved_hostname:
                    continue

                origin_key = f"{parsed.scheme.lower()}://{ext_host}"
                entry = third_party_map.setdefault(
                    origin_key,
                    {
                        "origin": origin_key,
                        "host": ext_host,
                        "scheme": parsed.scheme.lower(),
                        "resource_types": set(),
                        "asset_count": 0,
                        "sri_protected_count": 0,
                        "sri_missing_count": 0,
                    },
                )
                entry["resource_types"].add(kind)
                entry["asset_count"] += 1

                if kind in ("script", "stylesheet"):
                    asset_key = (kind, f"{origin_key}{parsed.path}")
                    sri_assets_seen.add(asset_key)
                    if tag.get("integrity"):
                        entry["sri_protected_count"] += 1
                        sri_protected_seen.add(asset_key)
                    else:
                        entry["sri_missing_count"] += 1

    # Finalize technology list
    report.technologies = sorted(
        tech_map.values(),
        key=lambda item: (item["category"], item["name"].lower()),
    )[:30]

    # Finalize third-party inventory
    origins_list: List[Dict[str, Any]] = []
    for item in sorted(third_party_map.values(), key=lambda x: (-x["asset_count"], x["origin"])):
        origins_list.append(
            {
                "origin": item["origin"],
                "host": item["host"],
                "scheme": item["scheme"],
                "resource_types": sorted(item["resource_types"]),
                "asset_count": item["asset_count"],
                "sri_protected_count": item["sri_protected_count"],
                "sri_missing_count": item["sri_missing_count"],
            }
        )
    report.third_party_origins = origins_list[:30]
    report.sri_total_external_assets = len(sri_assets_seen)
    report.sri_protected_assets = len(sri_protected_seen)
    if report.sri_total_external_assets > 0:
        report.sri_coverage_percent = round(
            (report.sri_protected_assets / report.sri_total_external_assets) * 100.0,
            1,
        )

    # Finalize header consistency (only when >= 2 pages were evaluated AND header is split)
    for hdr_label, (present_pages, missing_pages) in header_presence.items():
        unique_present = tuple(dict.fromkeys(present_pages))
        unique_missing = tuple(dict.fromkeys(missing_pages))
        if unique_present and unique_missing:
            report.header_inconsistencies.append(
                HeaderInconsistency(
                    header_name=hdr_label,
                    present_pages=unique_present,
                    missing_pages=unique_missing,
                )
            )

    report.rate_limit_headers_observed = sorted(rate_limit_seen)
    report.uncached_sensitive_responses = uncached_sensitive
    return report
