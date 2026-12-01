from dataclasses import dataclass, field
import json
import posixpath
import re
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple
from urllib.parse import urljoin, urlsplit, urlunsplit

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover - optional runtime dependency
    yaml = None  # type: ignore

from scope import ScopePolicy, ScopeViolation

DEFAULT_API_SPEC_PATHS = (
    "/openapi.json",
    "/openapi.yaml",
    "/swagger.json",
    "/v3/api-docs",
    "/swagger/v1/swagger.json",
    "/api-docs",
)
DEFAULT_MAX_API_SPECS = 6
MAX_API_SPEC_BYTES = 1024 * 1024
MAX_YAML_LINES = 5000
MAX_YAML_DEPTH = 20

_HTTP_METHODS = frozenset({"get", "post", "put", "delete", "patch", "options", "head", "trace"})
_SENSITIVE_ROUTE_KEYWORDS = (
    "/admin",
    "/internal",
    "/debug",
    "/config",
    "/users",
    "/user",
    "/token",
    "/auth",
    "/export",
    "/backup",
    "/graphql",
    "/actuator",
    "/metrics",
    "/keys",
    "/secret",
)
_API_VERSION_RE = re.compile(r"(?:^|/)(v\d+(?:\.\d+)?)(?:/|$)", re.IGNORECASE)
_YAML_BLOCK_SCALAR_MARKERS = frozenset({"|", "|-", "|+", ">", ">-", ">+"})


@dataclass(frozen=True)
class DiscoveredEndpoint:
    """Static route summary extracted from an OpenAPI/Swagger document (never invoked)."""

    path: str
    methods: Tuple[str, ...]
    auth_declared: bool
    is_sensitive_name: bool


_INTERNAL_SERVER_RE = re.compile(
    r"^https?://(?:\[(?:::1|f[cd][0-9a-f:]+|fe[89ab][0-9a-f:]+)\](?::\d+)?|localhost(?::\d+)?|127\.0\.0\.1(?::\d+)?|10\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d+)?|192\.168\.\d{1,3}\.\d{1,3}(?::\d+)?|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3}(?::\d+)?|[^/]+\.(?:internal|local|corp|lan|intranet)(?::\d+)?)(?:/|$)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class APISpecSummary:
    spec_url: str
    spec_format: str
    spec_version: str
    title: str
    endpoint_count: int
    unauthenticated_endpoints: Tuple[str, ...]
    sensitive_endpoints: Tuple[str, ...]
    insecure_servers: Tuple[str, ...]
    endpoints: Tuple[DiscoveredEndpoint, ...]
    weak_auth_schemes: Tuple[str, ...] = ()
    internal_servers: Tuple[str, ...] = ()
    undefined_security_schemes: Tuple[str, ...] = ()
    deprecated_oauth_flows: Tuple[str, ...] = ()
    api_versions_detected: Tuple[str, ...] = ()
    missing_input_constraints: Tuple[str, ...] = ()
    excessive_data_exposure_indicators: Tuple[str, ...] = ()


@dataclass
class APIDiscoveryResult:
    specs_discovered: List[APISpecSummary] = field(default_factory=list)
    total_routes_discovered: int = 0
    candidate_urls_checked: List[str] = field(default_factory=list)
    malformed_specs: List[str] = field(default_factory=list)
    truncated_reasons: List[str] = field(default_factory=list)


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for index, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if index == 0 or line[index - 1].isspace():
                return line[:index]
    return line


def _parse_yaml_scalar(raw: str) -> Any:
    val = raw.strip()
    if val in ("", "null", "Null", "NULL", "~"):
        return None
    if val in ("true", "True", "TRUE"):
        return True
    if val in ("false", "False", "FALSE"):
        return False
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    if val == "{}":
        return {}
    if val == "[]":
        return []
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        inline_map: Dict[str, Any] = {}
        for part in inner.split(","):
            kv = _split_yaml_key_val(part.strip())
            if kv is None:
                return val
            inline_map[kv[0]] = _parse_yaml_scalar(kv[1])
        return inline_map
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(part) for part in inner.split(",")]
    if re.fullmatch(r"-?\d+", val):
        try:
            return int(val)
        except ValueError:
            return val
    return val


def _split_yaml_key_val(text: str) -> Optional[Tuple[str, str]]:
    in_single = False
    in_double = False
    for index, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if index == len(text) - 1 or text[index + 1].isspace():
                key = _parse_yaml_scalar(text[:index])
                return str(key), text[index + 1 :].strip()
    return None


def parse_safe_yaml_subset(raw_text: str) -> Any:
    """
    Zero-dependency, bounded YAML subset parser for OpenAPI/Swagger documents.
    Supports mappings, sequences, inline collections, and literal/folded block
    scalars (|, >, |-, >-). Rejects YAML tags (!), anchors/aliases (&/*),
    tabs in indentation, and excessive depth/size.
    """
    lines = raw_text.splitlines()
    if len(lines) > MAX_YAML_LINES:
        raise ValueError("YAML specification exceeds maximum supported line count.")

    tokens: List[Tuple[int, str]] = []
    for raw_line in lines:
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise ValueError("Tab indentation is not allowed in YAML.")
        stripped_comment = _strip_yaml_comment(raw_line).rstrip()
        if not stripped_comment.strip() or stripped_comment.strip() in ("---", "..."):
            continue
        indent = len(stripped_comment) - len(stripped_comment.lstrip(" "))
        content = stripped_comment.strip()
        if content.startswith("!") or content.startswith("&") or content.startswith("*"):
            raise ValueError("Unsupported YAML directive/tag/alias syntax.")
        tokens.append((indent, content))

    if not tokens:
        raise ValueError("Empty YAML document.")

    def consume_block_scalar(start_idx: int, parent_indent: int, style: str) -> Tuple[str, int]:
        collected: List[str] = []
        idx = start_idx
        while idx < len(tokens) and tokens[idx][0] > parent_indent:
            collected.append(tokens[idx][1])
            idx += 1
        joiner = "\n" if style.startswith("|") else " "
        return joiner.join(collected), idx

    def parse_block(idx: int, min_indent: int, depth: int) -> Tuple[Any, int]:
        if depth > MAX_YAML_DEPTH:
            raise ValueError("YAML nesting depth exceeded.")
        if idx >= len(tokens):
            return None, idx

        first_indent, first_content = tokens[idx]
        if first_content.startswith("- ") or first_content == "-":
            items: List[Any] = []
            list_indent = first_indent
            while idx < len(tokens):
                cur_indent, cur_content = tokens[idx]
                if cur_indent < list_indent or (
                    cur_indent == list_indent and not (cur_content.startswith("- ") or cur_content == "-")
                ):
                    break
                if cur_indent != list_indent:
                    raise ValueError("Inconsistent YAML list indentation.")
                rest = cur_content[1:].strip() if cur_content != "-" else ""
                if not rest:
                    child, idx = parse_block(idx + 1, list_indent + 1, depth + 1)
                    items.append(child)
                elif rest in _YAML_BLOCK_SCALAR_MARKERS:
                    scalar_text, idx = consume_block_scalar(idx + 1, list_indent, rest)
                    items.append(scalar_text)
                else:
                    kv = _split_yaml_key_val(rest)
                    if kv is not None and not (rest.startswith("{") and rest.endswith("}")):
                        item_dict: Dict[str, Any] = {}
                        key, val_str = kv
                        if val_str in _YAML_BLOCK_SCALAR_MARKERS:
                            scalar_text, idx = consume_block_scalar(idx + 1, list_indent + 1, val_str)
                            item_dict[key] = scalar_text
                        elif val_str:
                            item_dict[key] = _parse_yaml_scalar(val_str)
                            idx += 1
                        else:
                            child, idx = parse_block(idx + 1, list_indent + 2, depth + 1)
                            item_dict[key] = child
                        # Collect sibling keys indented past '-'
                        while idx < len(tokens) and tokens[idx][0] > list_indent:
                            sub_indent, sub_content = tokens[idx]
                            if sub_content.startswith("- "):
                                break
                            sub_kv = _split_yaml_key_val(sub_content)
                            if sub_kv is None:
                                raise ValueError("Invalid YAML mapping entry inside list item.")
                            s_key, s_val = sub_kv
                            if s_val in _YAML_BLOCK_SCALAR_MARKERS:
                                scalar_text, idx = consume_block_scalar(idx + 1, sub_indent, s_val)
                                item_dict[s_key] = scalar_text
                            elif s_val:
                                item_dict[s_key] = _parse_yaml_scalar(s_val)
                                idx += 1
                            else:
                                child, idx = parse_block(idx + 1, sub_indent + 1, depth + 1)
                                item_dict[s_key] = child
                        items.append(item_dict)
                    else:
                        items.append(_parse_yaml_scalar(rest))
                        idx += 1
            return items, idx

        mapping: Dict[str, Any] = {}
        map_indent = first_indent
        while idx < len(tokens):
            cur_indent, cur_content = tokens[idx]
            if cur_indent < map_indent or cur_content.startswith("- "):
                break
            if cur_indent != map_indent:
                raise ValueError("Inconsistent YAML mapping indentation.")
            kv = _split_yaml_key_val(cur_content)
            if kv is None:
                raise ValueError(f"Expected YAML key: value mapping near {cur_content!r}.")
            key, val_str = kv
            if val_str in _YAML_BLOCK_SCALAR_MARKERS:
                scalar_text, idx = consume_block_scalar(idx + 1, map_indent, val_str)
                mapping[key] = scalar_text
            elif val_str:
                mapping[key] = _parse_yaml_scalar(val_str)
                idx += 1
            else:
                if idx + 1 < len(tokens) and tokens[idx + 1][0] > map_indent:
                    child, idx = parse_block(idx + 1, map_indent + 1, depth + 1)
                    mapping[key] = child
                elif idx + 1 < len(tokens) and tokens[idx + 1][0] == map_indent and (
                    tokens[idx + 1][1].startswith("- ") or tokens[idx + 1][1] == "-"
                ):
                    child, idx = parse_block(idx + 1, map_indent, depth + 1)
                    mapping[key] = child
                else:
                    mapping[key] = {}
                    idx += 1
        return mapping, idx

    parsed, final_idx = parse_block(0, 0, 0)
    if final_idx != len(tokens):
        raise ValueError("Unexpected trailing YAML tokens.")
    return parsed


def safe_parse_api_spec(raw_text: str, *, content_type: str = "", url: str = "") -> Tuple[Optional[Dict[str, Any]], str]:
    """Safely parse JSON or YAML OpenAPI/Swagger content without code execution."""
    trimmed = raw_text.lstrip()
    if not trimmed:
        return None, "empty"
    if trimmed.startswith("<"):
        return None, "html"

    looks_json = (
        "json" in content_type.lower()
        or url.lower().endswith(".json")
        or trimmed.startswith("{")
    )
    if looks_json:
        try:
            loaded = json.loads(raw_text)
            if isinstance(loaded, dict):
                return loaded, "json"
            return None, "json"
        except (json.JSONDecodeError, ValueError):
            return None, "malformed_json"

    if yaml is not None:
        try:
            loaded = yaml.safe_load(raw_text)
            if isinstance(loaded, dict):
                return loaded, "yaml"
            return None, "yaml"
        except Exception:
            return None, "malformed_yaml"

    try:
        loaded = parse_safe_yaml_subset(raw_text)
        if isinstance(loaded, dict):
            return loaded, "yaml"
        return None, "yaml"
    except Exception:
        return None, "malformed_yaml"


def _security_allows_anonymous(security_value: Any) -> bool:
    """
    Per OpenAPI 3.0.x §4.7.10 / Swagger 2.0, authentication is not enforced
    (anonymous access allowed) when security is absent, empty ([]), or includes
    an empty Security Requirement Object ({}) such as `security: [{}]` or
    `security: [{"bearerAuth": []}, {}]`.
    """
    if not isinstance(security_value, list) or len(security_value) == 0:
        return True
    for requirement in security_value:
        if isinstance(requirement, dict) and len(requirement) == 0:
            return True
    return False


def _collect_referenced_schemes(security_value: Any) -> Set[str]:
    names: Set[str] = set()
    if not isinstance(security_value, list):
        return names
    for requirement in security_value:
        if isinstance(requirement, dict):
            for scheme_name in requirement.keys():
                if isinstance(scheme_name, str) and scheme_name.strip():
                    names.add(scheme_name.strip())
    return names


def _join_base_path(base_path: str, route_path: str) -> str:
    clean_base = (base_path or "").strip()
    if not clean_base or clean_base == "/":
        return route_path
    clean_base = "/" + clean_base.strip("/")
    if route_path.startswith(clean_base + "/") or route_path == clean_base:
        return route_path
    return f"{clean_base}/{route_path.lstrip('/')}"


def _extract_spec_summary(spec_url: str, spec_format: str, doc: Dict[str, Any]) -> Optional[APISpecSummary]:
    openapi_ver = doc.get("openapi")
    swagger_ver = doc.get("swagger")
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        return None
    has_openapi_ver = isinstance(openapi_ver, (str, int, float)) and not isinstance(openapi_ver, bool)
    has_swagger_ver = isinstance(swagger_ver, (str, int, float)) and not isinstance(swagger_ver, bool)
    if not (has_openapi_ver or has_swagger_ver):
        return None

    version_str = f"OpenAPI {openapi_ver}" if has_openapi_ver else f"Swagger {swagger_ver}"
    info = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    title = str(info.get("title") or "Untitled API")[:128]

    global_security_raw = doc.get("security")
    global_allows_anonymous = _security_allows_anonymous(global_security_raw)
    insecure_servers: List[str] = []
    internal_servers: List[str] = []
    weak_auth_schemes: List[str] = []
    deprecated_oauth_flows: List[str] = []
    versions_found: List[str] = []
    seen_versions: Set[str] = set()

    def record_versions(text: str) -> None:
        for match in _API_VERSION_RE.finditer(text):
            ver = match.group(1).lower()
            if ver not in seen_versions:
                seen_versions.add(ver)
                versions_found.append(ver)

    if isinstance(doc.get("servers"), list):
        for srv in doc["servers"]:
            if isinstance(srv, dict) and isinstance(srv.get("url"), str):
                srv_url = srv["url"].strip()
                record_versions(srv_url)
                if srv_url.lower().startswith("http://"):
                    insecure_servers.append(srv_url[:200])
                if _INTERNAL_SERVER_RE.match(srv_url):
                    internal_servers.append(srv_url[:200])

    raw_host = str(doc.get("host") or "").strip()
    swagger_base_path = str(doc.get("basePath") or "").strip() if has_swagger_ver else ""
    if swagger_base_path:
        record_versions(swagger_base_path)
    if raw_host and _INTERNAL_SERVER_RE.match(f"http://{raw_host}/"):
        internal_servers.append(raw_host[:200])
    if isinstance(doc.get("schemes"), list) and "http" in [str(s).lower() for s in doc["schemes"]]:
        if raw_host:
            suffix = swagger_base_path if swagger_base_path and swagger_base_path != "/" else ""
            insecure_servers.append(f"http://{raw_host}{suffix}"[:200])
        else:
            insecure_servers.append("http://(schemes)")

    schemes_map: Dict[str, Any] = {}
    components = doc.get("components")
    if isinstance(components, dict) and isinstance(components.get("securitySchemes"), dict):
        schemes_map.update(components["securitySchemes"])
    if isinstance(doc.get("securityDefinitions"), dict):
        schemes_map.update(doc["securityDefinitions"])
    for scheme_name, scheme_def in schemes_map.items():
        if not isinstance(scheme_def, dict):
            continue
        s_type = str(scheme_def.get("type") or "").strip().lower()
        s_in = str(scheme_def.get("in") or "").strip().lower()
        s_scheme = str(scheme_def.get("scheme") or "").strip().lower()
        if s_type == "apikey" and s_in == "query":
            param_name = str(scheme_def.get("name") or "key")[:64]
            weak_auth_schemes.append(f"{scheme_name}: apiKey passed in query ({param_name})")
        elif (s_type == "http" and s_scheme == "basic") or s_type == "basic":
            weak_auth_schemes.append(f"{scheme_name}: HTTP Basic authentication")
        elif s_type == "oauth2":
            # OpenAPI 3.x flows object
            flows = scheme_def.get("flows")
            if isinstance(flows, dict):
                for deprecated_flow in ("implicit", "password"):
                    if deprecated_flow in flows:
                        deprecated_oauth_flows.append(f"{scheme_name}: OAuth2 {deprecated_flow} flow")
            # Swagger 2.0 flow string
            s_flow = str(scheme_def.get("flow") or "").strip().lower()
            if s_flow in ("implicit", "password"):
                deprecated_oauth_flows.append(f"{scheme_name}: OAuth2 {s_flow} flow")

    referenced_schemes: Set[str] = _collect_referenced_schemes(global_security_raw)

    endpoints: List[DiscoveredEndpoint] = []
    unauth_routes: List[str] = []
    sensitive_routes: List[str] = []

    for raw_path, path_item in paths.items():
        if not isinstance(raw_path, str) or not isinstance(path_item, dict):
            continue
        full_path = _join_base_path(swagger_base_path, raw_path) if has_swagger_ver else raw_path
        record_versions(full_path)

        methods: List[str] = []
        op_has_unauth = False
        for key, op in path_item.items():
            if not isinstance(key, str) or key.lower() not in _HTTP_METHODS:
                continue
            methods.append(key.upper())
            if isinstance(op, dict):
                if "security" in op:
                    op_sec = op["security"]
                    referenced_schemes.update(_collect_referenced_schemes(op_sec))
                    if _security_allows_anonymous(op_sec):
                        op_has_unauth = True
                elif global_allows_anonymous:
                    op_has_unauth = True
        if not methods:
            continue

        methods_tuple = tuple(sorted(set(methods)))
        lower_path = full_path.lower()
        is_sensitive = any(keyword in lower_path for keyword in _SENSITIVE_ROUTE_KEYWORDS)
        auth_declared = not op_has_unauth
        endpoints.append(
            DiscoveredEndpoint(
                path=full_path[:200],
                methods=methods_tuple,
                auth_declared=auth_declared,
                is_sensitive_name=is_sensitive,
            )
        )
        if not auth_declared:
            unauth_routes.append(f"{','.join(methods_tuple)} {full_path[:140]}")
        if is_sensitive:
            sensitive_routes.append(f"{','.join(methods_tuple)} {full_path[:140]}")

    undefined_schemes = sorted(name for name in referenced_schemes if name not in schemes_map)

    missing_constraints: List[str] = []
    excessive_exposure: List[str] = []
    sensitive_prop_names = {
        "password",
        "password_hash",
        "passhash",
        "secret",
        "client_secret",
        "api_key",
        "private_key",
        "ssn",
        "tax_id",
        "credit_card",
        "card_number",
        "cvv",
        "pin",
        "totp_seed",
        "mfa_secret",
        "recovery_codes",
        "refresh_token",
        "session_token",
        "internal_notes",
        "salary",
    }

    def _inspect_schema_props(schema_obj: Any, context_label: str, *, is_response: bool) -> None:
        if not isinstance(schema_obj, dict):
            return
        props = schema_obj.get("properties")
        if isinstance(props, dict):
            for prop_name, prop_def in props.items():
                if not isinstance(prop_name, str) or not isinstance(prop_def, dict):
                    continue
                lower_prop = prop_name.lower()
                if is_response and any(tok in lower_prop for tok in sensitive_prop_names):
                    excessive_exposure.append(f"{context_label} -> {prop_name}")
                if not is_response:
                    p_type = str(prop_def.get("type") or "").lower()
                    if p_type == "string" and not any(
                        k in prop_def for k in ("maxLength", "pattern", "enum", "format")
                    ):
                        missing_constraints.append(f"{context_label}:{prop_name} (unbounded string)")
                    elif p_type in ("integer", "number") and not any(
                        k in prop_def for k in ("maximum", "minimum", "enum")
                    ):
                        missing_constraints.append(f"{context_label}:{prop_name} (unbounded {p_type})")

    if isinstance(components, dict) and isinstance(components.get("schemas"), dict):
        for s_name, s_def in components["schemas"].items():
            if isinstance(s_name, str) and isinstance(s_def, dict):
                is_resp_name = any(tok in s_name.lower() for tok in ("response", "output", "view", "user", "account", "profile"))
                _inspect_schema_props(s_def, f"schema:{s_name}", is_response=is_resp_name)
    if isinstance(doc.get("definitions"), dict):
        for s_name, s_def in doc["definitions"].items():
            if isinstance(s_name, str) and isinstance(s_def, dict):
                is_resp_name = any(tok in s_name.lower() for tok in ("response", "output", "view", "user", "account", "profile"))
                _inspect_schema_props(s_def, f"definition:{s_name}", is_response=is_resp_name)

    for raw_path, path_item in paths.items():
        if not isinstance(raw_path, str) or not isinstance(path_item, dict):
            continue
        for method_key, op in path_item.items():
            if not isinstance(method_key, str) or method_key.lower() not in _HTTP_METHODS or not isinstance(op, dict):
                continue
            op_label = f"{method_key.upper()} {raw_path[:80]}"
            for param in op.get("parameters") or []:
                if isinstance(param, dict):
                    p_name = str(param.get("name") or "param")
                    p_schema = param.get("schema") if isinstance(param.get("schema"), dict) else param
                    p_type = str(p_schema.get("type") or "").lower()
                    if p_type == "string" and not any(
                        k in p_schema for k in ("maxLength", "pattern", "enum", "format")
                    ):
                        missing_constraints.append(f"{op_label}:{p_name} (unbounded string)")
            req_body = op.get("requestBody")
            if isinstance(req_body, dict) and isinstance(req_body.get("content"), dict):
                for _ct, media in req_body["content"].items():
                    if isinstance(media, dict) and isinstance(media.get("schema"), dict):
                        _inspect_schema_props(media["schema"], op_label, is_response=False)
            responses = op.get("responses")
            if isinstance(responses, dict):
                for status_key, resp_def in responses.items():
                    if not str(status_key).startswith("2") or not isinstance(resp_def, dict):
                        continue
                    if isinstance(resp_def.get("schema"), dict):
                        _inspect_schema_props(resp_def["schema"], f"{op_label} ({status_key})", is_response=True)
                    if isinstance(resp_def.get("content"), dict):
                        for _ct, media in resp_def["content"].items():
                            if isinstance(media, dict) and isinstance(media.get("schema"), dict):
                                _inspect_schema_props(media["schema"], f"{op_label} ({status_key})", is_response=True)

    return APISpecSummary(
        spec_url=spec_url,
        spec_format=spec_format,
        spec_version=version_str,
        title=title,
        endpoint_count=len(endpoints),
        unauthenticated_endpoints=tuple(unauth_routes[:30]),
        sensitive_endpoints=tuple(sensitive_routes[:30]),
        insecure_servers=tuple(dict.fromkeys(insecure_servers[:10])),
        endpoints=tuple(endpoints[:100]),
        weak_auth_schemes=tuple(dict.fromkeys(weak_auth_schemes[:15])),
        internal_servers=tuple(dict.fromkeys(internal_servers[:10])),
        undefined_security_schemes=tuple(undefined_schemes[:15]),
        deprecated_oauth_flows=tuple(dict.fromkeys(deprecated_oauth_flows[:15])),
        api_versions_detected=tuple(versions_found[:10]),
        missing_input_constraints=tuple(dict.fromkeys(missing_constraints[:25])),
        excessive_data_exposure_indicators=tuple(dict.fromkeys(excessive_exposure[:25])),
    )


def compare_documented_vs_discovered_routes(
    specs: Sequence[APISpecSummary],
    discovered_routes: Sequence[str],
) -> Dict[str, Any]:
    """
    Phase 2.3 — Compare documented OpenAPI/Swagger routes against routes discovered
    via web crawling and JavaScript analysis to identify undocumented shadow API routes
    and unreferenced documented routes.
    """
    documented_paths: Set[str] = set()
    template_regexes: List[Tuple[str, Pattern[str]]] = []

    for spec in specs:
        for ep in spec.endpoints:
            norm_p = "/" + (ep.path or "/").split("?", 1)[0].strip("/")
            documented_paths.add(norm_p)
            if "{" in norm_p and "}" in norm_p:
                pattern_str = "^" + re.sub(r"\\\{[^/]+\\\}", r"[^/]+", re.escape(norm_p)) + "$"
                try:
                    template_regexes.append((norm_p, re.compile(pattern_str)))
                except re.error:
                    pass

    discovered_norm: Set[str] = set()
    for raw_r in discovered_routes:
        if not isinstance(raw_r, str) or not raw_r.strip():
            continue
        parsed_path = urlsplit(raw_r.strip()).path or "/"
        norm_r = "/" + parsed_path.strip("/")
        if norm_r != "/":
            discovered_norm.add(norm_r)

    undocumented_shadow_routes: List[str] = []
    matched_documented: Set[str] = set()

    for disc in sorted(discovered_norm):
        if disc in documented_paths:
            matched_documented.add(disc)
            continue
        matched_tpl = False
        for tpl_path, tpl_re in template_regexes:
            if tpl_re.match(disc):
                matched_documented.add(tpl_path)
                matched_tpl = True
                break
        if not matched_tpl:
            undocumented_shadow_routes.append(disc)

    unreferenced_documented_routes = sorted(documented_paths - matched_documented)
    return {
        "documented_route_count": len(documented_paths),
        "discovered_route_count": len(discovered_norm),
        "matched_route_count": len(matched_documented),
        "undocumented_shadow_routes": undocumented_shadow_routes[:30],
        "unreferenced_documented_routes": unreferenced_documented_routes[:30],
    }


def run_api_discovery(
    *,
    base_url: str,
    scope_policy: ScopePolicy,
    request_fn: Callable[..., Any],
    remaining_budget_fn: Callable[[], int],
    budget_exception_cls: type,
    fatal_exceptions: Tuple[type, ...],
    extra_hints: Sequence[str] = (),
    max_specs: int = DEFAULT_MAX_API_SPECS,
    reserved_requests: int = 0,
    on_error: Optional[Callable[[str], None]] = None,
) -> APIDiscoveryResult:
    """
    Safely discover and parse OpenAPI/Swagger specifications within the authorized origin.
    Never sends requests to discovered API endpoints.
    """
    result = APIDiscoveryResult()
    candidates: List[str] = []
    seen_candidates: Set[str] = set()

    def _normalize_candidate(raw_url: str) -> str:
        parts = urlsplit(raw_url)
        norm_path = posixpath.normpath(parts.path or "/")
        if not norm_path.startswith("/"):
            norm_path = "/" + norm_path
        return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), norm_path, parts.query, ""))

    for rel in DEFAULT_API_SPEC_PATHS:
        candidate = _normalize_candidate(urljoin(base_url, rel))
        if candidate not in seen_candidates:
            seen_candidates.add(candidate)
            candidates.append(candidate)

    for hint in extra_hints:
        if not isinstance(hint, str):
            continue
        lower_hint = hint.lower()
        if not any(tok in lower_hint for tok in ("openapi", "swagger", "api-docs", ".yaml", ".yml", ".json")):
            continue
        try:
            candidate = _normalize_candidate(urljoin(base_url, hint))
            scope_policy.validate_url(candidate)
        except (ScopeViolation, ValueError):
            continue
        if candidate not in seen_candidates:
            seen_candidates.add(candidate)
            candidates.append(candidate)

    for candidate_url in candidates:
        if len(result.candidate_urls_checked) >= max_specs:
            reason = f"API discovery probe limit ({max_specs}) reached"
            if reason not in result.truncated_reasons:
                result.truncated_reasons.append(reason)
            break
        if remaining_budget_fn() <= reserved_requests:
            if "HTTP request budget reserved/reached during API discovery" not in result.truncated_reasons:
                result.truncated_reasons.append("HTTP request budget reserved/reached during API discovery")
            break
        result.candidate_urls_checked.append(candidate_url)
        try:
            response = request_fn("GET", candidate_url)
        except fatal_exceptions:
            raise
        except budget_exception_cls:
            result.truncated_reasons.append("HTTP request budget reached during API discovery")
            break
        except Exception as error:
            if on_error:
                on_error(f"API discovery fetch error for {candidate_url}: {error}")
            continue

        if response.status_code != 200:
            continue

        raw_bytes = len(getattr(response, "content", b"") or b"")
        if raw_bytes > MAX_API_SPEC_BYTES:
            result.truncated_reasons.append(f"API spec at {candidate_url} exceeded {MAX_API_SPEC_BYTES} bytes")
            continue

        content_type = response.headers.get("Content-Type", "")
        parsed_doc, fmt = safe_parse_api_spec(
            response.text or "",
            content_type=content_type,
            url=candidate_url,
        )
        if fmt in ("malformed_json", "malformed_yaml"):
            result.malformed_specs.append(f"{candidate_url} ({fmt})")
            continue
        if parsed_doc is None:
            continue

        summary = _extract_spec_summary(candidate_url, fmt, parsed_doc)
        if summary is not None:
            result.specs_discovered.append(summary)
            result.total_routes_discovered += summary.endpoint_count

    return result
