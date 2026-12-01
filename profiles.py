from dataclasses import dataclass
import json
import os
from typing import Any, Dict, Mapping, Optional, Tuple

from reporting import DEFAULT_ALL_REPORT_FORMATS, VALID_REPORT_FORMATS

MAX_CONFIG_FILE_BYTES = 256 * 1024

HARD_LIMITS: Dict[str, Tuple[int, int]] = {
    "max_depth": (0, 5),
    "max_pages": (1, 30),
    "max_requests": (1, 100),
    "timeout": (1, 600),
    "max_js_files": (0, 20),
    "max_api_specs": (0, 20),
}


@dataclass(frozen=True)
class ScanProfile:
    """Named reusable assessment profile bounded by hard safety ceilings."""

    name: str
    description: str
    enable_crawl: bool = True
    max_depth: int = 2
    max_pages: int = 8
    enable_js_analysis: bool = True
    max_js_files: int = 6
    enable_api_discovery: bool = True
    max_api_specs: int = 6
    max_requests: int = 40
    timeout: int = 600
    report_formats: Tuple[str, ...] = ("txt", "json")
    no_banner: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "enable_crawl": self.enable_crawl,
            "max_depth": self.max_depth,
            "max_pages": self.max_pages,
            "enable_js_analysis": self.enable_js_analysis,
            "max_js_files": self.max_js_files,
            "enable_api_discovery": self.enable_api_discovery,
            "max_api_specs": self.max_api_specs,
            "max_requests": self.max_requests,
            "timeout": self.timeout,
            "report_formats": list(self.report_formats),
            "no_banner": self.no_banner,
        }


SCAN_PROFILES: Dict[str, ScanProfile] = {
    "standard": ScanProfile(
        name="standard",
        description="Balanced read-only passive assessment with bounded crawl, static JS, and OpenAPI checks.",
        enable_crawl=True,
        max_depth=2,
        max_pages=8,
        enable_js_analysis=True,
        max_js_files=6,
        enable_api_discovery=True,
        max_api_specs=6,
        max_requests=40,
        timeout=600,
        report_formats=("txt", "json"),
        no_banner=False,
    ),
    "quick": ScanProfile(
        name="quick",
        description="Fast low-footprint assessment suitable for rapid posture checks.",
        enable_crawl=True,
        max_depth=1,
        max_pages=3,
        enable_js_analysis=True,
        max_js_files=3,
        enable_api_discovery=True,
        max_api_specs=3,
        max_requests=18,
        timeout=180,
        report_formats=("txt", "json"),
        no_banner=False,
    ),
    "deep": ScanProfile(
        name="deep",
        description="Broad authorized passive coverage within strict hard request/time safety limits.",
        enable_crawl=True,
        max_depth=4,
        max_pages=20,
        enable_js_analysis=True,
        max_js_files=15,
        enable_api_discovery=True,
        max_api_specs=12,
        max_requests=85,
        timeout=600,
        report_formats=("txt", "json", "md", "sarif"),
        no_banner=False,
    ),
    "all": ScanProfile(
        name="all",
        description="Authorized ALL-mode advanced assessment with expanded bounded crawl, JS, API, and request ceilings.",
        enable_crawl=True,
        max_depth=4,
        max_pages=20,
        enable_js_analysis=True,
        max_js_files=15,
        enable_api_discovery=True,
        max_api_specs=12,
        max_requests=90,
        timeout=600,
        report_formats=("txt", "json", "md", "sarif"),
        no_banner=False,
    ),
    "ci": ScanProfile(
        name="ci",
        description="Deterministic CI/CD pipeline profile emitting JSON and SARIF 2.1.0 without ASCII banner.",
        enable_crawl=True,
        max_depth=1,
        max_pages=5,
        enable_js_analysis=True,
        max_js_files=4,
        enable_api_discovery=True,
        max_api_specs=4,
        max_requests=25,
        timeout=240,
        report_formats=("json", "sarif"),
        no_banner=True,
    ),
    "api-focused": ScanProfile(
        name="api-focused",
        description="Prioritizes OpenAPI/Swagger specification parsing and client-side JS API route extraction.",
        enable_crawl=True,
        max_depth=1,
        max_pages=4,
        enable_js_analysis=True,
        max_js_files=10,
        enable_api_discovery=True,
        max_api_specs=15,
        max_requests=50,
        timeout=300,
        report_formats=("txt", "json", "md"),
        no_banner=False,
    ),
}

ALLOWED_CONFIG_KEYS = frozenset(
    {
        "profile",
        "allow_private",
        "active",
        "enable_crawl",
        "max_depth",
        "max_pages",
        "enable_js_analysis",
        "max_js_files",
        "enable_api_discovery",
        "max_api_specs",
        "max_requests",
        "timeout",
        "output_dir",
        "report_formats",
        "fail_on",
        "fail_on_regression",
        "authorization_ref",
        "assessor",
        "baseline",
        "save_baseline",
        "triage_file",
        "history_dir",
        "no_banner",
        "enabled_active_modules",
        "additional_origins",
        "enable_dns_security",
        "enable_graphql_check",
        "enable_browser",
        "verify_remediation",
    }
)

FORBIDDEN_CONFIG_KEYS = frozenset({"authorized"})


def get_profile(name: str) -> ScanProfile:
    key = (name or "").strip().lower()
    if key not in SCAN_PROFILES:
        valid = ", ".join(sorted(SCAN_PROFILES.keys()))
        raise ValueError(f"Unknown scan profile {name!r}. Choose from: {valid}.")
    return SCAN_PROFILES[key]


def _validate_int_range(key: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"Config field '{key}' must be an integer.")
    low, high = HARD_LIMITS[key]
    if not (low <= value <= high):
        raise ValueError(f"Config field '{key}' must be between {low} and {high}.")
    return value


def _validate_report_formats(raw: Any) -> Tuple[str, ...]:
    if isinstance(raw, str):
        tokens = [tok.strip().lower() for tok in raw.split(",") if tok.strip()]
    elif isinstance(raw, list) and all(isinstance(item, str) for item in raw):
        tokens = [item.strip().lower() for item in raw if item.strip()]
    else:
        raise ValueError("Config field 'report_formats' must be a list of strings or comma-separated string.")
    if not tokens:
        raise ValueError("Config field 'report_formats' must not be empty.")
    if "all-html" in tokens or "all_html" in tokens:
        return VALID_REPORT_FORMATS
    if "all" in tokens:
        return DEFAULT_ALL_REPORT_FORMATS
    invalid = [tok for tok in tokens if tok not in VALID_REPORT_FORMATS]
    if invalid:
        raise ValueError(
            f"Unsupported report format(s) in config: {', '.join(invalid)}. "
            f"Choose from {', '.join(VALID_REPORT_FORMATS)}, or all."
        )
    return tuple(dict.fromkeys(tokens))


def load_scan_config(path: str) -> Dict[str, Any]:
    """
    Load and validate a local JSON scan configuration file.
    Authorization ('authorized') cannot be enabled via config files and must always
    be explicitly confirmed on the command line or caller API.
    """
    if not path or not os.path.isfile(path):
        raise ValueError(f"Configuration file does not exist: {path}")
    if os.path.getsize(path) > MAX_CONFIG_FILE_BYTES:
        raise ValueError(
            f"Configuration file exceeds maximum allowed size ({MAX_CONFIG_FILE_BYTES} bytes)."
        )
    try:
        with open(path, "r", encoding="utf-8") as handle:
            raw = json.load(handle)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        raise ValueError(f"Could not parse configuration JSON: {error}") from error

    if not isinstance(raw, dict):
        raise ValueError("Configuration file must contain a JSON object.")

    for forbidden in FORBIDDEN_CONFIG_KEYS:
        if forbidden in raw:
            raise ValueError(
                f"Config field '{forbidden}' is not permitted in config files; "
                "pass --authorized explicitly at runtime."
            )

    unknown = sorted(set(raw.keys()) - ALLOWED_CONFIG_KEYS)
    if unknown:
        raise ValueError(f"Unsupported configuration field(s): {', '.join(unknown)}.")

    validated: Dict[str, Any] = {}
    if "profile" in raw and raw["profile"] is not None:
        if not isinstance(raw["profile"], str):
            raise ValueError("Config field 'profile' must be a string.")
        validated["profile"] = get_profile(raw["profile"]).name

    bool_fields = (
        "allow_private",
        "active",
        "enable_crawl",
        "enable_js_analysis",
        "enable_api_discovery",
        "fail_on_regression",
        "no_banner",
        "enable_dns_security",
        "enable_graphql_check",
        "enable_browser",
        "verify_remediation",
    )
    for field in bool_fields:
        if field in raw:
            if not isinstance(raw[field], bool):
                raise ValueError(f"Config field '{field}' must be a boolean.")
            validated[field] = raw[field]

    for int_field in HARD_LIMITS:
        if int_field in raw:
            validated[int_field] = _validate_int_range(int_field, raw[int_field])

    if "report_formats" in raw:
        validated["report_formats"] = _validate_report_formats(raw["report_formats"])

    if "fail_on" in raw and raw["fail_on"] is not None:
        if not isinstance(raw["fail_on"], str):
            raise ValueError("Config field 'fail_on' must be a string.")
        fail_val = raw["fail_on"].strip().lower()
        if fail_val not in ("none", "informational", "low", "medium", "high", "critical"):
            raise ValueError(f"Unsupported fail_on threshold in config: {fail_val!r}.")
        validated["fail_on"] = fail_val

    str_fields = (
        "output_dir",
        "authorization_ref",
        "assessor",
        "baseline",
        "save_baseline",
        "triage_file",
        "history_dir",
    )
    for sfield in str_fields:
        if sfield in raw and raw[sfield] is not None:
            if not isinstance(raw[sfield], str):
                raise ValueError(f"Config field '{sfield}' must be a string.")
            validated[sfield] = raw[sfield].strip()

    for list_field in ("enabled_active_modules", "additional_origins"):
        if list_field in raw and raw[list_field] is not None:
            if not isinstance(raw[list_field], list) or not all(isinstance(x, str) for x in raw[list_field]):
                raise ValueError(f"Config field '{list_field}' must be a list of strings.")
            validated[list_field] = tuple(x.strip() for x in raw[list_field] if x.strip())

    return validated


def resolve_effective_settings(
    *,
    profile_name: Optional[str] = None,
    config_data: Optional[Mapping[str, Any]] = None,
    cli_overrides: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Resolve effective scan settings with strict precedence:
      CLI explicit overrides > config JSON > selected profile > 'standard' defaults.
    """
    cfg = dict(config_data or {})
    overrides = dict(cli_overrides or {})

    chosen_profile_name = (
        overrides.get("profile")
        or profile_name
        or cfg.get("profile")
        or "standard"
    )
    profile = get_profile(str(chosen_profile_name))

    effective: Dict[str, Any] = {
        "profile": profile.name,
        "allow_private": False,
        "active": False,
        "enable_crawl": profile.enable_crawl,
        "max_depth": profile.max_depth,
        "max_pages": profile.max_pages,
        "enable_js_analysis": profile.enable_js_analysis,
        "max_js_files": profile.max_js_files,
        "enable_api_discovery": profile.enable_api_discovery,
        "max_api_specs": profile.max_api_specs,
        "max_requests": profile.max_requests,
        "timeout": profile.timeout,
        "output_dir": ".",
        "report_formats": profile.report_formats,
        "fail_on": "none",
        "fail_on_regression": False,
        "authorization_ref": None,
        "assessor": None,
        "baseline": None,
        "save_baseline": None,
        "triage_file": None,
        "history_dir": None,
        "no_banner": profile.no_banner,
    }

    for key, value in cfg.items():
        if key == "profile":
            continue
        effective[key] = value

    for key, value in overrides.items():
        if key == "profile":
            continue
        if value is not None:
            effective[key] = value

    for int_field in HARD_LIMITS:
        effective[int_field] = _validate_int_range(int_field, effective[int_field])

    return effective
