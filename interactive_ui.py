"""Interactive terminal application for SCAN CRAWL.

Provides one-command interactive startup, strict URL & authorization validation,
the 8-choice assessment selection menu ([1] EVERYTHING, [2] ALL, [3]-[7] Quick Categories,
[8] OTHERS), Argon2id password-protected ALL mode with 4-step company authorization
and related-asset scope approval, centralized module-registry execution, real-time
progress rendering, confirmed vs. unverified finding counts, exact absolute report paths,
graceful interruption/error handling, and multi-scan sessions on top of the existing
VulnScanner engine without duplicating any security or scanning logic.
"""

from datetime import datetime
import ipaddress
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, TextIO, Tuple
from urllib.parse import urlparse

from all_mode_auth import AllModePasswordManager, read_hidden_password
from findings import Severity, ValidationStatus
from module_registry import (
    AssessmentModuleDefinition,
    DiscoveredRelatedAsset,
    MAIN_MENU_CHOICES,
    discover_candidate_related_assets,
    get_all_mode_modules,
    get_everything_mode_modules,
    get_others_menu_modules,
    resolve_modules_for_main_selection,
)
from platform_utils import (
    collect_environment_report,
    configure_console_io,
    detect_platform,
    format_environment_report,
    get_terminal_columns,
    normalize_local_path,
    supports_ansi_color,
)
from profiles import SCAN_PROFILES, resolve_effective_settings
from reporting import VALID_REPORT_FORMATS
from scope import ScopePolicy, ScopeViolation, has_control_chars, has_url_userinfo

_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_USERINFO_URL_RE = re.compile(r"(?P<scheme>https?://)[^/\s@]+@", re.IGNORECASE)
_QUERY_URL_RE = re.compile(r"(?P<base>https?://[^\s?#]+)\?[^\s#]*", re.IGNORECASE)
_FRAGMENT_URL_RE = re.compile(r"(?P<base>https?://[^\s#]+)#[^\s]*", re.IGNORECASE)
_BEARER_TOKEN_RE = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]+")
_BASIC_AUTH_RE = re.compile(r"(?i)(Basic\s+)[A-Za-z0-9+/=]+")
_COOKIE_HEADER_RE = re.compile(r"(?i)((?:Set-)?Cookie:\s*)[^\r\n]+")
_API_KEY_HEADER_RE = re.compile(
    r"(?i)((?:X-API-Key|X-Auth-Token|Authorization|Proxy-Authorization)\s*:\s*)[^\r\n]+"
)

_FORMAT_LABELS = {
    "txt": "TXT",
    "json": "JSON",
    "sarif": "SARIF",
    "md": "Markdown",
    "html": "HTML",
    "baseline": "Baseline",
}

_RESET = "\033[0m"
_BOLD = "\033[1m"
_RED = "\033[31m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_CYAN = "\033[36m"
_MAGENTA = "\033[35m"
_DIM = "\033[2m"


def redact_ui_text(message: Any) -> str:
    """Strip credentials, tokens, queries, and fragments from UI error messages."""
    text = _USERINFO_URL_RE.sub(r"\g<scheme><redacted>@", str(message))
    text = _QUERY_URL_RE.sub(r"\g<base>?<redacted>", text)
    text = _FRAGMENT_URL_RE.sub(r"\g<base>#<redacted>", text)
    text = _BEARER_TOKEN_RE.sub(r"\1<redacted>", text)
    text = _BASIC_AUTH_RE.sub(r"\1<redacted>", text)
    text = _COOKIE_HEADER_RE.sub(r"\1<redacted>", text)
    return _API_KEY_HEADER_RE.sub(r"\1<redacted>", text)


def default_reports_base_dir() -> str:
    """Return the default absolute base directory for interactive scan reports."""
    project_root = os.path.dirname(os.path.abspath(__file__))
    return os.path.abspath(os.path.join(project_root, "reports"))


def allocate_scan_report_dir(
    base_dir: Optional[str] = None,
    *,
    now: Optional[datetime] = None,
) -> str:
    """Atomically allocate a unique per-scan directory (scan_YYYY-MM-DD_NNN).

    Never overwrites or reuses an existing scan report directory.
    """
    resolved_base = os.path.abspath(
        normalize_local_path(base_dir, default=default_reports_base_dir())
        or default_reports_base_dir()
    )
    os.makedirs(resolved_base, exist_ok=True)
    stamp = (now or datetime.now()).strftime("%Y-%m-%d")
    for seq in range(1, 10000):
        candidate = os.path.join(resolved_base, f"scan_{stamp}_{seq:03d}")
        try:
            os.makedirs(candidate, exist_ok=False)
            return os.path.abspath(candidate)
        except FileExistsError:
            continue
    raise OSError(f"Could not allocate a unique scan report directory in '{resolved_base}'.")


def validate_interactive_url(
    raw_value: str,
    *,
    allow_private: bool = False,
    active: bool = False,
) -> str:
    """Validate user-entered target URL strictly without silently altering targets.

    Requires an explicit http:// or https:// scheme and valid hostname/IP, then
    checks the same ScopePolicy rules enforced by VulnScanner.
    """
    value = (raw_value or "").strip()
    if not value:
        raise ValueError("Please enter a target URL (for example: https://example.com).")
    if any(ch.isspace() for ch in value):
        raise ValueError("Invalid URL: spaces or whitespace are not allowed.")
    if has_control_chars(value):
        raise ValueError("Invalid URL: control characters are not allowed.")

    lower = value.lower()
    if not lower.startswith(("http://", "https://")):
        if "://" in value:
            raise ValueError("Unsupported URL scheme: only http:// and https:// URLs are allowed.")
        raise ValueError(
            "Invalid URL: please include http:// or https:// (for example: https://example.com)."
        )

    parsed = urlparse(value)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Unsupported URL scheme: only http:// and https:// URLs are allowed.")
    if not parsed.hostname:
        raise ValueError("Invalid URL: a hostname or IP address is required.")
    if "\\" in parsed.netloc:
        raise ValueError("Invalid URL: authority contains illegal characters.")
    if has_url_userinfo(parsed):
        raise ValueError("Invalid URL: credentials inside URLs are not supported.")

    try:
        port = parsed.port
    except ValueError as err:
        raise ValueError("Invalid URL: port must be a valid number between 1 and 65535.") from err
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Invalid URL: port must be between 1 and 65535.")

    hostname = parsed.hostname.rstrip(".")
    if not hostname:
        raise ValueError("Invalid URL: a hostname or IP address is required.")
    is_ip_literal = False
    try:
        ipaddress.ip_address(hostname)
        is_ip_literal = True
    except ValueError:
        if ".." in hostname or len(hostname) > 253:
            raise ValueError("Invalid URL: hostname format is invalid.")
        labels = hostname.split(".")
        if any(not _HOSTNAME_LABEL_RE.match(label) for label in labels):
            raise ValueError("Invalid URL: hostname contains invalid characters.")

    # Pre-validate against the exact ScopePolicy used by VulnScanner.
    policy = ScopePolicy(value, authorized=True, allow_private=allow_private, active=active)
    if is_ip_literal:
        policy.approve_initial_addresses([hostname])
    return value


def _check_local_network_available() -> bool:
    """Check whether a local network route exists without transmitting any packets."""
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.25)
        # UDP connect only inspects the OS routing table; zero packets are sent.
        sock.connect(("198.51.100.1", 53))
        return True
    except OSError:
        try:
            if sock is not None:
                sock.close()
            sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            sock.settimeout(0.25)
            sock.connect(("2001:db8::1", 53))
            return True
        except OSError:
            return False
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def collect_system_status(
    *,
    active: bool = False,
    report_formats: Sequence[str] = VALID_REPORT_FORMATS,
) -> Dict[str, Any]:
    """Collect real runtime status indicators for the interactive home screen."""
    py_ok = sys.version_info >= (3, 10)
    deps_ok = True
    for mod_name in ("requests", "bs4"):
        try:
            __import__(mod_name)
        except ImportError:
            deps_ok = False
            break

    engine_ready = py_ok and deps_ok
    network_available = _check_local_network_available()
    formats_label = ", ".join(
        _FORMAT_LABELS.get(fmt.lower(), fmt.upper()) for fmt in report_formats
    )

    return {
        "engine_ready": engine_ready,
        "engine_label": "Ready" if engine_ready else "Unavailable (missing dependencies)",
        "network_available": network_available,
        "network_label": "Available" if network_available else "Limited / Offline",
        "scanner_label": (
            ("Ready (Active enabled)" if active else "Ready")
            if engine_ready
            else "Unavailable"
        ),
        "reports_label": f"Enabled ({formats_label})",
    }


def format_elapsed(seconds: float) -> str:
    total = max(0, int(seconds))
    minutes, secs = divmod(total, 60)
    hours, minutes = divmod(minutes, 60)
    if hours:
        return f"{hours:02d}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"


def format_progress_bar(percent: int, width: int = 20, *, use_unicode: bool = True) -> str:
    clamped = max(0, min(100, int(percent)))
    bar_width = max(10, int(width))
    filled = int(round((clamped / 100.0) * bar_width))
    filled = max(0, min(bar_width, filled))
    fill_ch = "\u2588" if use_unicode else "#"
    empty_ch = "\u2591" if use_unicode else "-"
    return (fill_ch * filled) + (empty_ch * (bar_width - filled))


def _stream_supports_unicode(stream: TextIO) -> bool:
    encoding = (getattr(stream, "encoding", None) or "utf-8").lower()
    try:
        "\u2588\u2591".encode(encoding)
        return True
    except (LookupError, UnicodeEncodeError):
        return False


def describe_scan_error(exc: BaseException) -> Tuple[str, str]:
    """Return a clean, redacted (category_title, user_message) pair for any scan error."""
    if isinstance(exc, KeyboardInterrupt):
        return (
            "Scan Interrupted",
            "The scan was interrupted by the user. Partial findings were preserved where available.",
        )
    if isinstance(exc, ScopeViolation):
        return (
            "Target Blocked by Scope Policy",
            redact_ui_text(str(exc)),
        )
    if isinstance(exc, socket.gaierror):
        return (
            "DNS Resolution Failed",
            "Could not resolve the target hostname. Check the domain name and network connectivity.",
        )
    if isinstance(exc, (ssl.SSLError,)):
        return (
            "TLS Verification Failed",
            "TLS certificate validation failed for this target. Strict certificate verification remains enforced.",
        )
    if isinstance(exc, PermissionError):
        return (
            "Insufficient Filesystem Permissions",
            f"Could not write scan output due to directory permissions: {redact_ui_text(str(exc))}",
        )
    if isinstance(exc, TimeoutError):
        return (
            "Scan Timed Out",
            redact_ui_text(str(exc)) or "The scan reached its configured execution timeout.",
        )

    exc_name = type(exc).__name__
    exc_mod = type(exc).__module__
    if exc_mod.startswith("requests"):
        if "SSLError" in exc_name:
            return (
                "TLS Verification Failed",
                "TLS certificate verification failed for this target. Strict certificate verification remains enforced.",
            )
        if "Timeout" in exc_name:
            return (
                "Connection Timed Out",
                "The target did not respond within the allowed timeout window.",
            )
        if "ConnectionError" in exc_name:
            return (
                "Target Unavailable / Network Error",
                "Could not connect to the target host. Verify the host is reachable and your network is connected.",
            )

    if isinstance(exc, OSError):
        return (
            "Report / Filesystem Error",
            redact_ui_text(str(exc)),
        )
    if isinstance(exc, ValueError):
        return (
            "Invalid Configuration or Input",
            redact_ui_text(str(exc)),
        )
    return (
        "Unexpected Scanner Error",
        redact_ui_text(str(exc)) or "An unexpected error occurred during the scan.",
    )


def classify_scanner_error_messages(errors: Sequence[str]) -> Tuple[str, str]:
    """Classify recorded scanner errors (e.g., unreachable target, TLS failure, timeout)."""
    joined = " ".join(str(item) for item in errors).lower()
    if any(tok in joined for tok in ("certificate_verify_failed", "sslerror", "tls", "certificate verify failed")):
        return (
            "TLS Verification Failed",
            "TLS certificate validation failed while connecting to this target. Strict certificate verification remains enforced.",
        )
    if any(
        tok in joined
        for tok in (
            "connection refused",
            "newconnectionerror",
            "failed to establish a new connection",
            "network is unreachable",
            "connection reset",
            "max retries exceeded",
        )
    ):
        return (
            "Target Unavailable / Network Error",
            "Could not reach the target host during HTTP checks. Verify the target is online and reachable from your network.",
        )
    if any(tok in joined for tok in ("timed out", "timeout")):
        return (
            "Connection / Scan Timed Out",
            "One or more scan requests timed out before receiving a response from the target.",
        )
    if any(tok in joined for tok in ("name or service not known", "nodename nor servname", "getaddrinfo failed")):
        return (
            "DNS Resolution Failed",
            "Could not resolve the target hostname. Check the domain name and network connectivity.",
        )
    if errors:
        return ("Scan Completed With Errors", redact_ui_text(errors[0]))
    return ("Scan Did Not Complete", "One or more required assessment stages failed.")


def can_open_directory_interactively() -> bool:
    info = detect_platform()
    if info.is_windows:
        return True
    if info.platform_id == "macos":
        return shutil.which("open") is not None
    if info.is_termux:
        return shutil.which("termux-open") is not None
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")) and (
        shutil.which("xdg-open") is not None
    )


def open_report_directory(directory_path: str) -> Tuple[bool, str]:
    """Open a report directory ONLY when explicitly requested by the user."""
    abs_path = os.path.abspath(directory_path)
    if not os.path.isdir(abs_path):
        return False, f"Directory does not exist: {abs_path}"
    info = detect_platform()
    popen_kwargs: Dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    try:
        if info.is_windows:
            if hasattr(os, "startfile"):
                os.startfile(abs_path)  # type: ignore[attr-defined]
            else:
                subprocess.Popen(["explorer", abs_path], **popen_kwargs)
            return True, f"Opened directory in File Explorer: {abs_path}"
        if info.platform_id == "macos":
            opener = shutil.which("open")
            if opener:
                subprocess.Popen([opener, abs_path], **popen_kwargs)
                return True, f"Opened directory in Finder: {abs_path}"
        if info.is_termux:
            opener = shutil.which("termux-open")
            if opener:
                subprocess.Popen([opener, abs_path], **popen_kwargs)
                return True, f"Requested Android handler for: {abs_path}"
            return False, f"No folder opener available in Termux. Copy path: {abs_path}"
        opener = shutil.which("xdg-open")
        if opener and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            subprocess.Popen([opener, abs_path], **popen_kwargs)
            return True, f"Opened directory: {abs_path}"
        return False, f"No desktop file manager detected. Copy path: {abs_path}"
    except OSError as err:
        return False, f"Could not open directory ({redact_ui_text(str(err))}). Copy path: {abs_path}"


def summarize_severity_counts(scanner: Any) -> Dict[str, int]:
    """Extract exact severity counts from the scanner's summary or findings list."""
    counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0,
    }
    last_summary = getattr(scanner, "last_summary", None)
    if isinstance(last_summary, Mapping) and isinstance(last_summary.get("severity_counts"), Mapping):
        raw = last_summary["severity_counts"]
        for key in counts:
            counts[key] = int(raw.get(key, 0) or 0)
        return counts

    for finding in getattr(scanner, "structured_findings", ()) or ():
        sev = getattr(finding, "severity", None)
        sev_val = sev.value if isinstance(sev, Severity) else str(sev or "Informational")
        if sev_val in counts:
            counts[sev_val] += 1
        else:
            counts["Informational"] += 1
    return counts


def summarize_verification_counts(scanner: Any) -> Dict[str, int]:
    """Summarize confirmed versus unverified/observed/review findings."""
    confirmed = 0
    unverified = 0
    for finding in getattr(scanner, "structured_findings", ()) or ():
        v_status = getattr(finding, "validation_status", None)
        v_tier = str(getattr(finding, "verification_tier", "") or "").lower()
        val_str = v_status.value if isinstance(v_status, ValidationStatus) else str(v_status or "").lower()
        if val_str == "confirmed" or v_tier in ("confirmed_active", "confirmed_passive", "confirmed"):
            confirmed += 1
        else:
            unverified += 1
    return {
        "confirmed": confirmed,
        "unverified": unverified,
    }


def extract_findings_summary(scanner: Any) -> List[Dict[str, Any]]:
    """Return a severity-prioritized, redacted summary list of findings for terminal review."""
    rank_map = {
        "Critical": 5,
        "High": 4,
        "Medium": 3,
        "Low": 2,
        "Informational": 1,
    }
    items: List[Dict[str, Any]] = []
    for finding in getattr(scanner, "structured_findings", ()) or ():
        sev = getattr(finding, "severity", None)
        sev_val = sev.value if isinstance(sev, Severity) else str(sev or "Informational")
        cat = getattr(finding, "category", None)
        cat_val = getattr(cat, "value", str(cat or ""))
        v_status = getattr(finding, "validation_status", None)
        v_val = v_status.value if isinstance(v_status, ValidationStatus) else str(v_status or "observed")
        items.append(
            {
                "finding_id": str(getattr(finding, "finding_id", "") or ""),
                "severity": sev_val,
                "rank": rank_map.get(sev_val, 0),
                "title": redact_ui_text(getattr(finding, "title", "Unnamed finding") or "Unnamed finding"),
                "cwe": getattr(finding, "cwe", None),
                "category": cat_val,
                "validation_status": v_val,
                "affected_url": redact_ui_text(getattr(finding, "affected_url", "") or ""),
                "remediation": redact_ui_text(getattr(finding, "remediation", "") or ""),
            }
        )
    items.sort(key=lambda item: (-int(item["rank"]), item["title"]))
    return items


def list_recent_scan_directories(base_dir: str, *, limit: int = 10) -> List[Tuple[str, int]]:
    """Return up to `limit` most recent scan_* directories under base_dir with file counts."""
    resolved = os.path.abspath(base_dir)
    if not os.path.isdir(resolved):
        return []
    entries: List[Tuple[float, str, int]] = []
    try:
        for name in os.listdir(resolved):
            if not name.startswith("scan_"):
                continue
            full_path = os.path.join(resolved, name)
            if not os.path.isdir(full_path):
                continue
            try:
                mtime = os.path.getmtime(full_path)
                file_count = sum(
                    1 for child in os.listdir(full_path)
                    if os.path.isfile(os.path.join(full_path, child))
                )
            except OSError:
                continue
            entries.append((mtime, os.path.abspath(full_path), file_count))
    except OSError:
        return []
    entries.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return [(path, count) for _mtime, path, count in entries[:limit]]


def parse_others_menu_selection(raw_input: str, max_index: int) -> Tuple[str, List[int]]:
    """Parse an OTHERS menu selection supporting single number, comma/range multi-select, or navigation commands.

    Returns (action, selected_indices) where action is one of:
    - "select": 1-based indices in selected_indices
    - "all_others": all modules 1..max_index
    - "back": return to main assessment menu
    - "main": return to main assessment menu
    - "exit": exit session
    - "invalid": invalid input
    """
    cleaned = (raw_input or "").strip().lower()
    if not cleaned:
        return ("invalid", [])
    if cleaned in ("b", "back"):
        return ("back", [])
    if cleaned in ("m", "main", "menu", "0"):
        return ("main", [])
    if cleaned in ("q", "quit", "exit"):
        return ("exit", [])
    if cleaned in ("a", "all"):
        return ("all_others", list(range(1, max_index + 1)))

    # Support comma-separated numbers, space-separated numbers, or ranges like 1,3,5 or 1-4
    tokens = [tok.strip() for tok in re.split(r"[,\s]+", cleaned) if tok.strip()]
    if not tokens:
        return ("invalid", [])
    selected: List[int] = []
    for tok in tokens:
        if "-" in tok:
            parts = tok.split("-", 1)
            if len(parts) != 2 or not parts[0].isdigit() or not parts[1].isdigit():
                return ("invalid", [])
            start_idx, end_idx = int(parts[0]), int(parts[1])
            if start_idx < 1 or end_idx > max_index or start_idx > end_idx:
                return ("invalid", [])
            for idx in range(start_idx, end_idx + 1):
                if idx not in selected:
                    selected.append(idx)
        elif tok.isdigit():
            idx = int(tok)
            if not (1 <= idx <= max_index):
                return ("invalid", [])
            if idx not in selected:
                selected.append(idx)
        else:
            return ("invalid", [])

    return ("select", selected) if selected else ("invalid", [])


class InteractiveScanCrawlApp:
    """Lightweight, cross-platform interactive terminal interface for SCAN CRAWL."""

    def __init__(
        self,
        *,
        settings: Optional[Mapping[str, Any]] = None,
        base_reports_dir: Optional[str] = None,
        input_fn: Optional[Callable[[str], str]] = None,
        password_input_fn: Optional[Callable[[str], str]] = None,
        output_stream: Optional[TextIO] = None,
        error_stream: Optional[TextIO] = None,
        scanner_factory: Optional[Callable[..., Any]] = None,
        banner_fn: Optional[Callable[[], None]] = None,
        open_dir_fn: Optional[Callable[[str], Tuple[bool, str]]] = None,
        status_fn: Optional[Callable[..., Dict[str, Any]]] = None,
        password_manager: Optional[AllModePasswordManager] = None,
        asset_discovery_fn: Optional[Callable[[str], List[DiscoveredRelatedAsset]]] = None,
    ) -> None:
        self.settings: Dict[str, Any] = dict(settings or {})
        self.base_reports_dir = (
            os.path.abspath(normalize_local_path(base_reports_dir) or default_reports_base_dir())
            if base_reports_dir
            else default_reports_base_dir()
        )
        self.input_fn = input_fn
        self.password_input_fn = password_input_fn
        self.out: TextIO = sys.stdout if output_stream is None else output_stream
        self.err: TextIO = sys.stderr if error_stream is None else error_stream
        self.scanner_factory = scanner_factory
        self.banner_fn = banner_fn
        self.open_dir_fn = open_dir_fn or open_report_directory
        self.status_fn = status_fn or collect_system_status
        self.password_manager = password_manager or AllModePasswordManager()
        self.asset_discovery_fn = asset_discovery_fn or discover_candidate_related_assets

        self._last_progress_render = 0.0
        self._last_stage_signature: Optional[Tuple[Any, ...]] = None
        self._last_progress_snapshot: Optional[Dict[str, Any]] = None
        self._cached_banner_key: Optional[Tuple[int, bool]] = None
        self._cached_banner_text: Optional[str] = None
        self._seen_finding_titles: List[str] = []

    def _read_input(self, prompt: str) -> str:
        if self.input_fn is not None:
            return self.input_fn(prompt)
        return input(prompt)

    def _read_password(self, prompt: str = "ALL-Mode Password: ") -> str:
        return read_hidden_password(
            prompt=prompt,
            password_input_fn=self.password_input_fn,
            fallback_input_fn=self.input_fn,
            stream=self.out,
        )

    def _width(self) -> int:
        cols = get_terminal_columns(default=80)
        return max(40, min(64, cols - 2))

    def _use_color(self) -> bool:
        return supports_ansi_color(self.out)

    def _is_tty(self) -> bool:
        return bool(getattr(self.out, "isatty", lambda: False)())

    def _style(self, text: str, *codes: str) -> str:
        if not self._use_color() or not codes:
            return text
        return "".join(codes) + text + _RESET

    def _write(self, text: str = "") -> None:
        self.out.write(text + "\n")
        flush = getattr(self.out, "flush", None)
        if callable(flush):
            try:
                flush()
            except OSError:
                pass

    def _clear_screen_if_tty(self) -> None:
        if self._is_tty() and self._use_color():
            self.out.write("\033[2J\033[H")
            flush = getattr(self.out, "flush", None)
            if callable(flush):
                try:
                    flush()
                except OSError:
                    pass

    def _reset_terminal(self) -> None:
        if self._use_color():
            try:
                self.out.write(_RESET)
                flush = getattr(self.out, "flush", None)
                if callable(flush):
                    flush()
            except OSError:
                pass

    def _rule(self, char: str = "=") -> str:
        return char * self._width()

    def _center(self, text: str) -> str:
        width = self._width()
        if len(text) >= width:
            return text
        return text.center(width)

    def _effective_report_formats(self) -> Tuple[str, ...]:
        configured = self.settings.get("report_formats")
        if configured:
            return tuple(configured)
        return VALID_REPORT_FORMATS

    def _render_banner(self) -> bool:
        if self.settings.get("no_banner"):
            return False

        from start import display_startup_banner, render_startup_banner

        if self.banner_fn is None or self.banner_fn is display_startup_banner:
            cols = get_terminal_columns(default=80)
            cache_key = (cols, self._use_color())
            if self._cached_banner_key != cache_key or self._cached_banner_text is None:
                self._cached_banner_text = render_startup_banner(
                    stream=self.out,
                    columns=cols,
                )
                self._cached_banner_key = cache_key
            self._write(self._cached_banner_text)
            self._write("")
            return True

        if callable(self.banner_fn):
            orig_stdout = sys.stdout
            try:
                sys.stdout = self.out
                self.banner_fn()
            finally:
                sys.stdout = orig_stdout
            return True
        return False

    def render_home_screen(self) -> Dict[str, Any]:
        """Render the main SCAN CRAWL interactive landing screen."""
        self._clear_screen_if_tty()
        banner_rendered = self._render_banner()
        formats = self._effective_report_formats()
        status = self.status_fn(
            active=bool(self.settings.get("active", False)),
            report_formats=formats,
        )

        if not banner_rendered:
            self._write(self._style(self._rule("="), _RED))
            self._write(self._style(self._center("SCAN CRAWL"), _BOLD, _RED))
            self._write(self._center("Authorized Website Security Scanner"))
            self._write(self._style(self._rule("="), _RED))
            self._write("")

        self._write(self._style("[ SYSTEM STATUS ]", _BOLD, _CYAN))
        engine_color = _GREEN if status["engine_ready"] else _RED
        net_color = _GREEN if status["network_available"] else _YELLOW
        active_profile = str(self.settings.get("profile", "standard"))
        mode_tag = "active" if self.settings.get("active") else "passive"
        self._write(f"Engine:  {self._style(status['engine_label'], engine_color)}")
        self._write(f"Network: {self._style(status['network_label'], net_color)}")
        self._write(f"Scanner: {self._style(status['scanner_label'], engine_color)}")
        self._write(f"Profile: {self._style(f'{active_profile} ({mode_tag})', _CYAN)}")
        self._write(f"Reports: {self._style(status['reports_label'], _GREEN)}")
        self._write("")
        self._write(self._rule("-"))
        self._write("")
        self._write(self._style("ENTER TARGET URL", _BOLD, _CYAN))
        self._write(
            self._style(
                "(Example: https://example.com | Commands: help, profile, env, reports, exit)",
                _DIM,
            )
        )
        self._write("")
        return status

    def _handle_interactive_command(self, cleaned: str) -> bool:
        """Handle built-in non-URL interactive commands without loosening URL validation."""
        lower = cleaned.lower()
        if lower in ("help", "?"):
            self._write("")
            self._write(self._style("[ INTERACTIVE COMMANDS ]", _BOLD, _CYAN))
            self._write("  https://<target>         Validate URL, confirm authorization, and select assessment")
            self._write("  profile <name>           Switch profile: standard, quick, deep, api-focused, ci")
            self._write("  env                      Show local Python/TLS/optional-tool readiness")
            self._write("  reports                  List recent saved scan report directories")
            self._write("  exit                     Quit SCAN CRAWL")
            self._write("")
            return True

        if lower in ("env", "check-env"):
            self._write("")
            self._write(format_environment_report(collect_environment_report()))
            self._write("")
            return True

        if lower == "reports":
            recent = list_recent_scan_directories(self.base_reports_dir, limit=10)
            self._write("")
            self._write(self._style("[ RECENT SCAN REPORTS ]", _BOLD, _CYAN))
            if not recent:
                self._write(f"No saved scan directories found in: {self.base_reports_dir}")
            else:
                for path, count in recent:
                    self._write(f"  {path}  ({count} file{'s' if count != 1 else ''})")
            self._write("")
            return True

        if lower == "profile" or lower.startswith("profile "):
            parts = cleaned.split()
            available = ", ".join(SCAN_PROFILES.keys())
            if len(parts) < 2:
                current = str(self.settings.get("profile", "standard"))
                self._write(
                    f"\nCurrent profile: {self._style(current, _BOLD, _CYAN)} "
                    f"(Available: {available})\n"
                )
                return True
            requested = parts[1].strip().lower()
            if requested not in SCAN_PROFILES:
                self._write(
                    self._style(
                        f"\n[!] Unknown profile '{requested}'. Choose from: {available}.\n",
                        _RED,
                    )
                )
                return True
            resolved = resolve_effective_settings(
                profile_name=requested,
                cli_overrides={
                    "report_formats": self._effective_report_formats(),
                    "allow_private": bool(self.settings.get("allow_private", False)),
                    "active": bool(self.settings.get("active", False)),
                    "no_banner": bool(self.settings.get("no_banner", False)),
                },
            )
            self.settings.update(resolved)
            self._write(
                self._style(
                    f"\n[+] Active scan profile switched to '{requested}' "
                    f"(max_requests={self.settings['max_requests']}, "
                    f"max_pages={self.settings['max_pages']}, "
                    f"max_depth={self.settings['max_depth']}).\n",
                    _GREEN,
                )
            )
            return True

        return False

    def prompt_target_and_authorization(self) -> Optional[str]:
        """Prompt for a valid target URL and explicit authorization confirmation.

        Returns the validated target URL once authorized, or None if user exits.
        """
        while True:
            allow_private = bool(self.settings.get("allow_private", False))
            active = bool(self.settings.get("active", False))
            try:
                raw_url = self._read_input("Target URL: ")
            except (KeyboardInterrupt, EOFError):
                self._write("")
                return None

            cleaned = (raw_url or "").strip()
            if cleaned.lower() in ("exit", "quit", "q"):
                return None

            if self._handle_interactive_command(cleaned):
                continue

            try:
                validated_url = validate_interactive_url(
                    cleaned,
                    allow_private=allow_private,
                    active=active,
                )
            except (ValueError, ScopeViolation) as err:
                self._write(self._style(f"\n[!] {redact_ui_text(str(err))}", _RED))
                self._write("Please check the URL and try again.\n")
                continue

            display_target = urlparse(validated_url)._replace(query="", fragment="").geturl()
            self._write("")
            self._write(f"Target selected: {self._style(display_target, _BOLD)}")
            try:
                confirm = self._read_input(
                    "Do you have permission to assess this target? [y/N]: "
                )
            except (KeyboardInterrupt, EOFError):
                self._write("")
                return None

            if (confirm or "").strip().lower() in ("y", "yes"):
                return validated_url

            self._write(
                self._style(
                    "\n[!] Authorization not confirmed. Scan cancelled.\n",
                    _YELLOW,
                )
            )

    def render_main_assessment_menu(self, target_url: str) -> None:
        """Render the exact 9-choice assessment selection menu."""
        display_target = urlparse(target_url)._replace(query="", fragment="").geturl()
        self._write("")
        self._write(self._style(self._rule("="), _CYAN))
        self._write(self._style(self._center("SCAN CRAWL"), _BOLD, _CYAN))
        self._write(self._style(self._rule("="), _CYAN))
        self._write("")
        self._write(f"TARGET: {self._style(display_target, _BOLD)}")
        self._write("")
        self._write(self._style("SELECT YOUR SECURITY ASSESSMENT:", _BOLD))
        self._write("")

        # Visually distinguish [1] EVERYTHING and [2] ALL from the 6 quick-selection categories and [9] OTHERS
        self._write(
            f"{self._style('[1] EVERYTHING', _BOLD, _GREEN)}  "
            f"{self._style('— Unified Full-Spectrum Assessment (All Standard Modules)', _DIM)}"
        )
        self._write(
            f"{self._style('[2] ALL — ADVANCED AUTHORIZED RED-TEAM ASSESSMENT', _BOLD, _MAGENTA)}  "
            f"{self._style('[LOCKED]', _YELLOW)}"
        )
        self._write(self._style(self._rule("-"), _DIM))
        for item in MAIN_MENU_CHOICES[2:]:
            num, label = item[0], item[1]
            self._write(f"[{num}] {label}")
        self._write("")

    def _run_all_mode_gate_sequence(
        self,
        target_url: str,
    ) -> Tuple[bool, List[str], List[Dict[str, Any]]]:
        """Execute the 4-step ALL-mode security gate (Password -> Authorization -> Scope -> Intensity Acceptance & Execute).

        Returns (approved, approved_additional_origins, unauthorized_discovered_assets).
        """
        display_target = urlparse(target_url)._replace(query="", fragment="").geturl()
        self._write("")
        self._write(self._style(self._rule("="), _MAGENTA))
        self._write(self._style(self._center("ALL MODE — ADVANCED RED-TEAM ASSESSMENT"), _BOLD, _MAGENTA))
        self._write(self._style(self._rule("="), _MAGENTA))
        self._write("")
        self._write(
            "ALL mode is the advanced company-authorized red-team assessment workflow."
        )
        self._write(
            "It requires: (1) Argon2id password authentication, (2) explicit company"
        )
        self._write(
            "authorization confirmation, (3) explicit per-asset scope approval, and"
        )
        self._write(
            "(4) explicit acceptance of assessment intensity and potentially disruptive checks."
        )
        self._write("")

        # ------------------------------------------------------------------
        # STEP 1 — PASSWORD VERIFICATION
        # ------------------------------------------------------------------
        self._write(self._style("STEP 1 — PASSWORD VERIFICATION", _BOLD, _CYAN))
        if self.password_manager.is_locked_out():
            rem = int(round(self.password_manager.remaining_lockout_seconds()))
            self._write(
                self._style(
                    f"[!] ALL mode is temporarily locked due to failed attempts ({rem}s remaining).",
                    _RED,
                )
            )
            return False, [], []

        if not self.password_manager.is_configured():
            self._write(
                self._style(
                    "[!] No ALL-mode Argon2id password is configured on this system.",
                    _YELLOW,
                )
            )
            self._write(
                "Would you like to configure a local Argon2id ALL-mode password now?"
            )
            try:
                setup_choice = self._read_input("Configure ALL-mode password now? [y/N]: ")
            except (KeyboardInterrupt, EOFError):
                self._write("")
                return False, [], []
            if (setup_choice or "").strip().lower() not in ("y", "yes"):
                self._write(self._style("[!] ALL mode cancelled (password not configured).", _YELLOW))
                return False, [], []
            try:
                new_pw = self._read_password("Set new ALL-mode password (min 10 chars, upper/lower/digit): ")
                confirm_pw = self._read_password("Confirm new ALL-mode password: ")
            except (KeyboardInterrupt, EOFError):
                self._write("")
                return False, [], []
            if new_pw != confirm_pw:
                self._write(self._style("[!] Passwords did not match. ALL mode cancelled.", _RED))
                return False, [], []
            try:
                self.password_manager.configure_password(new_pw, persist=True)
                self._write(self._style("[+] Argon2id password configured securely.", _GREEN))
            except ValueError as err:
                self._write(self._style(f"[!] {err}", _RED))
                return False, [], []

        verified = False
        while not verified:
            if self.password_manager.is_locked_out():
                rem = int(round(self.password_manager.remaining_lockout_seconds()))
                self._write(
                    self._style(
                        f"[!] ALL mode locked for {rem}s due to repeated failed password attempts.",
                        _RED,
                    )
                )
                return False, [], []
            try:
                candidate = self._read_password("Enter ALL-mode password: ")
            except (KeyboardInterrupt, EOFError):
                self._write("")
                return False, [], []
            ok, msg = self.password_manager.verify_attempt(candidate)
            if ok:
                self._write(self._style(f"[+] {msg}", _GREEN))
                verified = True
                break
            self._write(self._style(f"[!] {msg}", _RED))
            if self.password_manager.is_locked_out():
                return False, [], []

        # ------------------------------------------------------------------
        # STEP 2 — COMPANY AUTHORIZATION
        # ------------------------------------------------------------------
        self._write("")
        self._write(self._style("STEP 2 — COMPANY AUTHORIZATION", _BOLD, _CYAN))
        self._write("")
        self._write(
            '"Are you authorized by your company to perform this advanced assessment '
            'against the selected target and approved connected assets?"'
        )
        self._write("")
        self._write("[1] YES — I CONFIRM AUTHORIZATION")
        self._write("[2] NO — CANCEL")
        self._write("")
        try:
            auth_choice = self._read_input("Enter selection [1-2]: ")
        except (KeyboardInterrupt, EOFError):
            self._write("")
            return False, [], []
        if (auth_choice or "").strip() != "1":
            self._write(
                self._style(
                    "\n[!] Company authorization was not confirmed. Cancelling ALL mode.",
                    _YELLOW,
                )
            )
            return False, [], []
        self._write(self._style("[+] Company authorization explicitly confirmed.", _GREEN))

        # ------------------------------------------------------------------
        # STEP 3 — TARGET AND ASSET SCOPE
        # ------------------------------------------------------------------
        self._write("")
        self._write(self._style("STEP 3 — TARGET AND ASSET SCOPE", _BOLD, _CYAN))
        self._write(
            "Discovering potential related assets (Discovery does NOT grant permission to scan)..."
        )
        discovered_assets = self.asset_discovery_fn(target_url)
        self._write("")
        self._write(f"Discovered Related Assets for {display_target}:")
        approvable_ids: List[int] = []
        for asset in discovered_assets:
            if asset.authorized_by_default:
                badge = self._style("[AUTHORIZED — APPROVED PRIMARY TARGET]", _GREEN, _BOLD)
            elif asset.ownership_status == "external_third_party":
                badge = self._style("[DISCOVERED — NOT AUTHORIZED (EXTERNAL THIRD-PARTY)]", _YELLOW)
            else:
                badge = self._style("[DISCOVERED — NOT AUTHORIZED (REQUIRES EXPLICIT APPROVAL)]", _CYAN)
                approvable_ids.append(asset.asset_id)
            self._write(
                f"  [{asset.asset_id}] {asset.origin_or_host} ({asset.asset_type}) — {badge}"
            )
            self._write(f"      Relationship: {asset.relationship}")

        approved_additional_origins: List[str] = []
        if approvable_ids:
            self._write("")
            self._write(
                "Only approved company-owned or separately authorized assets may enter active scope."
            )
            self._write(
                f"Enter asset number(s) to approve for scope (e.g., {','.join(map(str, approvable_ids[:2]))}), "
                "or press Enter to keep ONLY the primary target:"
            )
            try:
                scope_input = self._read_input("Approve additional asset IDs (default: none): ")
            except (KeyboardInterrupt, EOFError):
                self._write("")
                return False, [], []
            cleaned_scope = (scope_input or "").strip()
            if cleaned_scope and cleaned_scope.lower() not in ("none", "n", "no", "1"):
                tokens = [t.strip() for t in re.split(r"[,\s]+", cleaned_scope) if t.strip()]
                for tok in tokens:
                    if tok.isdigit():
                        aid = int(tok)
                        for asset in discovered_assets:
                            if asset.asset_id == aid:
                                if asset.ownership_status == "external_third_party":
                                    self._write(
                                        self._style(
                                            f"  [!] Rejected external third-party asset [{aid}] {asset.origin_or_host}: "
                                            "marked DISCOVERED — NOT AUTHORIZED (unrelated third-party systems cannot be added to active scan scope).",
                                            _RED,
                                        )
                                    )
                                elif not asset.authorized_by_default:
                                    asset.approved_for_scan = True
                                    asset.authorization_status = "AUTHORIZED — OPERATOR APPROVED"
                                    approved_additional_origins.append(asset.origin_or_host)
                                    self._write(
                                        self._style(
                                            f"  [+] Approved company asset [{aid}] {asset.origin_or_host} for assessment scope.",
                                            _GREEN,
                                        )
                                    )
            else:
                self._write(
                    self._style(
                        "  [+] Scope restricted strictly to primary target origin. Unapproved discovered assets remain DISCOVERED — NOT AUTHORIZED.",
                        _GREEN,
                    )
                )

        unauthorized_records: List[Dict[str, Any]] = []
        for asset in discovered_assets:
            if not asset.authorized_by_default and not asset.approved_for_scan:
                unauthorized_records.append(
                    {
                        "origin_url": asset.origin_or_host,
                        "asset_type": asset.asset_type,
                        "relationship": asset.relationship,
                        "ownership_status": asset.ownership_status,
                        "authorization_status": "DISCOVERED — NOT AUTHORIZED",
                        "authorized_for_active_testing": False,
                    }
                )

        # ------------------------------------------------------------------
        # STEP 4 — ASSESSMENT INTENSITY & POTENTIALLY DISRUPTIVE CHECKS
        # ------------------------------------------------------------------
        self._write("")
        self._write(self._style("STEP 4 — ADVANCED ASSESSMENT", _BOLD, _CYAN))
        self._write("Assessment Intensity & Potentially Disruptive Checks Disclosure:")
        self._write("  - Active TCP port & service discovery (Nmap / scoped socket fallback)")
        self._write("  - Curated administrative, backup & path exposure probing")
        self._write("  - Controlled form parameter validation, OTP rate-limit probes (<=5 requests), and API BOLA/BFLA checks")
        self._write("  - Bounded SQLMap injection verification (when sqlmap is installed)")
        self._write("  - Emergency Stop: Press Ctrl+C at any time to abort immediately and preserve partial reports.")
        self._write("")
        self._write("[1] YES — I ACCEPT ASSESSMENT INTENSITY AND PROCEED")
        self._write("[2] NO — CANCEL")
        self._write("")
        try:
            intensity_choice = self._read_input("Confirm assessment intensity [1-2] (default: 1): ")
        except (KeyboardInterrupt, EOFError):
            self._write("")
            return False, [], []
        cleaned_intensity = (intensity_choice or "").strip().lower()
        if cleaned_intensity in ("2", "n", "no", "cancel"):
            self._write(
                self._style(
                    "\n[!] Assessment intensity not accepted. Cancelling ALL mode.",
                    _YELLOW,
                )
            )
            return False, [], []

        self._write(
            "Launching permitted ALL-mode modules within approved target scope and safety controls..."
        )
        return True, approved_additional_origins, unauthorized_records

    def render_others_menu(self) -> Tuple[AssessmentModuleDefinition, ...]:
        """Render the [9] OTHERS numbered menu built dynamically from the module registry."""
        others_modules = get_others_menu_modules()
        self._write("")
        self._write(self._style(self._rule("="), _CYAN))
        self._write(self._style(self._center("ADDITIONAL ASSESSMENTS (OTHERS)"), _BOLD, _CYAN))
        self._write(self._style(self._rule("="), _CYAN))
        self._write("")
        for idx, mod in enumerate(others_modules, start=1):
            avail = mod.get_availability()
            status_color = _GREEN if (avail.available and not avail.degraded_mode) else (_YELLOW if avail.available else _RED)
            status_badge = self._style(f"[{avail.status_label}]", status_color)
            self._write(f"[{idx}] {self._style(mod.display_name, _BOLD)} {status_badge}")
            self._write(f"    {self._style(mod.description, _DIM)}")
        self._write("")
        self._write(
            self._style(
                "Options: Enter module number (e.g. 1), multiple numbers (e.g. 1,4,6), 'b' (Back), 'm' (Main menu), or 'exit'",
                _DIM,
            )
        )
        self._write("")
        return others_modules

    def _display_and_confirm_others_selection(
        self,
        selected_modules: Sequence[AssessmentModuleDefinition],
    ) -> bool:
        """Display selected module description(s), required permissions, and ask for confirmation."""
        self._write("")
        self._write(self._style("[ SELECTED MODULE DETAILS ]", _BOLD, _CYAN))
        for mod in selected_modules:
            avail = mod.get_availability()
            self._write(f"  Module:               {self._style(mod.display_name, _BOLD)}")
            self._write(f"  ID:                   {mod.module_id}")
            self._write(f"  Classification:       {mod.classification.upper()} ({mod.risk_classification})")
            self._write(f"  Description:          {mod.description}")
            self._write(f"  Required Permissions: {', '.join(mod.required_permissions)}")
            self._write(f"  Required Scope:       {mod.required_target_scope}")
            self._write(f"  Availability Status:  {avail.status_label}")
            self._write("")
        try:
            confirm = self._read_input(
                f"Run {len(selected_modules)} selected assessment module(s)? [Y/n]: "
            )
        except (KeyboardInterrupt, EOFError):
            self._write("")
            return False
        ans = (confirm or "").strip().lower()
        return ans in ("", "y", "yes", "1")

    def prompt_and_execute_assessment_menu(self, target_url: str) -> Optional[Dict[str, Any]]:
        """Display the 9-option assessment selection menu and execute the operator's choice.

        Returns the scan session result dictionary, or None if the operator exits.
        """
        while True:
            self.render_main_assessment_menu(target_url)
            try:
                raw_choice = self._read_input("Enter selection: ")
            except (KeyboardInterrupt, EOFError):
                self._write("")
                return None

            cleaned = (raw_choice or "").strip().lower()
            if not cleaned:
                # Default to [1] EVERYTHING when operator presses Enter directly (preserves legacy quick-start convenience)
                cleaned = "1"
            if cleaned in ("exit", "quit", "q"):
                return None

            if not cleaned.isdigit() or not (1 <= int(cleaned) <= 9):
                self._write(
                    self._style(
                        "\n[!] Invalid selection. Please enter a number from 1 to 9 (or 'exit').",
                        _YELLOW,
                    )
                )
                continue

            choice_num = int(cleaned)

            # [1] EVERYTHING MODE
            if choice_num == 1:
                modules = get_everything_mode_modules(include_active=True)
                self._write(
                    self._style(
                        f"\n[+] Launching [1] EVERYTHING Mode ({len(modules)} registered assessment modules)...",
                        _GREEN,
                    )
                )
                return self.execute_scan_session(
                    target_url,
                    selected_modules=modules,
                    mode_label="EVERYTHING",
                    selected_categories=[
                        "Website Security",
                        "Authentication & MFA Security",
                        "API Security",
                        "Browser & JavaScript Security",
                        "Infrastructure & Network Security",
                        "Forms & Business Logic Security",
                        "OTHERS — Individual Assessment Modules",
                    ],
                    use_default_full_scan=False,
                )

            # [2] ALL MODE (Password -> Company Authorization -> Scope -> Intensity Acceptance & Advanced Assessment)
            if choice_num == 2:
                approved, extra_origins, unauthorized_assets = self._run_all_mode_gate_sequence(target_url)
                if not approved:
                    continue
                modules = get_all_mode_modules()
                return self.execute_scan_session(
                    target_url,
                    selected_modules=modules,
                    mode_label="ALL — ADVANCED AUTHORIZED RED-TEAM ASSESSMENT",
                    selected_categories=[
                        "Website Security",
                        "Authentication & MFA Security",
                        "API Security",
                        "Browser & JavaScript Security",
                        "Infrastructure & Network Security",
                        "Forms & Business Logic Security",
                        "OTHERS — Individual Assessment Modules",
                    ],
                    active_override=True,
                    profile_override="all",
                    approved_additional_origins=extra_origins,
                    discovered_unauthorized_assets=unauthorized_assets,
                )

            # [3] - [8] SIX QUICK-SELECTION CATEGORIES
            if 3 <= choice_num <= 8:
                include_active = bool(self.settings.get("active", False))
                modules = resolve_modules_for_main_selection(choice_num, include_active=True)
                cat_title = dict((item[0], item[1]) for item in MAIN_MENU_CHOICES).get(choice_num, "Category")
                self._write(
                    self._style(
                        f"\n[+] Launching [{choice_num}] {cat_title} ({len(modules)} modules)...",
                        _CYAN,
                    )
                )
                return self.execute_scan_session(
                    target_url,
                    selected_modules=modules,
                    mode_label=cat_title,
                    selected_categories=[cat_title],
                    active_override=include_active,
                )

            # [9] OTHERS — INDIVIDUAL ASSESSMENT MODULES
            if choice_num == 9:
                others_result = self._interactive_others_loop(target_url)
                if others_result == "back_to_main":
                    continue
                return others_result

    def _interactive_others_loop(self, target_url: str) -> Any:
        """Run the [9] OTHERS numbered menu supporting single/multi selection and session continuation."""
        last_result: Optional[Dict[str, Any]] = None
        while True:
            others_modules = self.render_others_menu()
            try:
                raw_sel = self._read_input("Enter selection: ")
            except (KeyboardInterrupt, EOFError):
                self._write("")
                return last_result

            action, indices = parse_others_menu_selection(raw_sel, len(others_modules))
            if action in ("back", "main"):
                return "back_to_main"
            if action == "exit":
                return last_result
            if action == "invalid":
                self._write(
                    self._style(
                        f"\n[!] Invalid selection. Enter 1-{len(others_modules)}, comma-separated numbers (e.g. 1,4), 'b' (Back), or 'exit'.",
                        _YELLOW,
                    )
                )
                continue

            chosen = [others_modules[idx - 1] for idx in indices]
            if not self._display_and_confirm_others_selection(chosen):
                self._write(self._style("[!] Module execution cancelled.", _YELLOW))
                continue

            mode_label = (
                chosen[0].display_name
                if len(chosen) == 1
                else f"OTHERS Custom Selection ({len(chosen)} modules)"
            )
            last_result = self.execute_scan_session(
                target_url,
                selected_modules=chosen,
                mode_label=mode_label,
                selected_categories=["OTHERS — INDIVIDUAL ASSESSMENT MODULES"],
            )
            self.render_completion_screen(last_result)

            # Offer to return to the remaining numbered OTHERS menu, Main Menu, or Exit
            self._write("")
            self._write("OTHERS Menu Navigation:")
            self._write("[1] Return to ADDITIONAL ASSESSMENTS (OTHERS) menu")
            self._write("[2] Return to MAIN Assessment menu")
            self._write("[3] Finish & View Post-Scan Options")
            try:
                nav = self._read_input("Select option [1-3] (default: 1): ")
            except (KeyboardInterrupt, EOFError):
                self._write("")
                return last_result
            nav_clean = (nav or "").strip().lower()
            if nav_clean in ("", "1", "others", "back"):
                continue
            if nav_clean in ("2", "main", "m"):
                return "back_to_main"
            return last_result

    def render_live_progress(self, snapshot: Mapping[str, Any], *, force: bool = False) -> None:
        """Render real-time scan progress from authentic scanner progress snapshots."""
        self._last_progress_snapshot = dict(snapshot)
        status = str(snapshot.get("status", "scanning"))
        percent = int(snapshot.get("percent", 0))
        stage_key = snapshot.get("current_stage_key")
        stage_label = str(snapshot.get("current_stage_label") or "")
        completed_stages = int(snapshot.get("completed_stages", 0))
        total_stages = int(snapshot.get("total_stages", 1))
        requests_completed = int(snapshot.get("requests_completed", 0))
        max_requests = int(snapshot.get("max_requests", 0))
        pages_discovered = int(snapshot.get("pages_discovered", 0))
        findings_count = int(snapshot.get("findings_count", 0))
        elapsed_seconds = float(snapshot.get("elapsed_seconds", 0.0))

        stages = list(snapshot.get("stages") or ())
        pending_count = sum(1 for s in stages if s.get("enabled", True) and s.get("status") == "pending")
        failed_count = sum(1 for s in stages if s.get("enabled", True) and s.get("status") in ("failed", "interrupted"))
        skipped_count = sum(1 for s in stages if not s.get("enabled", True) or s.get("status") == "skipped")

        signature = (status, percent, stage_key, completed_stages, findings_count)
        now_mono = time.monotonic()
        is_tty_ansi = self._is_tty() and self._use_color()

        if not force:
            if not is_tty_ansi:
                if signature == self._last_stage_signature:
                    return
            else:
                if signature == self._last_stage_signature and (now_mono - self._last_progress_render) < 0.15:
                    return

        self._last_stage_signature = signature
        self._last_progress_render = now_mono

        use_unicode = _stream_supports_unicode(self.out)
        bar_width = min(24, max(12, self._width() - 24))
        bar = format_progress_bar(percent, width=bar_width, use_unicode=use_unicode)

        if not is_tty_ansi:
            status_tag = status.upper()
            self._write(
                f"[{bar}] {percent:3d}% | {stage_label or status_tag} "
                f"(done {completed_stages}/{total_stages}, pending {pending_count}, "
                f"failed {failed_count}, skipped {skipped_count}, reqs {requests_completed}, "
                f"pages {pages_discovered}, findings {findings_count}, {format_elapsed(elapsed_seconds)})"
            )
            return

        self._clear_screen_if_tty()
        if not self._render_banner():
            self._write(self._style(self._rule("="), _RED))
            self._write(self._style(self._center("SCAN CRAWL"), _BOLD, _RED))
            self._write(self._style(self._rule("="), _RED))
            self._write("")
        self._write(f"Target: {self._style(str(snapshot.get('target', '')), _BOLD)}")
        self._write("")
        self._write(self._style("[ SCAN PROGRESS ]", _BOLD, _CYAN))
        self._write("")
        bar_color = _GREEN if status == "completed" else (_YELLOW if status in ("partial", "interrupted") else _CYAN)
        self._write(f"{self._style(bar, bar_color)}  {percent:3d}%  ({completed_stages}/{total_stages} stages)")
        self._write(
            f"Modules: completed={completed_stages} | pending={pending_count} | "
            f"failed={failed_count} | skipped={skipped_count}"
        )
        self._write("")
        self._write("Current activity:")
        for stage in stages:
            st = stage.get("status", "pending")
            enabled = stage.get("enabled", True)
            label = str(stage.get("label", ""))
            if not enabled or st == "skipped":
                marker = self._style("[-]", _DIM)
                self._write(f"  {marker} {self._style(label + ' (skipped)', _DIM)}")
                continue
            if st == "completed":
                marker = self._style("[x]", _GREEN)
            elif st == "running":
                marker = self._style("[>]", _CYAN, _BOLD)
            elif st == "interrupted":
                marker = self._style("[!]", _YELLOW)
            elif st == "failed":
                marker = self._style("[!]", _RED)
            else:
                marker = self._style("[ ]", _DIM)
            self._write(f"  {marker} {label}")

        self._write("")
        self._write(f"Elapsed time:        {format_elapsed(elapsed_seconds)}")
        req_text = f"{requests_completed}/{max_requests}" if max_requests else str(requests_completed)
        self._write(f"Requests completed:  {req_text}")
        self._write(f"Pages discovered:    {pages_discovered}")
        self._write(f"Findings identified: {findings_count}")
        self._write("")
        status_display = {
            "scanning": self._style("SCANNING...", _CYAN, _BOLD),
            "completed": self._style("COMPLETED", _GREEN, _BOLD),
            "interrupted": self._style("INTERRUPTED (PARTIAL)", _YELLOW, _BOLD),
            "partial": self._style("STOPPED EARLY (PARTIAL)", _YELLOW, _BOLD),
            "failed": self._style("FAILED", _RED, _BOLD),
        }.get(status, status.upper())
        self._write(f"Status: {status_display}")

    def _build_scanner(
        self,
        target_url: str,
        report_dir: str,
        *,
        active_override: Optional[bool] = None,
        profile_override: Optional[str] = None,
    ) -> Any:
        factory = self.scanner_factory
        if factory is None:
            from scanner import VulnScanner
            factory = VulnScanner

        formats = self._effective_report_formats()
        effective_active = (
            bool(active_override)
            if active_override is not None
            else bool(self.settings.get("active", False))
        )
        effective_profile = profile_override or str(self.settings.get("profile", "standard"))
        default_requests = 90 if effective_profile == "all" else 40
        default_depth = 4 if effective_profile == "all" else 2
        default_pages = 20 if effective_profile == "all" else 8
        default_js = 15 if effective_profile == "all" else 8
        default_api = 12 if effective_profile == "all" else 6
        kwargs: Dict[str, Any] = {
            "authorized": True,
            "allow_private": bool(self.settings.get("allow_private", False)),
            "active": effective_active,
            "output_dir": report_dir,
            "report_formats": formats,
            "max_requests": int(self.settings.get("max_requests", default_requests)) if "max_requests" in self.settings and effective_profile != "all" else max(default_requests, int(self.settings.get("max_requests", default_requests))),
            "max_scan_seconds": int(self.settings.get("timeout", 600)),
            "authorization_ref": self.settings.get("authorization_ref"),
            "assessor": self.settings.get("assessor"),
            "enable_crawl": bool(self.settings.get("enable_crawl", True)),
            "crawl_max_depth": int(self.settings.get("max_depth", default_depth)) if effective_profile != "all" else max(default_depth, int(self.settings.get("max_depth", default_depth))),
            "crawl_max_pages": int(self.settings.get("max_pages", default_pages)) if effective_profile != "all" else max(default_pages, int(self.settings.get("max_pages", default_pages))),
            "enable_js_analysis": bool(self.settings.get("enable_js_analysis", True)),
            "max_js_files": int(self.settings.get("max_js_files", default_js)) if effective_profile != "all" else max(default_js, int(self.settings.get("max_js_files", default_js))),
            "enable_api_discovery": bool(self.settings.get("enable_api_discovery", True)),
            "max_api_specs": int(self.settings.get("max_api_specs", default_api)) if effective_profile != "all" else max(default_api, int(self.settings.get("max_api_specs", default_api))),
            "baseline_path": normalize_local_path(self.settings.get("baseline")),
            "save_baseline_path": normalize_local_path(self.settings.get("save_baseline")),
            "profile": effective_profile,
            "triage_file": normalize_local_path(self.settings.get("triage_file")),
            "history_dir": normalize_local_path(self.settings.get("history_dir")),
            "progress_callback": self.render_live_progress,
            "quiet_console": True,
        }
        return factory(target_url, **kwargs)

    def execute_scan_session(
        self,
        target_url: str,
        *,
        selected_modules: Optional[Sequence[AssessmentModuleDefinition]] = None,
        mode_label: str = "EVERYTHING",
        selected_categories: Optional[Sequence[str]] = None,
        active_override: Optional[bool] = None,
        profile_override: Optional[str] = None,
        approved_additional_origins: Optional[Sequence[str]] = None,
        discovered_unauthorized_assets: Optional[Sequence[Dict[str, Any]]] = None,
        use_default_full_scan: bool = False,
    ) -> Dict[str, Any]:
        """Run one isolated scan with real progress tracking and non-overwriting reports."""
        self._last_progress_render = 0.0
        self._last_stage_signature = None
        self._last_progress_snapshot = None
        self._seen_finding_titles = []

        display_target = urlparse(target_url)._replace(query="", fragment="").geturl()
        try:
            report_dir = allocate_scan_report_dir(self.base_reports_dir)
        except OSError as err:
            title, msg = describe_scan_error(err)
            return {
                "target": display_target,
                "mode_label": mode_label,
                "status": "failed",
                "percent": 0,
                "report_dir": None,
                "generated_reports": {},
                "report_failures": {"directory": msg},
                "severity_counts": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0},
                "verification_counts": {"confirmed": 0, "unverified": 0},
                "total_findings": 0,
                "error_title": title,
                "error_message": msg,
                "elapsed_seconds": 0.0,
                "requests_completed": 0,
                "pages_discovered": 0,
                "tests_executed": [],
                "tests_skipped": {},
                "test_prerequisites_not_supplied": [],
                "discovered_unauthorized_assets": list(discovered_unauthorized_assets or ()),
            }

        scanner = None
        caught_error: Optional[BaseException] = None
        started = time.monotonic()

        previous_sigterm = None
        sigterm_installed = False
        if hasattr(signal, "SIGTERM") and threading.current_thread() is threading.main_thread():
            def _handle_sigterm(_signum, _frame):
                raise KeyboardInterrupt("Scan terminated by SIGTERM.")

            try:
                previous_sigterm = signal.getsignal(signal.SIGTERM)
                signal.signal(signal.SIGTERM, _handle_sigterm)
                sigterm_installed = True
            except (OSError, ValueError):
                sigterm_installed = False

        try:
            scanner = self._build_scanner(
                target_url,
                report_dir,
                active_override=active_override,
                profile_override=profile_override,
            )
            if hasattr(scanner, "selected_scan_mode"):
                scanner.selected_scan_mode = mode_label
            if selected_categories and hasattr(scanner, "selected_categories"):
                scanner.selected_categories = list(selected_categories)
            if approved_additional_origins and hasattr(scanner, "scope_policy"):
                for extra_origin in approved_additional_origins:
                    try:
                        scanner.scope_policy.add_approved_origin(extra_origin)
                        if hasattr(scanner, "connected_asset_manager") and scanner.connected_asset_manager is not None:
                            scanner.connected_asset_manager.authorize_asset(extra_origin)
                    except Exception:
                        pass
            if discovered_unauthorized_assets and hasattr(scanner, "connected_asset_manager") and scanner.connected_asset_manager is not None:
                for unauth in discovered_unauthorized_assets:
                    orig = unauth.get("origin_url")
                    if orig:
                        scanner.connected_asset_manager.register_discovered_url(orig, source_context="all_mode_discovery")

            if (
                selected_modules is not None
                and not use_default_full_scan
                and hasattr(scanner, "execute_selected_modules")
            ):
                scanner.execute_selected_modules(selected_modules)
            else:
                scanner.execute_full_scan()
        except KeyboardInterrupt as exc:
            caught_error = exc
        except Exception as exc:
            caught_error = exc
        finally:
            if scanner is not None:
                close_fn = getattr(scanner, "close", None)
                if callable(close_fn):
                    try:
                        close_fn()
                    except Exception:
                        pass
            if sigterm_installed:
                try:
                    signal.signal(signal.SIGTERM, previous_sigterm)
                except (OSError, ValueError):
                    pass

        elapsed = max(0.0, time.monotonic() - started)
        generated_reports: Dict[str, str] = {}
        report_failures: Dict[str, str] = {}
        severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
        verification_counts = {"confirmed": 0, "unverified": 0}
        findings_summary: List[Dict[str, Any]] = []
        total_findings = 0
        requests_completed = 0
        pages_discovered = 0
        aborted_reason: Optional[str] = None
        scanner_status = "failed"
        tests_executed: List[str] = []
        tests_skipped: Dict[str, str] = {}
        test_prerequisites_not_supplied: List[Dict[str, Any]] = []
        unauthorized_assets_list: List[Dict[str, Any]] = list(discovered_unauthorized_assets or ())

        if scanner is not None:
            raw_paths = getattr(scanner, "generated_report_paths", None) or {}
            generated_reports = {
                str(fmt): os.path.abspath(str(path))
                for fmt, path in raw_paths.items()
                if path
            }
            raw_failures = getattr(scanner, "report_write_failures", None) or {}
            report_failures = {
                str(fmt): redact_ui_text(str(reason))
                for fmt, reason in raw_failures.items()
            }
            severity_counts = summarize_severity_counts(scanner)
            verification_counts = summarize_verification_counts(scanner)
            findings_summary = extract_findings_summary(scanner)
            total_findings = sum(severity_counts.values())
            requests_completed = int(getattr(scanner, "http_request_count", 0) or 0)
            crawl_res = getattr(scanner, "_crawl_result", None)
            if crawl_res is not None:
                pages_discovered = len(getattr(crawl_res, "pages_discovered", ()) or ())
            elif self._last_progress_snapshot is not None:
                pages_discovered = int(self._last_progress_snapshot.get("pages_discovered", 0))
            aborted_reason = getattr(scanner, "_aborted_reason", None)
            scanner_status = str(getattr(scanner, "scan_status", "") or "")
            display_target = getattr(scanner, "report_target", display_target) or display_target
            tests_executed = list(getattr(scanner, "tests_executed", ()) or ())
            tests_skipped = dict(getattr(scanner, "tests_skipped", {}) or {})
            test_prerequisites_not_supplied = list(getattr(scanner, "test_prerequisites_not_supplied", ()) or ())
            if hasattr(scanner, "connected_asset_manager") and scanner.connected_asset_manager is not None:
                unauthorized_assets_list = [
                    a.to_dict() for a in scanner.connected_asset_manager.unauthorized_discovered_assets()
                ] or unauthorized_assets_list

        error_title: Optional[str] = None
        error_message: Optional[str] = None
        if caught_error is not None:
            error_title, error_message = describe_scan_error(caught_error)
            if isinstance(caught_error, KeyboardInterrupt):
                final_status = "interrupted"
            elif generated_reports or total_findings > 0:
                final_status = "partial"
            else:
                final_status = "failed"
        elif aborted_reason or report_failures or scanner_status in ("partial", "interrupted", "failed"):
            final_status = scanner_status if scanner_status in ("partial", "interrupted", "failed") else "partial"
            if aborted_reason:
                error_title = "Scan Stopped Early"
                error_message = redact_ui_text(aborted_reason)
            elif report_failures:
                error_title = "Report Generation Error"
                error_message = "One or more report formats failed to save."
            else:
                recorded_errors = list(getattr(scanner, "errors", ()) or ()) if scanner is not None else []
                error_title, error_message = classify_scanner_error_messages(recorded_errors)
        else:
            final_status = "completed"

        if final_status == "completed":
            final_percent = 100
        elif self._last_progress_snapshot is not None:
            final_percent = min(99, int(self._last_progress_snapshot.get("percent", 0)))
        else:
            final_percent = 0

        actual_report_dir: Optional[str] = report_dir
        if not generated_reports and os.path.isdir(report_dir):
            try:
                if not os.listdir(report_dir):
                    os.rmdir(report_dir)
                    actual_report_dir = None
            except OSError:
                pass

        return {
            "target": display_target,
            "mode_label": mode_label,
            "status": final_status,
            "percent": final_percent,
            "report_dir": os.path.abspath(actual_report_dir) if actual_report_dir else None,
            "generated_reports": generated_reports,
            "report_failures": report_failures,
            "severity_counts": severity_counts,
            "verification_counts": verification_counts,
            "findings": findings_summary,
            "total_findings": total_findings,
            "error_title": error_title,
            "error_message": error_message,
            "elapsed_seconds": elapsed,
            "requests_completed": requests_completed,
            "pages_discovered": pages_discovered,
            "approved_additional_origins": list(approved_additional_origins or ()),
            "discovered_unauthorized_assets": unauthorized_assets_list,
            "tests_executed": tests_executed,
            "tests_skipped": tests_skipped,
            "test_prerequisites_not_supplied": test_prerequisites_not_supplied,
        }

    def render_completion_screen(self, result: Mapping[str, Any]) -> None:
        """Render the scan completion, partial, interruption, or failure summary."""
        self._clear_screen_if_tty()
        if self._is_tty():
            self._render_banner()
        status = str(result.get("status", "failed"))
        percent = int(result.get("percent", 0))
        target = str(result.get("target", ""))
        mode_label = str(result.get("mode_label") or "EVERYTHING")
        counts = result.get("severity_counts") or {}
        verif_counts = result.get("verification_counts") or {"confirmed": 0, "unverified": 0}
        generated_reports: Mapping[str, str] = result.get("generated_reports") or {}
        report_failures: Mapping[str, str] = result.get("report_failures") or {}
        report_dir = result.get("report_dir")
        tests_skipped: Mapping[str, str] = result.get("tests_skipped") or {}
        missing_prereqs: Sequence[Mapping[str, Any]] = result.get("test_prerequisites_not_supplied") or ()

        if status == "completed":
            heading = "SCAN COMPLETED"
            status_text = "COMPLETED"
            accent = _GREEN
        elif status == "interrupted":
            heading = "SCAN INTERRUPTED (PARTIAL)"
            status_text = "INTERRUPTED (PARTIAL)"
            accent = _YELLOW
        elif status == "partial":
            heading = "SCAN STOPPED EARLY (PARTIAL)"
            status_text = "PARTIAL"
            accent = _YELLOW
        else:
            heading = "SCAN FAILED"
            status_text = "FAILED"
            accent = _RED

        self._write(self._style(self._rule("="), accent))
        self._write(self._style(self._center(heading), _BOLD, accent))
        self._write(self._style(self._rule("="), accent))
        self._write("")
        self._write(f"Target:   {self._style(target, _BOLD)}")
        self._write(f"Mode:     {self._style(mode_label, _CYAN)}")
        self._write(f"Progress: {percent}%")
        self._write(f"Status:   {self._style(status_text, accent, _BOLD)}")
        self._write(
            f"Summary:  {int(result.get('requests_completed', 0))} requests, "
            f"{int(result.get('pages_discovered', 0))} pages, "
            f"{format_elapsed(float(result.get('elapsed_seconds', 0.0)))}"
        )

        if result.get("error_message"):
            self._write("")
            err_title = result.get("error_title") or "Notice"
            self._write(self._style(f"[!] {err_title}: {result['error_message']}", accent))

        self._write("")
        self._write("Findings:")
        self._write(f"  Critical:      {self._style(str(counts.get('Critical', 0)), _RED if counts.get('Critical') else '')}")
        self._write(f"  High:          {self._style(str(counts.get('High', 0)), _RED if counts.get('High') else '')}")
        self._write(f"  Medium:        {self._style(str(counts.get('Medium', 0)), _YELLOW if counts.get('Medium') else '')}")
        self._write(f"  Low:           {counts.get('Low', 0)}")
        self._write(f"  Informational: {counts.get('Informational', 0)}")
        self._write(f"  Info:          {counts.get('Informational', 0)}")
        self._write(
            f"  Verification:  Confirmed={verif_counts.get('confirmed', 0)} | "
            f"Unverified/Observed={verif_counts.get('unverified', 0)}"
        )

        if tests_skipped:
            self._write("")
            self._write(self._style(f"Skipped Modules ({len(tests_skipped)}):", _YELLOW))
            for mod_key, skip_reason in tests_skipped.items():
                self._write(f"  - {mod_key}: {skip_reason}")

        if missing_prereqs:
            self._write("")
            self._write(
                self._style(
                    f"Checks With Unsupplied Prerequisites ({len(missing_prereqs)}): "
                    "Supply authenticated sessions/tokens to evaluate protected state transitions.",
                    _DIM,
                )
            )

        findings_list = result.get("findings") or []
        if findings_list:
            self._write("")
            self._write(self._style("Top Findings Preview:", _BOLD, _CYAN))
            for item in findings_list[:5]:
                sev = str(item.get("severity", "Informational"))
                sev_color = _RED if sev in ("Critical", "High") else (_YELLOW if sev == "Medium" else _CYAN)
                badge = self._style(f"[{sev.upper()}]", sev_color, _BOLD)
                cwe = f" ({item['cwe']})" if item.get("cwe") else ""
                self._write(f"  {badge} {item.get('title', 'Finding')}{cwe}")
            if len(findings_list) > 5:
                self._write(
                    self._style(
                        f"  ... and {len(findings_list) - 5} more (select [4] to view all findings).",
                        _DIM,
                    )
                )

        self._write("")
        self._write(self._rule("-"))
        self._write("")

        section_title = (
            "PARTIAL REPORTS GENERATED"
            if status in ("interrupted", "partial")
            else "REPORTS GENERATED"
        )
        self._write(self._style(section_title, _BOLD, _CYAN))
        self._write("")

        if report_dir:
            self._write("Reports directory:")
            self._write(f"  {report_dir}")
            self._write("")

        if generated_reports:
            for fmt in ("txt", "json", "sarif", "md", "html", "baseline"):
                path = generated_reports.get(fmt)
                if path:
                    self._write(f"{_FORMAT_LABELS.get(fmt, fmt.upper())}:")
                    self._write(f"  {path}")
                    self._write("")
        else:
            self._write("No report files were generated for this run.")
            self._write("")

        if report_failures:
            self._write(self._style("REPORT GENERATION FAILURES:", _RED, _BOLD))
            for fmt, err_msg in report_failures.items():
                self._write(
                    self._style(
                        f"  - {_FORMAT_LABELS.get(fmt, fmt.upper())}: {err_msg}",
                        _RED,
                    )
                )
            self._write("")

        self._write(self._rule("-"))
        self._write("")
        if status == "completed" and generated_reports and not report_failures:
            self._write(self._style("All reports have been saved successfully.", _GREEN))
        elif status in ("interrupted", "partial") and generated_reports:
            self._write(
                self._style(
                    "Partial findings were preserved and saved to the report paths above.",
                    _YELLOW,
                )
            )
        elif report_failures:
            self._write(
                self._style(
                    "Report generation encountered errors. Review the failures listed above.",
                    _RED,
                )
            )

    def _show_report_location(self, result: Mapping[str, Any]) -> None:
        report_dir = result.get("report_dir")
        generated_reports: Mapping[str, str] = result.get("generated_reports") or {}
        self._write("")
        self._write(self._style("[ REPORT LOCATION ]", _BOLD, _CYAN))
        if not report_dir and not generated_reports:
            self._write("No reports were generated for the last scan.")
            return

        if report_dir:
            self._write("Reports directory (copyable absolute path):")
            self._write(f"  {report_dir}")
        for fmt in ("txt", "json", "sarif", "md", "html", "baseline"):
            path = generated_reports.get(fmt)
            if path:
                self._write(f"  {_FORMAT_LABELS.get(fmt, fmt.upper()):8s}: {path}")

        if report_dir and can_open_directory_interactively():
            try:
                answer = self._read_input(
                    "\nOpen report directory in file manager? [y/N]: "
                )
            except (KeyboardInterrupt, EOFError):
                self._write("")
                return
            if (answer or "").strip().lower() in ("y", "yes"):
                ok, msg = self.open_dir_fn(report_dir)
                self._write(self._style(msg, _GREEN if ok else _YELLOW))

    def _show_findings_details(self, result: Mapping[str, Any]) -> None:
        findings_list = result.get("findings") or []
        self._write("")
        self._write(self._style("[ FINDINGS SUMMARY ]", _BOLD, _CYAN))
        if not findings_list:
            self._write("No security findings were recorded for this scan.")
            return

        for idx, item in enumerate(findings_list, start=1):
            sev = str(item.get("severity", "Informational"))
            sev_color = _RED if sev in ("Critical", "High") else (_YELLOW if sev == "Medium" else _CYAN)
            badge = self._style(f"[{sev.upper()}]", sev_color, _BOLD)
            cwe = f" ({item['cwe']})" if item.get("cwe") else ""
            self._write(f"  {idx}. {badge} {item.get('title', 'Finding')}{cwe}")
            if item.get("affected_url"):
                self._write(f"     URL: {item['affected_url']}")
            if item.get("remediation"):
                self._write(f"     Fix: {item['remediation']}")

    def prompt_post_scan_action(self, result: Mapping[str, Any]) -> str:
        """Present post-scan menu ([1] View report location, [2] Run another scan, [3] Exit, [4] Findings)."""
        while True:
            self._write("")
            self._write("What would you like to do?")
            self._write("")
            self._write("[1] View report location")
            self._write("[2] Run another scan")
            self._write("[3] Exit")
            self._write("[4] View findings details")
            self._write("")
            try:
                choice = self._read_input("Select an option [1-4]: ")
            except (KeyboardInterrupt, EOFError):
                self._write("")
                return "exit"

            normalized = (choice or "").strip().lower()
            if normalized in ("1", "view", "reports", "location"):
                self._show_report_location(result)
                continue
            if normalized in ("2", "scan", "another", "new"):
                return "another"
            if normalized in ("3", "exit", "quit", "q"):
                return "exit"
            if normalized in ("4", "findings", "details"):
                self._show_findings_details(result)
                continue
            self._write(self._style("Please enter 1, 2, 3, or 4.", _YELLOW))

    def run(self) -> int:
        """Execute the full interactive SCAN CRAWL session loop."""
        configure_console_io()
        try:
            while True:
                status = self.render_home_screen()
                if not status["engine_ready"]:
                    self._write(
                        self._style(
                            "[!] Core scanner dependencies are missing. Run the platform installer first.",
                            _RED,
                        )
                    )
                    return 1

                target_url = self.prompt_target_and_authorization()
                if target_url is None:
                    self._write("\nExiting SCAN CRAWL.")
                    return 0

                result = self.prompt_and_execute_assessment_menu(target_url)
                if result is None:
                    self._write("\nExiting SCAN CRAWL.")
                    return 0

                self.render_completion_screen(result)
                action = self.prompt_post_scan_action(result)
                if action != "another":
                    self._write("\nExiting SCAN CRAWL.")
                    return 0
        finally:
            self._reset_terminal()


def run_interactive_app(
    *,
    settings: Optional[Mapping[str, Any]] = None,
    base_reports_dir: Optional[str] = None,
    banner_fn: Optional[Callable[[], None]] = None,
) -> int:
    app = InteractiveScanCrawlApp(
        settings=settings,
        base_reports_dir=base_reports_dir,
        banner_fn=banner_fn,
    )
    return app.run()
