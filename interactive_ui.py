"""Interactive terminal application for SCAN CRAWL.

Provides one-command interactive startup, strict URL & authorization validation,
real-time scanner progress rendering, exact absolute report paths, graceful
interruption/error handling, and multi-scan sessions on top of the existing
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

from findings import Severity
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
    "baseline": "Baseline",
}

_RESET = "\033[0m"
_BOLD = "\033[1m"
_RED = "\033[31m"
_GREEN = "\033[32m"
_YELLOW = "\033[33m"
_CYAN = "\033[36m"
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

    # Check requests exceptions dynamically to keep module importable even if requests is absent.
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
        items.append(
            {
                "finding_id": str(getattr(finding, "finding_id", "") or ""),
                "severity": sev_val,
                "rank": rank_map.get(sev_val, 0),
                "title": redact_ui_text(getattr(finding, "title", "Unnamed finding") or "Unnamed finding"),
                "cwe": getattr(finding, "cwe", None),
                "category": cat_val,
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


class InteractiveScanCrawlApp:
    """Lightweight, cross-platform interactive terminal interface for SCAN CRAWL."""

    def __init__(
        self,
        *,
        settings: Optional[Mapping[str, Any]] = None,
        base_reports_dir: Optional[str] = None,
        input_fn: Optional[Callable[[str], str]] = None,
        output_stream: Optional[TextIO] = None,
        error_stream: Optional[TextIO] = None,
        scanner_factory: Optional[Callable[..., Any]] = None,
        banner_fn: Optional[Callable[[], None]] = None,
        open_dir_fn: Optional[Callable[[str], Tuple[bool, str]]] = None,
        status_fn: Optional[Callable[..., Dict[str, Any]]] = None,
    ) -> None:
        self.settings: Dict[str, Any] = dict(settings or {})
        self.base_reports_dir = (
            os.path.abspath(normalize_local_path(base_reports_dir) or default_reports_base_dir())
            if base_reports_dir
            else default_reports_base_dir()
        )
        self.input_fn = input_fn
        self.out: TextIO = sys.stdout if output_stream is None else output_stream
        self.err: TextIO = sys.stderr if error_stream is None else error_stream
        self.scanner_factory = scanner_factory
        self.banner_fn = banner_fn
        self.open_dir_fn = open_dir_fn or open_report_directory
        self.status_fn = status_fn or collect_system_status

        self._last_progress_render = 0.0
        self._last_stage_signature: Optional[Tuple[Any, ...]] = None
        self._last_progress_snapshot: Optional[Dict[str, Any]] = None
        self._cached_banner_key: Optional[Tuple[int, bool]] = None
        self._cached_banner_text: Optional[str] = None

    def _read_input(self, prompt: str) -> str:
        if self.input_fn is not None:
            return self.input_fn(prompt)
        return input(prompt)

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
            self._write("  https://<target>         Validate URL, confirm authorization, and scan")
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

        signature = (status, percent, stage_key, completed_stages)
        now_mono = time.monotonic()
        is_tty_ansi = self._is_tty() and self._use_color()

        if not force:
            if not is_tty_ansi:
                # Non-TTY / dumb console: emit concise lines only on real stage/status changes.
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
                f"(stages {completed_stages}/{total_stages}, reqs {requests_completed}, "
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
        self._write("")
        self._write("Current activity:")
        for stage in snapshot.get("stages") or ():
            if not stage.get("enabled", True):
                continue
            st = stage.get("status", "pending")
            label = str(stage.get("label", ""))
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

    def _build_scanner(self, target_url: str, report_dir: str) -> Any:
        factory = self.scanner_factory
        if factory is None:
            from scanner import VulnScanner
            factory = VulnScanner

        formats = self._effective_report_formats()
        kwargs: Dict[str, Any] = {
            "authorized": True,
            "allow_private": bool(self.settings.get("allow_private", False)),
            "active": bool(self.settings.get("active", False)),
            "output_dir": report_dir,
            "report_formats": formats,
            "max_requests": int(self.settings.get("max_requests", 40)),
            "max_scan_seconds": int(self.settings.get("timeout", 600)),
            "authorization_ref": self.settings.get("authorization_ref"),
            "assessor": self.settings.get("assessor"),
            "enable_crawl": bool(self.settings.get("enable_crawl", True)),
            "crawl_max_depth": int(self.settings.get("max_depth", 2)),
            "crawl_max_pages": int(self.settings.get("max_pages", 8)),
            "enable_js_analysis": bool(self.settings.get("enable_js_analysis", True)),
            "max_js_files": int(self.settings.get("max_js_files", 8)),
            "enable_api_discovery": bool(self.settings.get("enable_api_discovery", True)),
            "max_api_specs": int(self.settings.get("max_api_specs", 6)),
            "baseline_path": normalize_local_path(self.settings.get("baseline")),
            "save_baseline_path": normalize_local_path(self.settings.get("save_baseline")),
            "profile": str(self.settings.get("profile", "standard")),
            "triage_file": normalize_local_path(self.settings.get("triage_file")),
            "history_dir": normalize_local_path(self.settings.get("history_dir")),
            "progress_callback": self.render_live_progress,
            "quiet_console": True,
        }
        return factory(target_url, **kwargs)

    def execute_scan_session(self, target_url: str) -> Dict[str, Any]:
        """Run one isolated scan with real progress tracking and non-overwriting reports."""
        self._last_progress_render = 0.0
        self._last_stage_signature = None
        self._last_progress_snapshot = None

        display_target = urlparse(target_url)._replace(query="", fragment="").geturl()
        try:
            report_dir = allocate_scan_report_dir(self.base_reports_dir)
        except OSError as err:
            title, msg = describe_scan_error(err)
            return {
                "target": display_target,
                "status": "failed",
                "percent": 0,
                "report_dir": None,
                "generated_reports": {},
                "report_failures": {"directory": msg},
                "severity_counts": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0},
                "total_findings": 0,
                "error_title": title,
                "error_message": msg,
                "elapsed_seconds": 0.0,
                "requests_completed": 0,
                "pages_discovered": 0,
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
            scanner = self._build_scanner(target_url, report_dir)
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
        findings_summary: List[Dict[str, Any]] = []
        total_findings = 0
        requests_completed = 0
        pages_discovered = 0
        aborted_reason: Optional[str] = None
        scanner_status = "failed"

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

        # If nothing was written to the freshly allocated directory on an immediate pre-scan failure,
        # clean up the empty directory so we don't leave empty clutter behind.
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
            "status": final_status,
            "percent": final_percent,
            "report_dir": os.path.abspath(actual_report_dir) if actual_report_dir else None,
            "generated_reports": generated_reports,
            "report_failures": report_failures,
            "severity_counts": severity_counts,
            "findings": findings_summary,
            "total_findings": total_findings,
            "error_title": error_title,
            "error_message": error_message,
            "elapsed_seconds": elapsed,
            "requests_completed": requests_completed,
            "pages_discovered": pages_discovered,
        }

    def render_completion_screen(self, result: Mapping[str, Any]) -> None:
        """Render the scan completion, partial, interruption, or failure summary."""
        self._clear_screen_if_tty()
        if self._is_tty():
            self._render_banner()
        status = str(result.get("status", "failed"))
        percent = int(result.get("percent", 0))
        target = str(result.get("target", ""))
        counts = result.get("severity_counts") or {}
        generated_reports: Mapping[str, str] = result.get("generated_reports") or {}
        report_failures: Mapping[str, str] = result.get("report_failures") or {}
        report_dir = result.get("report_dir")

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
        self._write(f"  Critical: {self._style(str(counts.get('Critical', 0)), _RED if counts.get('Critical') else '')}")
        self._write(f"  High:     {self._style(str(counts.get('High', 0)), _RED if counts.get('High') else '')}")
        self._write(f"  Medium:   {self._style(str(counts.get('Medium', 0)), _YELLOW if counts.get('Medium') else '')}")
        self._write(f"  Low:      {counts.get('Low', 0)}")
        self._write(f"  Info:     {counts.get('Informational', 0)}")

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
            for fmt in ("txt", "json", "sarif", "md", "baseline"):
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
        for fmt in ("txt", "json", "sarif", "md", "baseline"):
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

                result = self.execute_scan_session(target_url)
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
