import argparse
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
from typing import Dict, Optional, Sequence, Set, TextIO, Tuple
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
from profiles import SCAN_PROFILES, load_scan_config, resolve_effective_settings
from reporting import DEFAULT_ALL_REPORT_FORMATS, VALID_REPORT_FORMATS
from scope import has_control_chars, has_url_userinfo

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_BANNER_TEXT = "SCAN CRAWL"
_BANNER_WORDS = ("SCAN", "CRAWL")
_BANNER_FONT = {
    "S": ("#####", "#    ", "#    ", "#####", "    #", "    #", "#####"),
    "C": ("#####", "#    ", "#    ", "#    ", "#    ", "#    ", "#####"),
    "A": (" ### ", "#   #", "#   #", "#####", "#   #", "#   #", "#   #"),
    "N": ("#   #", "##  #", "##  #", "# # #", "#  ##", "#  ##", "#   #"),
    "R": ("#### ", "#   #", "#   #", "#### ", "# #  ", "#  # ", "#   #"),
    "W": ("#   #", "#   #", "#   #", "# # #", "# # #", "## ##", "#   #"),
    "L": ("#    ", "#    ", "#    ", "#    ", "#    ", "#    ", "#####"),
    " ": ("     ",) * 7,
}
_PYTHON_BANNER_GRADIENT = (
    "\033[1;31m",
    "\033[1;31m",
    "\033[1;33m",
    "\033[1;33m",
    "\033[1;32m",
    "\033[1;36m",
    "\033[1;35m",
)

_FAIL_ON_THRESHOLDS = {
    "none": None,
    "informational": Severity.INFORMATIONAL,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


def _render_ascii_block_text(text: str) -> str:
    return "\n".join(
        "  ".join(_BANNER_FONT[character][row] for character in text)
        for row in range(7)
    )


def _fallback_banner(columns: Optional[int] = None) -> str:
    cols = get_terminal_columns() if columns is None else int(columns)
    if cols >= 68:
        return _render_ascii_block_text(_BANNER_TEXT)
    if cols >= 34:
        return "\n\n".join(_render_ascii_block_text(word) for word in _BANNER_WORDS)
    return "=== SCAN CRAWL ==="


def _find_banner_tool(tool_name: str) -> Optional[str]:
    found = shutil.which(tool_name)
    if found:
        return found
    prefix = os.environ.get("PREFIX", "")
    if prefix:
        candidate = os.path.join(prefix, "bin", tool_name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def _run_banner_command(
    argv: Sequence[str],
    *,
    input_text: Optional[str] = None,
) -> Optional[str]:
    try:
        kwargs = {
            "capture_output": True,
            "check": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "timeout": 5,
        }
        if input_text is None:
            kwargs["stdin"] = subprocess.DEVNULL
        else:
            kwargs["input"] = input_text
        result = subprocess.run(list(argv), **kwargs)
    except (OSError, subprocess.SubprocessError):
        return None
    output = (result.stdout or "").strip("\r\n")
    return output or None


def _banner_art_fits(art: str, columns: int) -> bool:
    plain_lines = [_ANSI_ESCAPE_RE.sub("", line) for line in art.splitlines()]
    non_empty = [line for line in plain_lines if line.strip()]
    if not non_empty:
        return False
    return max(len(line) for line in non_empty) <= max(20, columns)


def _try_tool_art(tool_path: str, *, is_figlet: bool, text: str, columns: int) -> Optional[str]:
    candidates = (
        (
            [tool_path, "-f", "big", "-w", str(columns), text],
            [tool_path, "-w", str(columns), text],
        )
        if is_figlet
        else (
            [tool_path, "-f", "big", text],
            [tool_path, "-w", str(columns), text],
        )
    )
    for argv in candidates:
        art = _run_banner_command(argv)
        if art and _banner_art_fits(art, columns):
            return art
    return None


def _generate_external_art(columns: int) -> Optional[str]:
    for tool_name, is_figlet in (("toilet", False), ("figlet", True)):
        tool_path = _find_banner_tool(tool_name)
        if not tool_path:
            continue
        if columns >= 72:
            art = _try_tool_art(tool_path, is_figlet=is_figlet, text=_BANNER_TEXT, columns=columns)
            if art:
                return art
        if columns >= 36:
            parts = []
            for word in _BANNER_WORDS:
                part = _try_tool_art(tool_path, is_figlet=is_figlet, text=word, columns=columns)
                if not part:
                    parts = []
                    break
                parts.append(part)
            if len(parts) == len(_BANNER_WORDS):
                return "\n\n".join(parts)
    return None


def _apply_lolcat(plain_art: str) -> Optional[str]:
    lolcat = _find_banner_tool("lolcat")
    if not lolcat:
        return None
    payload = plain_art.rstrip("\r\n") + "\n"
    for argv in ([lolcat, "-f"], [lolcat]):
        colored = _run_banner_command(argv, input_text=payload)
        if colored and "\x1b[" in colored:
            return colored if colored.endswith("\033[0m") else f"{colored}\033[0m"
    return None


def _apply_python_gradient(plain_art: str) -> str:
    lines = plain_art.splitlines()
    non_empty_count = sum(1 for line in lines if line.strip())
    if non_empty_count == 0:
        return plain_art
    palette = _PYTHON_BANNER_GRADIENT
    rendered_lines = []
    color_idx = 0
    for line in lines:
        if not line.strip():
            rendered_lines.append("")
            continue
        palette_pos = int((color_idx * len(palette)) / max(1, non_empty_count))
        palette_pos = min(len(palette) - 1, palette_pos)
        rendered_lines.append(f"{palette[palette_pos]}{line}\033[0m")
        color_idx += 1
    return "\n".join(rendered_lines)


def _external_banner(
    columns: Optional[int] = None,
    *,
    use_color: bool = True,
) -> Optional[str]:
    cols = get_terminal_columns() if columns is None else int(columns)
    art = _generate_external_art(cols)
    if not art:
        return None
    plain_art = _ANSI_ESCAPE_RE.sub("", art).strip("\r\n")
    if not plain_art:
        return None
    if not use_color:
        return plain_art
    return _apply_lolcat(plain_art) or _apply_python_gradient(plain_art)


def render_startup_banner(
    *,
    stream: Optional[TextIO] = None,
    columns: Optional[int] = None,
    subtitle: str = "Authorized Website Security Scanner",
) -> str:
    target_stream = sys.stdout if stream is None else stream
    cols = get_terminal_columns() if columns is None else int(columns)
    use_color = supports_ansi_color(target_stream)

    raw_art = _generate_external_art(cols) or _fallback_banner(cols)
    plain_art = _ANSI_ESCAPE_RE.sub("", raw_art).strip("\r\n")
    plain_lines = plain_art.splitlines() or [_BANNER_TEXT]
    art_width = max(len(line) for line in plain_lines)

    if use_color:
        colored_art = _apply_lolcat(plain_art) or _apply_python_gradient(plain_art)
    else:
        colored_art = plain_art

    max_rule = max(20, cols - 2)
    rule_width = min(max(art_width, len(subtitle)), max_rule)
    rule = "=" * rule_width
    if use_color:
        rule_line = f"\033[1;31m{rule}\033[0m"
        subtitle_line = f"\033[1m{subtitle}\033[0m"
    else:
        rule_line = rule
        subtitle_line = subtitle

    return f"{colored_art}\n{rule_line}\n{subtitle_line}"


def display_startup_banner(
    stream: Optional[TextIO] = None,
    *,
    columns: Optional[int] = None,
    subtitle: str = "Authorized Website Security Scanner",
) -> None:
    target_stream = sys.stdout if stream is None else stream
    banner_block = render_startup_banner(
        stream=target_stream,
        columns=columns,
        subtitle=subtitle,
    )
    target_stream.write(banner_block + "\n\n")
    flush = getattr(target_stream, "flush", None)
    if callable(flush):
        try:
            flush()
        except OSError:
            pass


def normalize_url(value: str) -> str:
    value = value.strip()
    if not value:
        raise ValueError("No URL provided.")
    if has_control_chars(value):
        raise ValueError("URLs must not contain control characters.")
    lower_value = value.lower()
    if lower_value.startswith(("http://", "https://")):
        parsed = urlparse(value)
    elif "://" in value:
        raise ValueError("Only HTTP and HTTPS URLs are supported.")
    else:
        value = "http://" + value
        parsed = urlparse(value)
    if not parsed.hostname:
        raise ValueError("Invalid URL: a hostname is required.")
    if "\\" in parsed.netloc:
        raise ValueError("URL authority contains invalid characters.")
    if has_url_userinfo(parsed):
        raise ValueError("URLs containing credentials are not supported.")
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError("Invalid URL port.") from error
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("URL port must be between 1 and 65535.")
    return value


def parse_report_formats(raw_value: str) -> Tuple[str, ...]:
    tokens = [token.strip().lower() for token in raw_value.split(",") if token.strip()]
    if not tokens:
        raise ValueError("At least one report format must be selected.")
    if "all-html" in tokens or "all_html" in tokens:
        return VALID_REPORT_FORMATS
    if "all" in tokens:
        return DEFAULT_ALL_REPORT_FORMATS
    invalid = [token for token in tokens if token not in VALID_REPORT_FORMATS]
    if invalid:
        raise ValueError(
            f"Unsupported report format(s): {', '.join(invalid)}. "
            f"Choose from {', '.join(VALID_REPORT_FORMATS)}, or all."
        )
    return tuple(dict.fromkeys(tokens))


def exceeds_fail_threshold(
    findings: Sequence,
    fail_on: str,
    *,
    suppressed_finding_ids: Optional[Set[str]] = None,
) -> bool:
    threshold = _FAIL_ON_THRESHOLDS[fail_on]
    if threshold is None:
        return False
    suppressed = suppressed_finding_ids or set()
    return any(
        finding.finding_id not in suppressed and finding.severity.rank() >= threshold.rank()
        for finding in findings
    )


def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run authorized, scope-limited website security checks."
    )
    parser.add_argument("url", nargs="?", help="Target URL (one origin only)")
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm that you have permission to assess this target",
    )
    parser.add_argument(
        "--active",
        action="store_true",
        help="Enable active Nmap, SQLMap, and directory checks (authorized targets only)",
    )
    parser.add_argument(
        "--profile",
        default=None,
        choices=tuple(sorted(SCAN_PROFILES.keys())),
        help="Named scan preset (quick, standard, deep, ci, api-focused)",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Path to a local JSON scan configuration file (cannot enable --authorized)",
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        default=None,
        help="Allow RFC1918/private IP targets for authorized internal assessments",
    )
    parser.add_argument(
        "--no-crawl",
        action="store_true",
        default=None,
        help="Disable bounded same-origin HTML crawling (inspect landing URL only)",
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        default=None,
        help="Maximum same-origin crawl link depth (0-5, default from profile: 2)",
    )
    parser.add_argument(
        "--max-pages",
        type=int,
        default=None,
        help="Maximum same-origin pages to fetch and inspect (1-30, default from profile: 8)",
    )
    parser.add_argument(
        "--no-js-analysis",
        action="store_true",
        default=None,
        help="Disable static JavaScript and source-map analysis",
    )
    parser.add_argument(
        "--no-api-discovery",
        action="store_true",
        default=None,
        help="Disable OpenAPI/Swagger specification discovery",
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Directory where generated reports are written (default: current directory)",
    )
    parser.add_argument(
        "--format",
        dest="report_format",
        default=None,
        help="Comma-separated report formats: txt, json, sarif, md, or all (default from profile: txt,json)",
    )
    parser.add_argument(
        "--fail-on",
        default=None,
        choices=tuple(_FAIL_ON_THRESHOLDS.keys()),
        help="Exit with code 2 if any active finding meets or exceeds this severity (for CI gates)",
    )
    parser.add_argument(
        "--max-requests",
        type=int,
        default=None,
        help="Maximum built-in HTTP requests per scan (1-100, default from profile: 40)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=None,
        help="Maximum scan wall-clock timeout in seconds (1-600, default from profile: 600)",
    )
    parser.add_argument(
        "--authorization-ref",
        default=None,
        help="Optional change/ticket authorization identifier recorded in reports",
    )
    parser.add_argument(
        "--assessor",
        default=None,
        help="Optional assessor/team identifier recorded in reports",
    )
    parser.add_argument(
        "--baseline",
        default=None,
        help="Path to a sanitized baseline JSON file to compare current findings against",
    )
    parser.add_argument(
        "--save-baseline",
        default=None,
        help="Write a sanitized baseline JSON snapshot (no raw evidence/secrets) to this path",
    )
    parser.add_argument(
        "--triage-file",
        default=None,
        help="Path to a local JSON finding triage/risk-acceptance ledger (with optional expiry dates)",
    )
    parser.add_argument(
        "--history-dir",
        default=None,
        help="Directory to persist sanitized per-target scan history and lifecycle trends",
    )
    parser.add_argument(
        "--fail-on-regression",
        action="store_true",
        default=None,
        help="Exit with code 2 if new or severity-escalated findings appear relative to --baseline",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        default=None,
        help="Suppress the startup ASCII banner (useful for CI logs)",
    )
    parser.add_argument(
        "--check-env",
        action="store_true",
        help="Check local Python, TLS CA, terminal, and optional-tool readiness without scanning",
    )
    parser.add_argument(
        "-i",
        "--interactive",
        action="store_true",
        help="Open the interactive SCAN CRAWL terminal interface (default when no URL is supplied)",
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        help="Disable interactive terminal mode and require URL and --authorized on the command line",
    )
    return parser


def _install_guidance_command() -> str:
    info = detect_platform()
    if info.is_termux:
        return "bash install-termux.sh"
    if info.platform_id == "windows_powershell":
        return "powershell -ExecutionPolicy Bypass -File .\\install.ps1"
    if info.is_windows:
        return "install.bat"
    return "./install.sh"


def main(argv: Optional[Sequence[str]] = None) -> int:
    configure_console_io()
    parser = build_argument_parser()
    args = parser.parse_args(argv)

    if args.check_env:
        report = collect_environment_report()
        print(format_environment_report(report))
        return 0 if report["dependencies"]["ready"] else 1

    try:
        config_path = normalize_local_path(args.config) if args.config else None
        config_data = load_scan_config(config_path) if config_path else {}
        cli_overrides: Dict[str, object] = {}
        if args.profile is not None:
            cli_overrides["profile"] = args.profile
        if args.allow_private:
            cli_overrides["allow_private"] = True
        if args.active:
            cli_overrides["active"] = True
        if args.no_crawl:
            cli_overrides["enable_crawl"] = False
        if args.max_depth is not None:
            cli_overrides["max_depth"] = args.max_depth
        if args.max_pages is not None:
            cli_overrides["max_pages"] = args.max_pages
        if args.no_js_analysis:
            cli_overrides["enable_js_analysis"] = False
        if args.no_api_discovery:
            cli_overrides["enable_api_discovery"] = False
        if args.output_dir is not None:
            cli_overrides["output_dir"] = normalize_local_path(args.output_dir, default=".")
        if args.report_format is not None:
            cli_overrides["report_formats"] = parse_report_formats(args.report_format)
        if args.fail_on is not None:
            cli_overrides["fail_on"] = args.fail_on
        if args.max_requests is not None:
            cli_overrides["max_requests"] = args.max_requests
        if args.timeout is not None:
            cli_overrides["timeout"] = args.timeout
        if args.authorization_ref is not None:
            cli_overrides["authorization_ref"] = args.authorization_ref
        if args.assessor is not None:
            cli_overrides["assessor"] = args.assessor
        if args.baseline is not None:
            cli_overrides["baseline"] = normalize_local_path(args.baseline)
        if args.save_baseline is not None:
            cli_overrides["save_baseline"] = normalize_local_path(args.save_baseline)
        if args.triage_file is not None:
            cli_overrides["triage_file"] = normalize_local_path(args.triage_file)
        if args.history_dir is not None:
            cli_overrides["history_dir"] = normalize_local_path(args.history_dir)
        if args.fail_on_regression:
            cli_overrides["fail_on_regression"] = True
        if args.no_banner:
            cli_overrides["no_banner"] = True

        settings = resolve_effective_settings(
            profile_name=args.profile,
            config_data=config_data,
            cli_overrides=cli_overrides,
        )
    except ValueError as e:
        print(f"Error: {e}")
        return 1

    if args.interactive or (not args.url and not args.non_interactive):
        from interactive_ui import default_reports_base_dir, run_interactive_app

        interactive_settings = dict(settings)
        if args.report_format is None:
            interactive_settings["report_formats"] = VALID_REPORT_FORMATS
        base_reports_dir = (
            normalize_local_path(args.output_dir)
            if args.output_dir is not None
            else default_reports_base_dir()
        )
        return run_interactive_app(
            settings=interactive_settings,
            base_reports_dir=base_reports_dir,
            banner_fn=display_startup_banner,
        )

    if not settings["no_banner"]:
        display_startup_banner()

    url = args.url
    if not url:
        try:
            url = input("Enter the URL to scan (e.g., https://example.com): ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nCancelled.")
            return 1

    if not args.authorized:
        parser.error("Pass --authorized only when you have permission to assess this target.")

    try:
        url = normalize_url(url)
        formats = tuple(settings["report_formats"])
        if settings["fail_on_regression"] and not settings["baseline"]:
            raise ValueError("--fail-on-regression requires --baseline PATH.")
    except ValueError as e:
        print(f"Error: {e}")
        return 1

    report_url = urlparse(url)._replace(query="", fragment="").geturl()
    crawl_summary = (
        "disabled (--no-crawl)"
        if not settings["enable_crawl"]
        else f"enabled (max_depth={settings['max_depth']}, max_pages={settings['max_pages']})"
    )
    print(f"\nStarting scan for: {report_url}")
    print(
        f"Configuration: profile={settings['profile']}, crawl={crawl_summary}, "
        f"js_analysis={'enabled' if settings['enable_js_analysis'] else 'disabled'}, "
        f"api_discovery={'enabled' if settings['enable_api_discovery'] else 'disabled'}, "
        f"active={'enabled' if settings['active'] else 'disabled'}, "
        f"max_requests={settings['max_requests']}, timeout={settings['timeout']}s\n"
    )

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
        from scanner import VulnScanner

        scanner = VulnScanner(
            url,
            authorized=args.authorized,
            allow_private=bool(settings["allow_private"]),
            active=bool(settings["active"]),
            output_dir=str(normalize_local_path(str(settings["output_dir"]), default=".")),
            report_formats=formats,
            max_requests=int(settings["max_requests"]),
            max_scan_seconds=int(settings["timeout"]),
            authorization_ref=settings["authorization_ref"],
            assessor=settings["assessor"],
            enable_crawl=bool(settings["enable_crawl"]),
            crawl_max_depth=int(settings["max_depth"]),
            crawl_max_pages=int(settings["max_pages"]),
            enable_js_analysis=bool(settings["enable_js_analysis"]),
            max_js_files=int(settings["max_js_files"]),
            enable_api_discovery=bool(settings["enable_api_discovery"]),
            max_api_specs=int(settings["max_api_specs"]),
            baseline_path=normalize_local_path(settings["baseline"]),
            save_baseline_path=normalize_local_path(settings["save_baseline"]),
            profile=str(settings["profile"]),
            triage_file=normalize_local_path(settings["triage_file"]),
            history_dir=normalize_local_path(settings["history_dir"]),
        )
        scanner.execute_full_scan()
    except KeyboardInterrupt:
        print("\nScan interrupted by user.")
        return 1
    except ImportError as e:
        print(f"Missing dependency: {e}")
        print(f"Please run the platform installer: {_install_guidance_command()}")
        return 1
    except Exception as e:
        print(f"An error occurred: {e}")
        return 1
    finally:
        if sigterm_installed:
            try:
                signal.signal(signal.SIGTERM, previous_sigterm)
            except (OSError, ValueError):
                pass

    lifecycle_summary = getattr(scanner, "lifecycle_summary", None) or {}
    suppressed_ids = set(lifecycle_summary.get("accepted_risk_ids") or ())

    if exceeds_fail_threshold(
        scanner.structured_findings,
        str(settings["fail_on"]),
        suppressed_finding_ids=suppressed_ids,
    ):
        print(
            f"Policy threshold triggered (--fail-on={settings['fail_on']}): "
            f"one or more active findings met or exceeded {settings['fail_on']}.",
            file=sys.stderr,
        )
        return 2
    baseline_diff = getattr(scanner, "baseline_diff", None)
    if settings["fail_on_regression"] and baseline_diff and baseline_diff.get("has_regressions"):
        active_new = [
            item
            for item in (baseline_diff.get("new_findings") or [])
            if item.get("finding_id") not in suppressed_ids
        ]
        active_escalated = [
            item
            for item in (baseline_diff.get("severity_changed") or [])
            if item.get("direction") == "escalated" and item.get("finding_id") not in suppressed_ids
        ]
        if active_new or active_escalated:
            print(
                f"Baseline regression detected (--fail-on-regression): "
                f"new={len(active_new)}, escalated={len(active_escalated)}.",
                file=sys.stderr,
            )
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
