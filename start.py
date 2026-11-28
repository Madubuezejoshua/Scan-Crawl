import argparse
import re
import shutil
import subprocess
import sys
from typing import Optional, Sequence, Tuple
from urllib.parse import urlparse

from findings import Severity
from reporting import VALID_REPORT_FORMATS
from scope import has_control_chars, has_url_userinfo

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_BANNER_TEXT = "SCAN CRAWL"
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

_FAIL_ON_THRESHOLDS = {
    "none": None,
    "informational": Severity.INFORMATIONAL,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "high": Severity.HIGH,
    "critical": Severity.CRITICAL,
}


def _fallback_banner() -> str:
    return "\n".join(
        "  ".join(_BANNER_FONT[character][row] for character in _BANNER_TEXT)
        for row in range(7)
    )


def _external_banner() -> Optional[str]:
    toilet = shutil.which("toilet")
    lolcat = shutil.which("lolcat")
    if not toilet or not lolcat:
        return None

    try:
        generated = subprocess.run(
            [toilet, "-f", "big", _BANNER_TEXT],
            capture_output=True,
            check=True,
            text=True,
            timeout=5,
        )
        colored = subprocess.run(
            [lolcat],
            capture_output=True,
            check=True,
            input=generated.stdout,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return None

    banner = _ANSI_ESCAPE_RE.sub("", colored.stdout).strip("\r\n")
    return banner or None


def display_startup_banner() -> None:
    banner = _external_banner() or _fallback_banner()
    terminal_is_tty = getattr(sys.stdout, "isatty", lambda: False)()
    if terminal_is_tty:
        print(f"\033[31m{banner}\033[39m")
    else:
        print(banner)

    print("=" * max(len(line) for line in banner.splitlines()))
    print("Authorized Website Security Scanner")
    print()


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
    if "all" in tokens:
        return VALID_REPORT_FORMATS
    invalid = [token for token in tokens if token not in VALID_REPORT_FORMATS]
    if invalid:
        raise ValueError(
            f"Unsupported report format(s): {', '.join(invalid)}. "
            f"Choose from {', '.join(VALID_REPORT_FORMATS)}, or all."
        )
    return tuple(dict.fromkeys(tokens))


def exceeds_fail_threshold(findings: Sequence, fail_on: str) -> bool:
    threshold = _FAIL_ON_THRESHOLDS[fail_on]
    if threshold is None:
        return False
    return any(finding.severity.rank() >= threshold.rank() for finding in findings)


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
        "--allow-private",
        action="store_true",
        help="Allow RFC1918/private IP targets for authorized internal assessments",
    )
    parser.add_argument(
        "--no-crawl",
        action="store_true",
        help="Disable bounded same-origin HTML crawling (inspect landing URL only)",
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        default=2,
        help="Maximum same-origin crawl link depth (0-5, default: 2)",
    )
    parser.add_argument(
        "--max-pages",
        type=int,
        default=8,
        help="Maximum same-origin pages to fetch and inspect (1-30, default: 8)",
    )
    parser.add_argument(
        "--no-js-analysis",
        action="store_true",
        help="Disable static JavaScript and source-map analysis",
    )
    parser.add_argument(
        "--no-api-discovery",
        action="store_true",
        help="Disable OpenAPI/Swagger specification discovery",
    )
    parser.add_argument(
        "--output-dir",
        default=".",
        help="Directory where generated reports are written (default: current directory)",
    )
    parser.add_argument(
        "--format",
        dest="report_format",
        default="txt,json",
        help="Comma-separated report formats: txt, json, sarif, md, or all (default: txt,json)",
    )
    parser.add_argument(
        "--fail-on",
        default="none",
        choices=tuple(_FAIL_ON_THRESHOLDS.keys()),
        help="Exit with code 2 if any finding meets or exceeds this severity (for CI gates)",
    )
    parser.add_argument(
        "--max-requests",
        type=int,
        default=40,
        help="Maximum built-in HTTP requests per scan (1-100, default: 40)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=600,
        help="Maximum scan wall-clock timeout in seconds (1-600, default: 600)",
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
        "--fail-on-regression",
        action="store_true",
        help="Exit with code 2 if new or severity-escalated findings appear relative to --baseline",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Suppress the startup ASCII banner (useful for CI logs)",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_argument_parser()
    args = parser.parse_args(argv)

    if not args.no_banner:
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
        formats = parse_report_formats(args.report_format)
        if not (0 <= args.max_depth <= 5):
            raise ValueError("--max-depth must be an integer between 0 and 5.")
        if not (1 <= args.max_pages <= 30):
            raise ValueError("--max-pages must be an integer between 1 and 30.")
        if not (1 <= args.max_requests <= 100):
            raise ValueError("--max-requests must be an integer between 1 and 100.")
        if not (1 <= args.timeout <= 600):
            raise ValueError("--timeout must be an integer between 1 and 600.")
        if args.fail_on_regression and not args.baseline:
            raise ValueError("--fail-on-regression requires --baseline PATH.")
    except ValueError as e:
        print(f"Error: {e}")
        return 1

    report_url = urlparse(url)._replace(query="", fragment="").geturl()
    crawl_summary = (
        "disabled (--no-crawl)"
        if args.no_crawl
        else f"enabled (max_depth={args.max_depth}, max_pages={args.max_pages})"
    )
    print(f"\nStarting scan for: {report_url}")
    print(
        f"Configuration: crawl={crawl_summary}, "
        f"js_analysis={'disabled' if args.no_js_analysis else 'enabled'}, "
        f"api_discovery={'disabled' if args.no_api_discovery else 'enabled'}, "
        f"active={'enabled' if args.active else 'disabled'}, "
        f"max_requests={args.max_requests}, timeout={args.timeout}s\n"
    )

    try:
        from scanner import VulnScanner

        scanner = VulnScanner(
            url,
            authorized=args.authorized,
            allow_private=args.allow_private,
            active=args.active,
            output_dir=args.output_dir,
            report_formats=formats,
            max_requests=args.max_requests,
            max_scan_seconds=args.timeout,
            authorization_ref=args.authorization_ref,
            assessor=args.assessor,
            enable_crawl=not args.no_crawl,
            crawl_max_depth=args.max_depth,
            crawl_max_pages=args.max_pages,
            enable_js_analysis=not args.no_js_analysis,
            enable_api_discovery=not args.no_api_discovery,
            baseline_path=args.baseline,
            save_baseline_path=args.save_baseline,
        )
        scanner.execute_full_scan()
    except KeyboardInterrupt:
        print("\nScan interrupted by user.")
        return 1
    except ImportError as e:
        print(f"Missing dependency: {e}")
        print("Please run: pip install -r requirements.txt")
        return 1
    except Exception as e:
        print(f"An error occurred: {e}")
        return 1

    if exceeds_fail_threshold(scanner.structured_findings, args.fail_on):
        print(
            f"Policy threshold triggered (--fail-on={args.fail_on}): "
            f"one or more findings met or exceeded {args.fail_on}.",
            file=sys.stderr,
        )
        return 2
    if args.fail_on_regression and scanner.baseline_diff and scanner.baseline_diff.get("has_regressions"):
        counts = scanner.baseline_diff.get("counts") or {}
        print(
            f"Baseline regression detected (--fail-on-regression): "
            f"new={counts.get('new', 0)}, escalated={counts.get('escalated', 0)}.",
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
