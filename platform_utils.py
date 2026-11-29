"""Cross-platform runtime detection, terminal, path, TLS CA, and tool helpers.

Keeps platform-specific behaviour centralized so SCAN CRAWL runs one shared,
security-hardened Python engine across Android Termux, Windows CMD, Windows
PowerShell, Ubuntu Linux, and Kali Linux without weakening any security control.
"""

from dataclasses import dataclass
import os
import re
import shutil
import sys
from typing import Any, Dict, List, Mapping, Optional, Sequence

_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_STD_OUTPUT_HANDLE = -11
_ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004


@dataclass(frozen=True)
class PlatformInfo:
    platform_id: str
    display_name: str
    os_name: str
    sys_platform: str
    is_termux: bool
    is_windows: bool
    is_linux: bool
    is_kali: bool
    is_ubuntu: bool
    shell_flavor: str
    python_version: str
    in_virtualenv: bool


def _read_os_release() -> str:
    for path in ("/etc/os-release", "/usr/lib/os-release"):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read(8192)
        except OSError:
            continue
    return ""


def _parse_os_release(text: str) -> Dict[str, str]:
    parsed: Dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().upper()
        value = value.strip().strip('"').strip("'")
        parsed[key] = value
    return parsed


def is_termux_environment(
    env: Optional[Mapping[str, str]] = None,
    os_name: Optional[str] = None,
) -> bool:
    resolved_os = os.name if os_name is None else os_name
    if resolved_os != "posix":
        return False
    environ = os.environ if env is None else env
    if environ.get("TERMUX_VERSION") or environ.get("TERMUX_APK_RELEASE"):
        return True
    prefix = str(environ.get("PREFIX", "")).replace("\\", "/")
    if prefix.startswith("/data/data/com.termux"):
        return True
    return False


def _detect_windows_shell(env: Mapping[str, str]) -> str:
    # PowerShell reliably sets PSModulePath and (on pwsh 7+) POWERSHELL_DISTRIBUTION_CHANNEL,
    # whereas cmd.exe sets PROMPT (typically $P$G) and lacks PowerShell-only markers unless
    # invoked from PowerShell.
    if env.get("POWERSHELL_DISTRIBUTION_CHANNEL") or env.get("PSExecutionPolicyPreference"):
        return "powershell"
    ps_module_path = env.get("PSModulePath", "")
    prompt = env.get("PROMPT", "")
    if ps_module_path and not prompt:
        return "powershell"
    if prompt:
        return "cmd"
    if ps_module_path:
        return "powershell"
    return "cmd"


def detect_platform(
    *,
    env: Optional[Mapping[str, str]] = None,
    os_name: Optional[str] = None,
    sys_platform: Optional[str] = None,
    os_release_text: Optional[str] = None,
) -> PlatformInfo:
    environ = os.environ if env is None else env
    resolved_os = os.name if os_name is None else os_name
    resolved_sys = sys.platform if sys_platform is None else sys_platform
    py_version = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    in_venv = (
        getattr(sys, "base_prefix", sys.prefix) != sys.prefix
        or bool(environ.get("VIRTUAL_ENV"))
    )

    if is_termux_environment(env=environ, os_name=resolved_os):
        return PlatformInfo(
            platform_id="termux",
            display_name="Android Termux",
            os_name=resolved_os,
            sys_platform=resolved_sys,
            is_termux=True,
            is_windows=False,
            is_linux=True,
            is_kali=False,
            is_ubuntu=False,
            shell_flavor="termux",
            python_version=py_version,
            in_virtualenv=in_venv,
        )

    if resolved_os == "nt" or resolved_sys.startswith("win"):
        shell = _detect_windows_shell(environ)
        if shell == "powershell":
            return PlatformInfo(
                platform_id="windows_powershell",
                display_name="Windows (PowerShell)",
                os_name=resolved_os,
                sys_platform=resolved_sys,
                is_termux=False,
                is_windows=True,
                is_linux=False,
                is_kali=False,
                is_ubuntu=False,
                shell_flavor="powershell",
                python_version=py_version,
                in_virtualenv=in_venv,
            )
        return PlatformInfo(
            platform_id="windows_cmd",
            display_name="Windows (CMD)",
            os_name=resolved_os,
            sys_platform=resolved_sys,
            is_termux=False,
            is_windows=True,
            is_linux=False,
            is_kali=False,
            is_ubuntu=False,
            shell_flavor="cmd",
            python_version=py_version,
            in_virtualenv=in_venv,
        )

    if resolved_sys == "darwin":
        return PlatformInfo(
            platform_id="macos",
            display_name="macOS",
            os_name=resolved_os,
            sys_platform=resolved_sys,
            is_termux=False,
            is_windows=False,
            is_linux=False,
            is_kali=False,
            is_ubuntu=False,
            shell_flavor="posix",
            python_version=py_version,
            in_virtualenv=in_venv,
        )

    if resolved_sys.startswith("linux"):
        raw_release = _read_os_release() if os_release_text is None else os_release_text
        release_info = _parse_os_release(raw_release)
        distro_id = release_info.get("ID", "").lower()
        pretty_name = release_info.get("PRETTY_NAME", "")
        if distro_id == "kali":
            return PlatformInfo(
                platform_id="kali",
                display_name=pretty_name or "Kali Linux",
                os_name=resolved_os,
                sys_platform=resolved_sys,
                is_termux=False,
                is_windows=False,
                is_linux=True,
                is_kali=True,
                is_ubuntu=False,
                shell_flavor="posix",
                python_version=py_version,
                in_virtualenv=in_venv,
            )
        if distro_id == "ubuntu":
            return PlatformInfo(
                platform_id="ubuntu",
                display_name=pretty_name or "Ubuntu Linux",
                os_name=resolved_os,
                sys_platform=resolved_sys,
                is_termux=False,
                is_windows=False,
                is_linux=True,
                is_kali=False,
                is_ubuntu=True,
                shell_flavor="posix",
                python_version=py_version,
                in_virtualenv=in_venv,
            )
        return PlatformInfo(
            platform_id="linux",
            display_name=pretty_name or "Linux",
            os_name=resolved_os,
            sys_platform=resolved_sys,
            is_termux=False,
            is_windows=False,
            is_linux=True,
            is_kali=False,
            is_ubuntu=False,
            shell_flavor="posix",
            python_version=py_version,
            in_virtualenv=in_venv,
        )

    return PlatformInfo(
        platform_id="other",
        display_name=resolved_sys or "Unknown",
        os_name=resolved_os,
        sys_platform=resolved_sys,
        is_termux=False,
        is_windows=False,
        is_linux=False,
        is_kali=False,
        is_ubuntu=False,
        shell_flavor="posix" if resolved_os == "posix" else "unknown",
        python_version=py_version,
        in_virtualenv=in_venv,
    )


def normalize_local_path(raw_path: Optional[str], *, default: Optional[str] = None) -> Optional[str]:
    if raw_path is None:
        return default
    cleaned = str(raw_path).strip()
    if not cleaned:
        return default
    expanded = os.path.expanduser(cleaned)
    normalized = os.path.normpath(expanded)
    return normalized or default


def sanitize_filename_component(raw_value: str, *, fallback: str = "target") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_-]", "_", str(raw_value or ""))
    cleaned = cleaned.strip("._ ")
    if not cleaned:
        cleaned = fallback
    if cleaned.upper() in _WINDOWS_RESERVED_NAMES:
        cleaned = f"host_{cleaned}"
    return cleaned[:120]


def configure_console_io() -> None:
    """Prefer UTF-8 with safe replacement so Windows CMD codepages never crash output."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError, AttributeError):
                pass


def enable_windows_vt_mode(stream=None) -> bool:
    """Enable ANSI Virtual Terminal processing on real Windows consoles when possible."""
    if os.name != "nt":
        return True
    target = sys.stdout if stream is None else stream
    # Synthetic buffers used in tests have no real Win32 console handle.
    fileno_fn = getattr(target, "fileno", None)
    if not callable(fileno_fn):
        return True
    try:
        fileno_fn()
    except (OSError, ValueError, AttributeError):
        return True

    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetStdHandle.argtypes = [wintypes.DWORD]
        kernel32.GetStdHandle.restype = wintypes.HANDLE
        kernel32.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel32.GetConsoleMode.restype = wintypes.BOOL
        kernel32.SetConsoleMode.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel32.SetConsoleMode.restype = wintypes.BOOL

        handle = kernel32.GetStdHandle(_STD_OUTPUT_HANDLE)
        if not handle or handle == wintypes.HANDLE(-1).value:
            return False
        mode = wintypes.DWORD()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        if mode.value & _ENABLE_VIRTUAL_TERMINAL_PROCESSING:
            return True
        return bool(
            kernel32.SetConsoleMode(handle, mode.value | _ENABLE_VIRTUAL_TERMINAL_PROCESSING)
        )
    except Exception:
        return False


def supports_ansi_color(
    stream=None,
    *,
    env: Optional[Mapping[str, str]] = None,
    os_name: Optional[str] = None,
) -> bool:
    environ = os.environ if env is None else env
    resolved_os = os.name if os_name is None else os_name
    target = sys.stdout if stream is None else stream

    if environ.get("NO_COLOR"):
        return False
    if str(environ.get("TERM", "")).strip().lower() == "dumb":
        return False
    if not getattr(target, "isatty", lambda: False)():
        return False

    if resolved_os == "nt":
        if (
            environ.get("WT_SESSION")
            or environ.get("ANSICON")
            or environ.get("TERM_PROGRAM")
            or str(environ.get("ConEmuANSI", "")).upper() == "ON"
        ):
            return True
        if os.name == "nt":
            return enable_windows_vt_mode(target)
        # Simulated Windows environment running on a non-Windows test host.
        return False
    return True


def get_terminal_columns(default: int = 80) -> int:
    try:
        cols = shutil.get_terminal_size(fallback=(default, 24)).columns
        return max(20, int(cols))
    except (OSError, ValueError):
        return default


def find_tls_ca_bundle(env: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """Locate a verified CA bundle path across desktop Linux, Windows, and Termux."""
    environ = os.environ if env is None else env
    try:
        import requests

        candidate = requests.certs.where()
        if candidate and os.path.isfile(candidate):
            return candidate
    except Exception:
        pass

    env_ca = environ.get("SSL_CERT_FILE") or environ.get("REQUESTS_CA_BUNDLE")
    if env_ca and os.path.isfile(env_ca):
        return env_ca

    prefix = environ.get("PREFIX", "")
    if prefix:
        termux_ca = os.path.join(prefix, "etc", "tls", "cert.pem")
        if os.path.isfile(termux_ca):
            return termux_ca

    return None


def find_optional_tool(
    tool_name: str,
    *,
    env: Optional[Mapping[str, str]] = None,
    os_name: Optional[str] = None,
) -> Optional[str]:
    """Safely discover an optional external tool without assuming desktop Linux paths."""
    environ = os.environ if env is None else env
    resolved_os = os.name if os_name is None else os_name

    found = shutil.which(tool_name)
    if found:
        return found

    if resolved_os == "nt":
        if tool_name.lower() == "nmap":
            for env_key in ("ProgramFiles", "ProgramFiles(x86)", "ChocolateyInstall"):
                base = environ.get(env_key)
                if not base:
                    continue
                for rel in (("Nmap", "nmap.exe"), ("bin", "nmap.exe")):
                    candidate = os.path.join(base, *rel)
                    if os.path.isfile(candidate):
                        return candidate
        elif tool_name.lower() == "sqlmap":
            for candidate_name in ("sqlmap.exe", "sqlmap.cmd", "sqlmap.bat", "sqlmap.py"):
                hit = shutil.which(candidate_name)
                if hit:
                    return hit
            scripts_dir = os.path.join(os.path.dirname(sys.executable), "Scripts")
            for candidate_name in ("sqlmap.exe", "sqlmap.cmd", "sqlmap.py"):
                candidate = os.path.join(scripts_dir, candidate_name)
                if os.path.isfile(candidate):
                    return candidate
        return None

    prefix = environ.get("PREFIX", "")
    if prefix:
        candidate = os.path.join(prefix, "bin", tool_name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate

    return None


def build_tool_command(
    tool_name: str,
    args: Sequence[str],
    *,
    resolved_path: Optional[str] = None,
) -> List[str]:
    """Construct a safe argv list (shell=False) for an optional external tool."""
    executable = resolved_path or tool_name
    if executable.lower().endswith(".py"):
        return [sys.executable, executable, *args]
    return [executable, *args]


def optional_tool_install_hint(tool_name: str, info: PlatformInfo) -> str:
    lower = tool_name.lower()
    if info.is_termux:
        if lower == "nmap":
            return "Optional on Termux: pkg install nmap (Python socket fallback is used automatically)."
        if lower == "sqlmap":
            return (
                "Optional on Termux: sqlmap is not in default Termux pkg repos; "
                "passive checks and --active socket/path checks work without it."
            )
        if lower in ("toilet", "figlet"):
            return f"Optional banner utility on Termux: pkg install {lower} (built-in Python ASCII banner fallback is active)."
        if lower == "lolcat":
            return "Optional gradient banner utility on Termux: install lolcat if desired (built-in Python ANSI banner fallback is active)."
        return f"Optional utility '{tool_name}' is not installed on Termux; native Python fallback is active."

    if info.is_windows:
        if lower in ("nmap", "sqlmap"):
            return (
                f"Optional on Windows: install {lower} via winget/Chocolatey "
                f"(e.g., choco install {lower}) only if needed for --active."
            )
        return f"Optional banner utility '{tool_name}' is not installed; built-in Python ASCII banner fallback is active."

    if info.is_kali or info.is_ubuntu or info.is_linux:
        if lower in ("nmap", "sqlmap"):
            return f"Optional on Linux: sudo apt install {lower} (only required for --active)."
        if lower in ("toilet", "figlet", "lolcat"):
            return f"Optional banner utility on Linux: sudo apt install {lower} (built-in Python ASCII banner fallback is active)."
        return f"Optional utility '{tool_name}' is not installed; built-in fallback is active."

    return f"Optional utility '{tool_name}' is not installed; built-in fallback is active."


def _check_python_module(module_name: str) -> Dict[str, Any]:
    try:
        module = __import__(module_name)
        version = getattr(module, "__version__", "installed")
        return {"installed": True, "version": str(version)}
    except ImportError:
        return {"installed": False, "version": None}


def collect_environment_report(
    *,
    env: Optional[Mapping[str, str]] = None,
    os_name: Optional[str] = None,
    sys_platform: Optional[str] = None,
    os_release_text: Optional[str] = None,
) -> Dict[str, Any]:
    info = detect_platform(
        env=env,
        os_name=os_name,
        sys_platform=sys_platform,
        os_release_text=os_release_text,
    )
    python_ok = sys.version_info >= (3, 10)
    core_deps = {
        "requests": _check_python_module("requests"),
        "bs4": _check_python_module("bs4"),
    }
    optional_python = {
        "yaml": _check_python_module("yaml"),
    }
    optional_tools: Dict[str, Dict[str, Any]] = {}
    for tool in ("nmap", "sqlmap", "toilet", "figlet", "lolcat"):
        path = find_optional_tool(tool, env=env, os_name=os_name)
        optional_tools[tool] = {
            "available": path is not None,
            "path": path,
            "note": None if path else optional_tool_install_hint(tool, info),
        }
    ca_bundle = find_tls_ca_bundle(env=env)
    return {
        "platform": {
            "id": info.platform_id,
            "display_name": info.display_name,
            "os_name": info.os_name,
            "sys_platform": info.sys_platform,
            "shell_flavor": info.shell_flavor,
            "is_termux": info.is_termux,
            "is_windows": info.is_windows,
            "is_kali": info.is_kali,
            "is_ubuntu": info.is_ubuntu,
        },
        "python": {
            "version": info.python_version,
            "executable": sys.executable,
            "supported": python_ok,
            "in_virtualenv": info.in_virtualenv,
        },
        "dependencies": {
            "core": core_deps,
            "optional": optional_python,
            "ready": python_ok and all(item["installed"] for item in core_deps.values()),
        },
        "tls": {
            "ca_bundle": ca_bundle or "system-default",
            "verification": "CERT_REQUIRED + check_hostname",
        },
        "terminal": {
            "stdout_tty": bool(getattr(sys.stdout, "isatty", lambda: False)()),
            "ansi_enabled": supports_ansi_color(env=env, os_name=os_name),
            "columns": get_terminal_columns(),
        },
        "optional_tools": optional_tools,
        "notes": [
            "Core passive scans require only Python 3.10+, requests, and beautifulsoup4.",
            "External dirb is intentionally never launched; --active uses a bounded built-in path check.",
            "Missing nmap falls back automatically to the built-in Python TCP socket check under --active.",
        ],
    }


def format_environment_report(report: Mapping[str, Any]) -> str:
    plat = report["platform"]
    py = report["python"]
    deps = report["dependencies"]
    tls = report["tls"]
    term = report["terminal"]
    tools = report["optional_tools"]

    lines = [
        "SCAN CRAWL — Environment Readiness Check",
        "========================================",
        f"Platform        : {plat['display_name']} ({plat['id']}, shell={plat['shell_flavor']})",
        f"Python          : {py['version']} ({'OK' if py['supported'] else 'UNSUPPORTED - need 3.10+'})",
        f"Executable      : {py['executable']}",
        f"Virtual Env     : {'active' if py['in_virtualenv'] else 'not active (isolated .venv recommended)'}",
        f"TLS CA Bundle   : {tls['ca_bundle']} ({tls['verification']})",
        f"Terminal        : tty={term['stdout_tty']}, ansi={term['ansi_enabled']}, width={term['columns']} cols",
        "",
        "Core Python Dependencies:",
    ]
    for name, status in deps["core"].items():
        label = f"OK ({status['version']})" if status["installed"] else "MISSING"
        lines.append(f"  - {name}: {label}")
    yaml_status = deps["optional"]["yaml"]
    lines.append(
        f"  - PyYAML (optional): {'OK (' + yaml_status['version'] + ')' if yaml_status['installed'] else 'not installed (using built-in YAML subset parser)'}"
    )

    lines.append("")
    lines.append("Optional External Tools (not required for core passive scans):")
    for tool_name, tinfo in tools.items():
        if tinfo["available"]:
            lines.append(f"  - {tool_name}: available ({tinfo['path']})")
        else:
            lines.append(f"  - {tool_name}: not found — {tinfo['note']}")

    lines.append("")
    lines.append(f"Core Scanner Ready: {'YES' if deps['ready'] else 'NO (install requirements.txt)'}")
    return "\n".join(lines)
