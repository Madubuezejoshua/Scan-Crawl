"""Network-level containment and active-testing safety controls (Part B, Sections 10 & 11).

Implements capabilities #70-#90:
- Private-network, loopback, cloud metadata, and special-address filtering
- DNS rebinding protection, DNS pinning consistency, IPv4/IPv6 parity
- Connection destination verification and OS/network egress policy inspection
- Explicit active-mode approval and per-module permissions
- Safe HTTP operation policy and destructive-operation protection
- Synthetic test-data isolation, request-rate and concurrency controls
- Per-target request budgets and per-module time budgets
- Global scan cancellation, emergency stop, and external-tool argument validation
"""

from dataclasses import dataclass, field
import ipaddress
import os
import re
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Set, Tuple
from urllib.parse import urlsplit

from scope import (
    ScopePolicy,
    ScopeViolation,
    canonical_ip_text,
    has_control_chars,
    is_cloud_metadata_hostname,
    is_cloud_metadata_ip,
)

ALL_ACTIVE_MODULES: FrozenSet[str] = frozenset(
    {
        "port_scan",
        "sqlmap",
        "directory_paths",
        "auth_testing",
        "mfa_testing",
        "browser_automation",
        "dynamic_js",
        "form_testing",
        "api_testing",
        "business_logic",
        "credential_validation",
    }
)

_DESTRUCTIVE_PATH_KEYWORDS = (
    "/delete",
    "/remove",
    "/destroy",
    "/drop",
    "/purge",
    "/wipe",
    "/terminate",
    "/cancel-account",
    "/close-account",
    "/deactivate",
    "/checkout",
    "/payment",
    "/pay",
    "/charge",
    "/billing",
    "/purchase",
    "/order/submit",
    "/transfer",
    "/wire",
    "/withdraw",
    "/refund",
)

_DESTRUCTIVE_FIELD_RE = re.compile(
    r"(?:delete|destroy|drop|purge|wipe|terminate|credit[_-]?card|card[_-]?number|cvv|cvc|iban|routing[_-]?number|wire[_-]?transfer|bank[_-]?account)",
    re.IGNORECASE,
)

_SYNTHETIC_TEST_MARKER_PREFIX = "scancrawl-test-"


class ActivePermissionError(ScopeViolation):
    """Raised when an active module or operation runs without explicit approval."""


class DestructiveOperationBlocked(ScopeViolation):
    """Raised when a destructive or financial operation is blocked by safety policy."""


class ScanCancelledError(RuntimeError):
    """Raised when a scan is cancelled globally or via emergency stop."""


class ModuleTimeBudgetExceeded(TimeoutError):
    """Raised when an assessment module exceeds its allocated time budget."""


@dataclass
class EgressPolicyStatus:
    """Summary of operating-system and runtime network egress restrictions (#78)."""

    trust_env_disabled: bool
    proxies_blocked: bool
    pinned_ip_enforced: bool
    os_sandbox_detected: bool
    allowed_destinations: Tuple[str, ...]
    allowed_ports: Tuple[int, ...]
    notes: Tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "trust_env_disabled": self.trust_env_disabled,
            "proxies_blocked": self.proxies_blocked,
            "pinned_ip_enforced": self.pinned_ip_enforced,
            "os_sandbox_detected": self.os_sandbox_detected,
            "allowed_destinations": list(self.allowed_destinations),
            "allowed_ports": list(self.allowed_ports),
            "notes": list(self.notes),
        }


class NetworkContainmentPolicy:
    """Enforces network-level destination, pinning, IPv4/IPv6, and egress controls (#70-#78)."""

    def __init__(self, scope_policy: ScopePolicy) -> None:
        self.scope_policy = scope_policy
        self.verified_connections: List[Dict[str, Any]] = []

    def verify_address_family_consistency(self, address: str) -> str:
        """Apply identical scope and special-address rules to IPv4 and IPv6 (#70-#73, #76)."""
        try:
            ip_obj = ipaddress.ip_address(str(address).strip())
        except ValueError as err:
            raise ScopeViolation(f"Invalid destination IP address: {address}") from err

        if is_cloud_metadata_ip(ip_obj):
            self.scope_policy.record_scope_escape("cloud_metadata_ip", str(address), "Cloud metadata IP blocked")
            raise ScopeViolation(f"Cloud metadata destination is blocked: {address}")

        # Delegate to ScopePolicy._validate_single_ip which unwraps IPv4-mapped IPv6
        # and enforces loopback, link-local, RFC1918/ULA, CGNAT, NAT64, 6to4, Teredo, etc.
        self.scope_policy._validate_single_ip(ip_obj, str(address))
        return canonical_ip_text(ip_obj)

    def verify_connection_destination(
        self,
        *,
        url: str,
        pinned_ip: Optional[str],
        port: int,
        current_dns_addresses: Optional[Iterable[str]] = None,
    ) -> str:
        """
        Verify that an outbound connection's URL, DNS resolution, pinned IP, and TCP port
        all match the approved network policy (#74, #75, #77).
        """
        self.scope_policy.validate_url(url)
        self.scope_policy.validate_port(port)

        parsed = urlsplit(url)
        if parsed.hostname and is_cloud_metadata_hostname(parsed.hostname):
            raise ScopeViolation("Connection to cloud metadata hostname is blocked.")

        if current_dns_addresses is not None:
            approved_now = self.scope_policy.validate_dns_answers(current_dns_addresses)
        else:
            approved_now = self.scope_policy.approved_addresses

        if not pinned_ip:
            raise ScopeViolation("DNS pinning consistency check failed: no pinned IP configured.")

        canonical_pinned = self.verify_address_family_consistency(pinned_ip)
        if approved_now and canonical_pinned not in approved_now:
            self.scope_policy.record_scope_escape(
                "pinning_mismatch",
                f"{canonical_pinned}:{port}",
                "Pinned IP is not in approved DNS address set",
            )
            raise ScopeViolation(
                f"Pinned destination {canonical_pinned} is outside the approved address set."
            )

        if len(self.verified_connections) < 250:
            self.verified_connections.append(
                {
                    "url": url,
                    "pinned_ip": canonical_pinned,
                    "port": port,
                }
            )
        return canonical_pinned

    def inspect_egress_restrictions(self, *, pinned_address: Optional[str] = None) -> EgressPolicyStatus:
        """Inspect and report runtime and OS-level egress restrictions (#78)."""
        os_sandbox = bool(
            os.environ.get("SCANCRAWL_EGRESS_SANDBOX")
            or os.path.exists("/.dockerenv")
            or os.environ.get("CONTAINER")
        )
        notes = [
            "HTTP session disables environment proxy inheritance (trust_env=False).",
            "PinnedAddressAdapter binds sockets directly to validated destination IPs.",
            "Cloud metadata (169.254.169.254 / fd00:ec2::254) and loopback are blocked.",
        ]
        if os_sandbox:
            notes.append("Container or OS egress sandbox markers detected.")
        return EgressPolicyStatus(
            trust_env_disabled=True,
            proxies_blocked=True,
            pinned_ip_enforced=bool(pinned_address or self.scope_policy.approved_addresses),
            os_sandbox_detected=os_sandbox,
            allowed_destinations=tuple(sorted(self.scope_policy.approved_addresses)),
            allowed_ports=tuple(sorted(self.scope_policy.approved_ports)),
            notes=tuple(notes),
        )


class RateLimiter:
    """Thread-safe request-rate and concurrency controller (#84)."""

    def __init__(
        self,
        *,
        requests_per_second: float = 20.0,
        max_concurrency: int = 2,
    ) -> None:
        if requests_per_second <= 0:
            raise ValueError("requests_per_second must be positive.")
        if max_concurrency < 1:
            raise ValueError("max_concurrency must be at least 1.")
        self.requests_per_second = float(requests_per_second)
        self.min_interval = 1.0 / self.requests_per_second
        self.max_concurrency = int(max_concurrency)
        self._lock = threading.Lock()
        self._semaphore = threading.BoundedSemaphore(self.max_concurrency)
        self._last_request_monotonic: float = 0.0
        self.throttled_count: int = 0

    def acquire(self) -> None:
        self._semaphore.acquire()
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_request_monotonic
            if self._last_request_monotonic > 0 and elapsed < self.min_interval:
                wait_seconds = self.min_interval - elapsed
                self.throttled_count += 1
                time.sleep(min(wait_seconds, 2.0))
            self._last_request_monotonic = time.monotonic()

    def release(self) -> None:
        try:
            self._semaphore.release()
        except ValueError:
            pass

    def __enter__(self) -> "RateLimiter":
        self.acquire()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.release()


class ModuleTimeBudget:
    """Enforces a strict execution time limit for an individual assessment module (#86)."""

    def __init__(self, module_name: str, max_seconds: float) -> None:
        if max_seconds <= 0:
            raise ValueError("Module time budget must be positive.")
        self.module_name = module_name
        self.max_seconds = float(max_seconds)
        self.started_at = time.monotonic()
        self.deadline = self.started_at + self.max_seconds

    def remaining(self) -> float:
        rem = self.deadline - time.monotonic()
        if rem <= 0:
            raise ModuleTimeBudgetExceeded(
                f"Module '{self.module_name}' exceeded its {self.max_seconds:.1f}s time budget."
            )
        return rem

    def check(self) -> None:
        self.remaining()


class CancellationToken:
    """Coordinates global scan cancellation (#87) and emergency process termination (#88)."""

    def __init__(self) -> None:
        self._cancelled = threading.Event()
        self._emergency = threading.Event()
        self.reason: Optional[str] = None
        self._lock = threading.Lock()
        self._active_processes: Set[subprocess.Popen] = set()
        self._cleanup_callbacks: List[Callable[[], None]] = []

    def register_process(self, proc: subprocess.Popen) -> None:
        with self._lock:
            self._active_processes.add(proc)

    def unregister_process(self, proc: subprocess.Popen) -> None:
        with self._lock:
            self._active_processes.discard(proc)

    def register_cleanup(self, callback: Callable[[], None]) -> None:
        with self._lock:
            self._cleanup_callbacks.append(callback)

    def cancel(self, reason: str = "Scan cancelled by operator.") -> None:
        self.reason = reason
        self._cancelled.set()

    def trigger_emergency_stop(self, reason: str = "Emergency stop triggered.") -> int:
        """Immediately cancel all work and terminate all registered child processes (#88)."""
        self.reason = reason
        self._cancelled.set()
        self._emergency.set()
        terminated = 0
        with self._lock:
            procs = list(self._active_processes)
            callbacks = list(self._cleanup_callbacks)
        for proc in procs:
            try:
                if proc.poll() is None:
                    proc.kill()
                    terminated += 1
            except OSError:
                pass
        for cb in callbacks:
            try:
                cb()
            except Exception:
                pass
        return terminated

    @property
    def is_cancelled(self) -> bool:
        return self._cancelled.is_set()

    @property
    def is_emergency_stopped(self) -> bool:
        return self._emergency.is_set()

    def check(self) -> None:
        if self._cancelled.is_set():
            raise ScanCancelledError(self.reason or "Scan cancelled.")


@dataclass
class ActiveSafetyController:
    """
    Centralizes active-testing approvals, per-module permissions, safe HTTP operation rules,
    destructive-operation blocking, synthetic test-data isolation, request budgets,
    module time budgets, and external tool validation (#79-#90).
    """

    scope_policy: ScopePolicy
    active_approved: bool = False
    enabled_modules: Set[str] = field(default_factory=set)
    allow_destructive_operations: bool = False
    per_target_max_requests: int = 40
    default_module_budget_seconds: float = 60.0
    module_time_limits: Dict[str, float] = field(default_factory=dict)
    rate_limiter: RateLimiter = field(default_factory=RateLimiter)
    cancellation: CancellationToken = field(default_factory=CancellationToken)
    target_request_counts: Dict[str, int] = field(default_factory=dict)
    blocked_operations: List[Dict[str, str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        invalid = set(self.enabled_modules) - ALL_ACTIVE_MODULES
        if invalid:
            raise ValueError(f"Unsupported active module name(s): {', '.join(sorted(invalid))}")
        if self.active_approved and not self.enabled_modules:
            # Default legacy active modules when --active is set without specific subset
            self.enabled_modules = {"port_scan", "sqlmap", "directory_paths"}

    def enable_module(self, module_name: str) -> None:
        if module_name not in ALL_ACTIVE_MODULES:
            raise ValueError(f"Unknown active module: {module_name!r}")
        if not self.active_approved:
            raise ActivePermissionError(
                f"Cannot enable active module '{module_name}' without explicit active-mode approval (--active)."
            )
        self.enabled_modules.add(module_name)

    def disable_module(self, module_name: str) -> None:
        self.enabled_modules.discard(module_name)

    def is_module_permitted(self, module_name: str) -> bool:
        return bool(self.active_approved and module_name in self.enabled_modules)

    def require_module_permission(self, module_name: str) -> None:
        self.cancellation.check()
        if not self.active_approved:
            raise ActivePermissionError(
                f"Active module '{module_name}' requires explicit active-mode approval."
            )
        if module_name not in self.enabled_modules:
            raise ActivePermissionError(
                f"Active module '{module_name}' is not enabled in per-module permissions."
            )

    def create_module_timer(self, module_name: str) -> ModuleTimeBudget:
        limit = self.module_time_limits.get(module_name, self.default_module_budget_seconds)
        return ModuleTimeBudget(module_name, limit)

    def is_destructive_or_financial(
        self,
        url: str,
        *,
        method: str = "GET",
        field_names: Sequence[str] = (),
    ) -> Tuple[bool, str]:
        """Identify deletion, financial, payment, or irreversible operations (#82)."""
        upper_method = (method or "GET").upper()
        if upper_method == "DELETE":
            return True, "HTTP DELETE method is classified as destructive"
        parsed = urlsplit(url)
        lower_path = (parsed.path or "/").lower()
        for keyword in _DESTRUCTIVE_PATH_KEYWORDS:
            if keyword in lower_path:
                return True, f"Path matches destructive/financial keyword '{keyword}'"
        for field_name in field_names:
            if _DESTRUCTIVE_FIELD_RE.search(str(field_name or "")):
                return True, f"Field '{field_name}' matches destructive/financial pattern"
        return False, ""

    def validate_safe_http_operation(
        self,
        method: str,
        url: str,
        *,
        module_name: Optional[str] = None,
        field_names: Sequence[str] = (),
        has_body: bool = False,
    ) -> None:
        """Enforce safe HTTP operation policy (#81) and destructive-operation protection (#82)."""
        self.cancellation.check()
        self.scope_policy.validate_url(url)
        upper_method = (method or "GET").upper()

        is_destructive, reason = self.is_destructive_or_financial(
            url,
            method=upper_method,
            field_names=field_names,
        )
        if is_destructive and not self.allow_destructive_operations:
            self.blocked_operations.append(
                {"method": upper_method, "url": url, "reason": reason}
            )
            raise DestructiveOperationBlocked(
                f"Blocked potentially destructive or financial operation ({upper_method} {url}): {reason}"
            )

        if upper_method not in ScopePolicy.HTTP_METHODS or has_body:
            if not self.active_approved:
                raise ActivePermissionError(
                    f"State-changing HTTP operation ({upper_method}) requires explicit active-mode approval."
                )
            if module_name and not self.is_module_permitted(module_name):
                raise ActivePermissionError(
                    f"Module '{module_name}' is not permitted to send {upper_method} requests."
                )

    def consume_target_budget(self, target_origin: Optional[str] = None, count: int = 1) -> int:
        """Enforce per-target request budgets (#85)."""
        self.cancellation.check()
        key = target_origin or f"{self.scope_policy.approved_origin[0]}://{self.scope_policy.approved_origin[1]}:{self.scope_policy.approved_origin[2]}"
        used = self.target_request_counts.get(key, 0)
        if used + count > self.per_target_max_requests:
            raise ScopeViolation(
                f"Per-target request budget ({self.per_target_max_requests}) exceeded for {key}."
            )
        self.target_request_counts[key] = used + count
        return self.target_request_counts[key]

    @staticmethod
    def build_synthetic_test_data(field_name: str, field_type: str = "text", run_tag: str = "001") -> str:
        """Generate isolated, benign synthetic test values clearly marked as test data (#83)."""
        clean_tag = re.sub(r"[^A-Za-z0-9]", "", run_tag)[:12] or "001"
        lower_name = (field_name or "").lower()
        lower_type = (field_type or "text").lower()
        if lower_type == "email" or "email" in lower_name:
            return f"{_SYNTHETIC_TEST_MARKER_PREFIX}{clean_tag}@example.invalid"
        if lower_type in ("number", "range") or any(k in lower_name for k in ("qty", "count", "age", "num")):
            return "1"
        if lower_type == "url" or "url" in lower_name or "website" in lower_name:
            return "https://example.invalid/scancrawl-test"
        if lower_type == "tel" or "phone" in lower_name:
            return "+15550100"
        return f"{_SYNTHETIC_TEST_MARKER_PREFIX}{clean_tag}"

    @staticmethod
    def is_synthetic_test_value(value: str) -> bool:
        return _SYNTHETIC_TEST_MARKER_PREFIX in str(value or "").lower()

    def validate_external_tool_invocation(
        self,
        tool_name: str,
        args: Sequence[str],
    ) -> Tuple[str, ...]:
        """
        Validate external tool arguments and targets against the approved scope policy
        before execution (#89, #90).
        """
        self.cancellation.check()
        lower_tool = (tool_name or "").strip().lower()
        base_tool = os.path.basename(lower_tool)
        if base_tool.endswith((".exe", ".cmd", ".bat", ".py")):
            base_tool = os.path.splitext(base_tool)[0]

        if base_tool == "dirb":
            raise ActivePermissionError(
                "External tool 'dirb' is prohibited by containment policy because redirect traffic cannot be pinned."
            )

        if base_tool == "nmap":
            self.require_module_permission("port_scan")
        elif base_tool == "sqlmap":
            self.require_module_permission("sqlmap")
        else:
            raise ActivePermissionError(f"External tool {tool_name!r} is not on the approved tool allowlist.")

        validated_args: List[str] = []
        for arg in args:
            if not isinstance(arg, str) or has_control_chars(arg):
                raise ScopeViolation(f"External tool argument contains control characters: {arg!r}")
            validated_args.append(arg)

        if base_tool == "nmap":
            if "-n" not in validated_args:
                raise ScopeViolation("Nmap invocation must include '-n' to prevent unapproved DNS resolution.")
            forbidden_nmap_flags = {"-iL", "-iR", "--script", "-sC", "-A", "-oN", "-oX", "-oG", "-oA"}
            for flag in validated_args:
                if flag in forbidden_nmap_flags or flag.startswith("--script="):
                    raise ScopeViolation(f"Disallowed Nmap argument {flag!r} blocked by tool permission policy.")
            # Verify every target host argument is in approved_addresses
            approved_ips = self.scope_policy.approved_addresses
            if not approved_ips:
                raise ScopeViolation("Nmap cannot run before destination IP addresses are approved.")
            skip_next = False
            for idx, token in enumerate(validated_args):
                if skip_next:
                    skip_next = False
                    continue
                if token == "-p":
                    skip_next = True
                    if idx + 1 >= len(validated_args):
                        raise ScopeViolation("Nmap '-p' flag is missing port list.")
                    for p_str in validated_args[idx + 1].split(","):
                        if not p_str.isdigit():
                            raise ScopeViolation(f"Invalid Nmap port token: {p_str!r}")
                        self.scope_policy.validate_port(int(p_str))
                    continue
                if token.startswith("-"):
                    continue
                if token not in approved_ips:
                    raise ScopeViolation(
                        f"Nmap target {token!r} is outside the approved destination IP set."
                    )

        elif base_tool == "sqlmap":
            if not self.scope_policy.target_is_ip_literal:
                raise ScopeViolation(
                    "SQLMap is restricted to IP-literal targets so external traffic stays within approved address scope."
                )
            if "--ignore-redirects" not in validated_args:
                raise ScopeViolation("SQLMap invocation must include '--ignore-redirects' to prevent scope escape.")
            if "--batch" not in validated_args:
                raise ScopeViolation("SQLMap invocation must run non-interactively with '--batch'.")
            forbidden_sqlmap_Prefixes = ("--os-shell", "--os-pwn", "--os-cmd", "--sql-shell", "--file-write", "--file-read", "-r")
            for token in validated_args:
                if any(token == pref or token.startswith(pref + "=") for pref in forbidden_sqlmap_Prefixes):
                    raise ScopeViolation(f"Disallowed SQLMap flag {token!r} blocked by tool permission policy.")
            if "-u" in validated_args:
                u_idx = validated_args.index("-u")
                if u_idx + 1 >= len(validated_args):
                    raise ScopeViolation("SQLMap '-u' flag is missing target URL.")
                self.scope_policy.validate_url(validated_args[u_idx + 1])
            else:
                raise ScopeViolation("SQLMap invocation must specify an explicit in-scope '-u' target URL.")

        return tuple(validated_args)
