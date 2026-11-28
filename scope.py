import ipaddress
from typing import FrozenSet, Iterable, Set, Union
from urllib.parse import SplitResult, urlparse, urlsplit


IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

_DISALLOWED_SPECIAL_NETWORKS = (
    ipaddress.ip_network("100.64.0.0/10"),     # Shared Address Space / CGNAT
    ipaddress.ip_network("192.0.2.0/24"),      # TEST-NET-1 documentation
    ipaddress.ip_network("198.18.0.0/15"),     # Benchmarking
    ipaddress.ip_network("198.51.100.0/24"),   # TEST-NET-2 documentation
    ipaddress.ip_network("203.0.113.0/24"),    # TEST-NET-3 documentation
    ipaddress.ip_network("64:ff9b::/96"),      # NAT64 well-known prefix
    ipaddress.ip_network("64:ff9b:1::/48"),    # NAT64 local-use prefix
    ipaddress.ip_network("100::/64"),          # Discard-only prefix
    ipaddress.ip_network("2001:db8::/32"),     # IPv6 documentation prefix
)


class ScopeViolation(ValueError):
    """Raised when an operation attempts to exceed the authorized target scope."""


def has_control_chars(value: str) -> bool:
    """Return True if value contains ASCII control characters (including CR/LF/NUL/TAB)."""
    return any(ord(char) < 32 or ord(char) == 127 for char in value)


def has_url_userinfo(parsed: Union[SplitResult, object]) -> bool:
    """Return True if a parsed URL contains embedded credentials or an @ authority."""
    username = getattr(parsed, "username", None)
    password = getattr(parsed, "password", None)
    netloc = getattr(parsed, "netloc", "") or ""
    return username is not None or password is not None or "@" in netloc


class ScopePolicy:
    """Enforces explicit authorization, single-origin bounds, and safe IP resolution."""

    NMAP_PORTS = (80, 443, 8080, 8000, 3000, 5000)
    SOCKET_PORTS = (80, 443, 8080, 8000, 3000, 5000, 22, 3306)
    HTTP_METHODS = frozenset({"GET", "OPTIONS"})
    MAX_TARGET_ADDRESSES = 16

    def __init__(
        self,
        target_url: str,
        *,
        authorized: bool,
        allow_private: bool = False,
        active: bool = False,
    ) -> None:
        if not authorized:
            raise ScopeViolation("Explicit authorization is required.")
        if not isinstance(target_url, str) or has_control_chars(target_url):
            raise ScopeViolation("Target URL contains invalid control characters.")

        parsed = urlparse(target_url)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
            raise ScopeViolation("A valid HTTP or HTTPS target URL is required.")
        if "\\" in parsed.netloc:
            raise ScopeViolation("Target URL authority contains invalid characters.")
        if has_url_userinfo(parsed):
            raise ScopeViolation("Target URLs must not contain credentials.")

        try:
            parsed_port = parsed.port
            port = (
                parsed_port
                if parsed_port is not None
                else (443 if parsed.scheme.lower() == "https" else 80)
            )
        except ValueError as error:
            raise ScopeViolation("Target URL contains an invalid port.") from error
        if not 1 <= port <= 65535:
            raise ScopeViolation("Target port must be between 1 and 65535.")

        self.approved_hostname = self.normalize_hostname(parsed.hostname)
        self.approved_origin = (
            parsed.scheme.lower(),
            self.approved_hostname,
            port,
        )
        self.target_port = port
        self.target_is_ip_literal = self._is_ip_literal(self.approved_hostname)
        self.approved_addresses: FrozenSet[str] = frozenset()
        self.configure(allow_private=allow_private, active=active)

    def configure(self, *, allow_private: bool, active: bool) -> None:
        self.allow_private = bool(allow_private)
        self.active = bool(active)
        approved_ports = {self.target_port}
        if self.active:
            approved_ports.update(self.NMAP_PORTS)
            approved_ports.update(self.SOCKET_PORTS)
        self.approved_ports = frozenset(approved_ports)
        self.nmap_ports = (
            tuple(sorted(set(self.NMAP_PORTS + (self.target_port,))))
            if self.active
            else ()
        )
        self.socket_ports = (
            tuple(sorted(set(self.SOCKET_PORTS + (self.target_port,))))
            if self.active
            else ()
        )

    @staticmethod
    def normalize_hostname(hostname: str) -> str:
        cleaned = (hostname or "").strip()
        if not cleaned or has_control_chars(cleaned):
            raise ScopeViolation("Hostname must be non-empty without control characters.")
        if "%" in cleaned or "\\" in cleaned:
            raise ScopeViolation(f"Invalid target hostname: {hostname!r}")
        try:
            return ipaddress.ip_address(cleaned).compressed.lower()
        except ValueError:
            trimmed = cleaned.rstrip(".")
            if not trimmed:
                raise ScopeViolation("Hostname must not be empty.")
            try:
                return trimmed.encode("idna").decode("ascii").lower()
            except UnicodeError as error:
                raise ScopeViolation(f"Invalid target hostname: {hostname!r}") from error

    @staticmethod
    def _is_ip_literal(hostname: str) -> bool:
        try:
            ipaddress.ip_address(hostname)
            return True
        except ValueError:
            return False

    def validate_url(self, url: str) -> None:
        if not isinstance(url, str) or has_control_chars(url):
            raise ScopeViolation("Request URL contains invalid control characters.")
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https") or not parsed.hostname:
            raise ScopeViolation("Request URL must use HTTP or HTTPS.")
        if "\\" in parsed.netloc:
            raise ScopeViolation("Request URL authority contains invalid characters.")
        if has_url_userinfo(parsed):
            raise ScopeViolation("Request URLs must not contain credentials.")
        try:
            parsed_port = parsed.port
            origin = (
                scheme,
                self.normalize_hostname(parsed.hostname),
                parsed_port
                if parsed_port is not None
                else (443 if scheme == "https" else 80),
            )
        except ValueError as error:
            if isinstance(error, ScopeViolation):
                raise
            raise ScopeViolation("Request URL contains an invalid port.") from error
        if origin != self.approved_origin:
            raise ScopeViolation("Request outside the approved origin was blocked.")
        self.validate_port(origin[2])

    def validate_method(self, method: str) -> None:
        if not isinstance(method, str) or method.upper() not in self.HTTP_METHODS:
            raise ScopeViolation(
                f"HTTP method {method!r} is outside the read-only assessment policy."
            )

    def validate_port(self, port: int) -> None:
        if isinstance(port, bool) or not isinstance(port, int) or port not in self.approved_ports:
            raise ScopeViolation(f"Port {port} is outside the approved port set.")

    def approve_initial_addresses(self, addresses: Iterable[str]) -> FrozenSet[str]:
        if self.approved_addresses:
            raise ScopeViolation("Initial destination addresses were already approved.")
        validated = self._validate_addresses(addresses)
        self.approved_addresses = frozenset(validated)
        return self.approved_addresses

    def validate_dns_answers(self, addresses: Iterable[str]) -> FrozenSet[str]:
        current = self._coerce_addresses(addresses)
        if not self.approved_addresses:
            raise ScopeViolation("Initial destination addresses have not been approved.")
        if not current.issubset(self.approved_addresses):
            raise ScopeViolation(
                "Target DNS answers changed during the scan; stopping to avoid leaving "
                "the originally validated address scope."
            )
        self._validate_addresses(current)
        return frozenset(current)

    def choose_approved_address(self, addresses: Iterable[str]) -> str:
        current = self.validate_dns_answers(addresses)
        return sorted(current)[0]

    def _validate_single_ip(self, ip: IPAddress, original: str) -> None:
        if (
            ip.is_multicast
            or ip.is_unspecified
            or ip.is_reserved
            or ip.is_loopback
            or ip.is_link_local
            or getattr(ip, "is_site_local", False)
            or any(ip in network for network in _DISALLOWED_SPECIAL_NETWORKS if ip.version == network.version)
        ):
            raise ScopeViolation(
                f"Target resolves to a non-routable address: {original}"
            )

        if isinstance(ip, ipaddress.IPv6Address):
            if ip.sixtofour is not None or ip.teredo is not None:
                raise ScopeViolation(
                    f"Target resolves to a blocked IPv6 transition address: {original}"
                )
            if ip.ipv4_mapped is not None:
                self._validate_single_ip(ip.ipv4_mapped, original)
                return

        if not ip.is_global and not (self.allow_private and ip.is_private):
            raise ScopeViolation(
                f"Target resolves to a non-public address ({original}); "
                "use allow_private=True only for an authorized internal assessment."
            )

    def _validate_addresses(self, addresses: Iterable[str]) -> Set[str]:
        normalized = self._coerce_addresses(addresses)
        for address in normalized:
            try:
                ip = ipaddress.ip_address(address)
            except ValueError as error:
                raise ScopeViolation(f"Invalid destination IP address: {address}") from error
            self._validate_single_ip(ip, address)
        return normalized

    def _coerce_addresses(self, addresses: Iterable[str]) -> Set[str]:
        normalized: Set[str] = set()
        for address in addresses:
            value = str(address).strip()
            try:
                value = ipaddress.ip_address(value).compressed
            except ValueError:
                pass
            normalized.add(value)
        if not normalized:
            raise ScopeViolation("Target did not resolve to an IP address.")
        if len(normalized) > self.MAX_TARGET_ADDRESSES:
            raise ScopeViolation(
                f"Target resolved to more than {self.MAX_TARGET_ADDRESSES} addresses."
            )
        return normalized
