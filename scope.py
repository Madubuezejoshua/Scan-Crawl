import ipaddress
from datetime import datetime, timezone
from typing import Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple, Union
from urllib.parse import SplitResult, urljoin, urlparse, urlsplit


IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

_CLOUD_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),  # AWS / GCP / Azure / OpenStack IMDS
        ipaddress.ip_address("169.254.170.2"),    # AWS ECS task metadata
        ipaddress.ip_address("100.100.100.200"),  # Alibaba Cloud metadata
        ipaddress.ip_address("192.0.0.192"),      # Oracle Cloud metadata
        ipaddress.ip_address("fd00:ec2::254"),    # AWS IPv6 IMDS
    }
)

_CLOUD_METADATA_HOSTNAMES = frozenset(
    {
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "169.254.169.254",
        "fd00:ec2::254",
    }
)

_DISALLOWED_SPECIAL_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),         # "This network" (RFC 1122; routes to localhost on Linux)
    ipaddress.ip_network("100.64.0.0/10"),     # Shared Address Space / CGNAT (RFC 6598)
    ipaddress.ip_network("192.0.0.0/24"),      # IETF Protocol Assignments (RFC 6890)
    ipaddress.ip_network("192.0.2.0/24"),      # TEST-NET-1 documentation
    ipaddress.ip_network("192.88.99.0/24"),    # Deprecated 6to4 Relay Anycast (RFC 7526)
    ipaddress.ip_network("198.18.0.0/15"),     # Benchmarking (RFC 2544)
    ipaddress.ip_network("198.51.100.0/24"),   # TEST-NET-2 documentation
    ipaddress.ip_network("203.0.113.0/24"),    # TEST-NET-3 documentation
    ipaddress.ip_network("240.0.0.0/4"),       # Reserved for future use / limited broadcast
    ipaddress.ip_network("64:ff9b::/96"),      # NAT64 well-known prefix
    ipaddress.ip_network("64:ff9b:1::/48"),    # NAT64 local-use prefix
    ipaddress.ip_network("100::/64"),          # Discard-only prefix
    ipaddress.ip_network("2001:2::/48"),       # IPv6 Benchmarking (RFC 5180)
    ipaddress.ip_network("2001:10::/28"),      # Deprecated ORCHID (RFC 4843)
    ipaddress.ip_network("2001:20::/28"),      # ORCHIDv2 (RFC 7343)
    ipaddress.ip_network("2001:db8::/32"),     # IPv6 documentation prefix
    ipaddress.ip_network("::ffff:0:0:0/96"),   # IPv4-translated prefix (RFC 2765)
)

_AUTHORIZED_PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),        # RFC 1918
    ipaddress.ip_network("172.16.0.0/12"),     # RFC 1918
    ipaddress.ip_network("192.168.0.0/16"),    # RFC 1918
    ipaddress.ip_network("fc00::/7"),          # RFC 4193 Unique Local Addresses
)


def canonical_ip_text(ip: IPAddress) -> str:
    """
    Format an IP address deterministically across Python 3.10-3.14.
    In particular, Python <=3.12.10 formats IPv4-mapped IPv6 addresses using
    hex groups (::ffff:a00:5) while Python >=3.12.11 uses dotted-quad
    (::ffff:10.0.0.5). Always emit canonical dotted-quad form for ::ffff:0:0/96.
    """
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return f"::ffff:{ip.ipv4_mapped.compressed}"
    return ip.compressed.lower()


def is_cloud_metadata_ip(ip: IPAddress) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped in _CLOUD_METADATA_IPS
    return ip in _CLOUD_METADATA_IPS


def is_cloud_metadata_hostname(hostname: str) -> bool:
    cleaned = (hostname or "").strip().rstrip(".").lower()
    return cleaned in _CLOUD_METADATA_HOSTNAMES or cleaned.endswith(".metadata.google.internal")


def _is_authorized_private_ip(ip: IPAddress) -> bool:
    if is_cloud_metadata_ip(ip):
        return False
    return any(
        ip in network
        for network in _AUTHORIZED_PRIVATE_NETWORKS
        if ip.version == network.version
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
    CONTROLLED_ACTIVE_METHODS = frozenset({"GET", "OPTIONS", "HEAD", "POST", "PUT", "PATCH"})
    DESTRUCTIVE_METHODS = frozenset({"DELETE"})
    MAX_TARGET_ADDRESSES = 16

    def __init__(
        self,
        target_url: str,
        *,
        authorized: bool,
        allow_private: bool = False,
        active: bool = False,
        additional_approved_origins: Sequence[str] = (),
        allow_controlled_write_methods: bool = False,
        allow_destructive_methods: bool = False,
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
        if is_cloud_metadata_hostname(self.approved_hostname):
            raise ScopeViolation(
                f"Target hostname {self.approved_hostname!r} is a blocked cloud metadata endpoint."
            )
        self.approved_origin = (
            parsed.scheme.lower(),
            self.approved_hostname,
            port,
        )
        self.target_port = port
        self.target_is_ip_literal = self._is_ip_literal(self.approved_hostname)
        self.approved_addresses: FrozenSet[str] = frozenset()
        self.additional_origins: Set[Tuple[str, str, int]] = set()
        self.scope_escape_events: List[Dict[str, str]] = []
        self.allow_controlled_write_methods = False
        self.allow_destructive_methods = False

        for extra_origin in additional_approved_origins:
            self.add_approved_origin(extra_origin)

        self.configure(
            allow_private=allow_private,
            active=active,
            allow_controlled_write_methods=allow_controlled_write_methods,
            allow_destructive_methods=allow_destructive_methods,
        )

    def add_approved_origin(self, origin_url: str) -> Tuple[str, str, int]:
        """Explicitly authorize an additional (scheme, hostname, port) origin."""
        if not isinstance(origin_url, str) or has_control_chars(origin_url):
            raise ScopeViolation("Additional origin URL contains invalid control characters.")
        parsed = urlsplit(origin_url)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https") or not parsed.hostname:
            raise ScopeViolation("Additional approved origin must use HTTP or HTTPS.")
        if "\\" in parsed.netloc or has_url_userinfo(parsed):
            raise ScopeViolation("Additional approved origin contains invalid authority.")
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
        if not (1 <= port <= 65535):
            raise ScopeViolation("Additional approved origin port is invalid.")
        norm_host = self.normalize_hostname(parsed.hostname)
        if is_cloud_metadata_hostname(norm_host):
            raise ScopeViolation("Cloud metadata endpoints cannot be added as approved origins.")
        origin_tuple = (scheme, norm_host, port)
        if origin_tuple != self.approved_origin:
            self.additional_origins.add(origin_tuple)
        return origin_tuple

    def all_approved_origins(self) -> FrozenSet[Tuple[str, str, int]]:
        return frozenset({self.approved_origin, *self.additional_origins})

    def record_scope_escape(self, category: str, target: str, reason: str) -> None:
        """Record an attempted scope violation for audit and reporting (#69)."""
        if len(self.scope_escape_events) < 200:
            self.scope_escape_events.append(
                {
                    "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "category": str(category)[:64],
                    "target": str(target)[:240],
                    "reason": str(reason)[:240],
                }
            )

    def create_child_policy(self) -> "ScopePolicy":
        """Create an inherited scope policy for child modules and subprocess checks (#68)."""
        scheme, host, port = self.approved_origin
        host_fmt = f"[{host}]" if (":" in host and not host.startswith("[")) else host
        child = ScopePolicy(
            f"{scheme}://{host_fmt}:{port}",
            authorized=True,
            allow_private=self.allow_private,
            active=self.active,
            allow_controlled_write_methods=self.allow_controlled_write_methods,
            allow_destructive_methods=self.allow_destructive_methods,
        )
        child.additional_origins = set(self.additional_origins)
        child.approved_addresses = self.approved_addresses
        child.scope_escape_events = self.scope_escape_events
        return child

    def configure(
        self,
        *,
        allow_private: bool,
        active: bool,
        allow_controlled_write_methods: Optional[bool] = None,
        allow_destructive_methods: Optional[bool] = None,
    ) -> None:
        self.allow_private = bool(allow_private)
        self.active = bool(active)
        if allow_controlled_write_methods is not None:
            self.allow_controlled_write_methods = bool(allow_controlled_write_methods) and self.active
        elif not self.active:
            self.allow_controlled_write_methods = False
        if allow_destructive_methods is not None:
            self.allow_destructive_methods = bool(allow_destructive_methods) and self.active
        elif not self.active:
            self.allow_destructive_methods = False

        approved_ports = {self.target_port}
        for _scheme, _host, extra_port in self.additional_origins:
            approved_ports.add(extra_port)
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
            return canonical_ip_text(ipaddress.ip_address(cleaned))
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

    def is_subdomain_of_approved(self, candidate_hostname: str) -> bool:
        """Return True if candidate_hostname is an unauthorized subdomain of the approved host (#57)."""
        try:
            norm = self.normalize_hostname(candidate_hostname)
        except ScopeViolation:
            return False
        if self.target_is_ip_literal or norm == self.approved_hostname:
            return False
        return norm.endswith("." + self.approved_hostname)

    def _extract_origin(self, url: str, *, allowed_schemes: Tuple[str, ...] = ("http", "https")) -> Tuple[str, str, int]:
        if not isinstance(url, str) or has_control_chars(url):
            self.record_scope_escape("url_control_chars", str(url), "URL contains control characters")
            raise ScopeViolation("Request URL contains invalid control characters.")
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        if scheme not in allowed_schemes or not parsed.hostname:
            self.record_scope_escape("invalid_scheme", url, f"Disallowed scheme {scheme!r}")
            raise ScopeViolation("Request URL must use HTTP or HTTPS.")
        if "\\" in parsed.netloc:
            self.record_scope_escape("invalid_authority", url, "Backslash in authority")
            raise ScopeViolation("Request URL authority contains invalid characters.")
        if has_url_userinfo(parsed):
            self.record_scope_escape("url_userinfo", url, "Credentials in URL authority")
            raise ScopeViolation("Request URLs must not contain credentials.")
        try:
            parsed_port = parsed.port
            default_port = 443 if scheme in ("https", "wss") else 80
            norm_host = self.normalize_hostname(parsed.hostname)
            if is_cloud_metadata_hostname(norm_host):
                self.record_scope_escape("cloud_metadata", url, "Cloud metadata hostname blocked")
                raise ScopeViolation("Request to cloud metadata endpoint was blocked.")
            origin = (
                scheme,
                norm_host,
                parsed_port if parsed_port is not None else default_port,
            )
        except ValueError as error:
            if isinstance(error, ScopeViolation):
                raise
            self.record_scope_escape("invalid_port", url, "Malformed port in URL")
            raise ScopeViolation("Request URL contains an invalid port.") from error
        return origin

    def validate_url(self, url: str) -> None:
        origin = self._extract_origin(url, allowed_schemes=("http", "https"))
        if origin not in self.all_approved_origins():
            reason = (
                "Unauthorized subdomain blocked by subdomain isolation policy."
                if self.is_subdomain_of_approved(origin[1])
                else "Request outside the approved origin was blocked."
            )
            self.record_scope_escape("cross_origin", url, reason)
            raise ScopeViolation("Request outside the approved origin was blocked.")
        self.validate_port(origin[2])

    def validate_redirect_url(self, redirect_url: str, current_url: Optional[str] = None) -> str:
        """Resolve and validate a redirect target against approved scope (#61)."""
        resolved = urljoin(current_url, redirect_url) if current_url else redirect_url
        try:
            self.validate_url(resolved)
        except ScopeViolation:
            self.record_scope_escape("redirect_escape", str(resolved), "Out-of-scope redirect blocked")
            raise
        return resolved

    def validate_api_endpoint(self, api_url: str, base_url: Optional[str] = None) -> str:
        """Resolve and enforce target scope on a discovered API endpoint (#60)."""
        resolved = urljoin(base_url, api_url) if base_url else api_url
        try:
            self.validate_url(resolved)
        except ScopeViolation:
            self.record_scope_escape("api_scope_escape", str(resolved), "Out-of-scope API endpoint blocked")
            raise
        return resolved

    def validate_form_action(self, action_url: str, page_url: str) -> str:
        """Resolve and validate a form submission destination (#64)."""
        resolved = urljoin(page_url, action_url) if action_url else page_url
        try:
            self.validate_url(resolved)
        except ScopeViolation:
            self.record_scope_escape("form_action_escape", str(resolved), "Out-of-scope form action blocked")
            raise
        return resolved

    def validate_iframe_url(self, iframe_url: str, page_url: Optional[str] = None) -> str:
        """Validate an iframe URL and block third-party iframe assessment (#66)."""
        resolved = urljoin(page_url, iframe_url) if page_url else iframe_url
        try:
            self.validate_url(resolved)
        except ScopeViolation:
            self.record_scope_escape("iframe_escape", str(resolved), "Third-party iframe blocked")
            raise
        return resolved

    def validate_external_resource(self, resource_url: str, page_url: Optional[str] = None) -> str:
        """Ensure subresources (scripts, stylesheets, images, fonts) belong to approved scope before active fetch (#59)."""
        resolved = urljoin(page_url, resource_url) if page_url else resource_url
        try:
            self.validate_url(resolved)
        except ScopeViolation:
            self.record_scope_escape("external_resource_escape", str(resolved), "Third-party resource fetch blocked")
            raise
        return resolved

    def validate_browser_request(self, request_url: str, *, is_navigation: bool = False) -> None:
        """Validate Playwright browser navigation (#62) or network requests (#63, #65)."""
        lowered = (request_url or "").strip().lower()
        if lowered.startswith(("ws://", "wss://")):
            self.validate_websocket_url(request_url)
            return
        try:
            self.validate_url(request_url)
        except ScopeViolation:
            escape_type = "browser_navigation_escape" if is_navigation else "browser_request_escape"
            self.record_scope_escape(escape_type, str(request_url), "Unauthorized browser traffic blocked")
            raise

    def validate_websocket_url(self, ws_url: str) -> None:
        """Restrict WebSocket connections to explicitly authorized endpoints (#65)."""
        if not isinstance(ws_url, str) or has_control_chars(ws_url):
            self.record_scope_escape("websocket_control_chars", str(ws_url), "Invalid WebSocket URL")
            raise ScopeViolation("WebSocket URL contains invalid control characters.")
        parsed = urlsplit(ws_url)
        scheme = parsed.scheme.lower()
        if scheme not in ("ws", "wss") or not parsed.hostname:
            self.record_scope_escape("websocket_scheme", ws_url, "WebSocket must use ws:// or wss://")
            raise ScopeViolation("WebSocket URL must use ws:// or wss://.")
        if "\\" in parsed.netloc or has_url_userinfo(parsed):
            self.record_scope_escape("websocket_authority", ws_url, "Invalid WebSocket authority")
            raise ScopeViolation("WebSocket URL contains invalid authority or credentials.")
        mapped_http_scheme = "https" if scheme == "wss" else "http"
        port = parsed.port if parsed.port is not None else (443 if scheme == "wss" else 80)
        norm_host = self.normalize_hostname(parsed.hostname)
        if (mapped_http_scheme, norm_host, port) not in self.all_approved_origins():
            self.record_scope_escape("websocket_escape", ws_url, "Out-of-scope WebSocket endpoint blocked")
            raise ScopeViolation("WebSocket connection outside the approved origin was blocked.")
        self.validate_port(port)

    def validate_method(self, method: str) -> None:
        if not isinstance(method, str):
            raise ScopeViolation(
                f"HTTP method {method!r} is outside the read-only assessment policy."
            )
        upper = method.upper()
        if upper in self.HTTP_METHODS:
            return
        if self.allow_controlled_write_methods and upper in self.CONTROLLED_ACTIVE_METHODS:
            return
        if self.allow_destructive_methods and upper in self.DESTRUCTIVE_METHODS:
            return
        self.record_scope_escape("http_method_blocked", upper, f"Disallowed HTTP method {upper}")
        raise ScopeViolation(
            f"HTTP method {method!r} is outside the read-only assessment policy."
        )

    def validate_port(self, port: int) -> None:
        if isinstance(port, bool) or not isinstance(port, int) or port not in self.approved_ports:
            self.record_scope_escape("port_blocked", str(port), f"Disallowed TCP port {port}")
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
            self.record_scope_escape(
                "dns_rebinding",
                ",".join(sorted(current)),
                "DNS answer changed outside approved address set",
            )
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
        if isinstance(ip, ipaddress.IPv6Address):
            if ip.sixtofour is not None or ip.teredo is not None:
                self.record_scope_escape("ipv6_transition", original, "Blocked 6to4/Teredo address")
                raise ScopeViolation(
                    f"Target resolves to a blocked IPv6 transition address: {original}"
                )
            # Unwrap IPv4-mapped IPv6 addresses BEFORE checking is_reserved/is_private,
            # because Python <=3.11.9 marks ::ffff:0:0/96 as reserved/private regardless
            # of the embedded IPv4 address (CVE-2024-4032 / bpo behavior).
            if ip.ipv4_mapped is not None:
                self._validate_single_ip(ip.ipv4_mapped, original)
                return

        if is_cloud_metadata_ip(ip):
            self.record_scope_escape("cloud_metadata_ip", original, "Blocked cloud metadata IP")
            raise ScopeViolation(
                f"Target resolves to a non-routable address: {original}"
            )

        if (
            ip.is_multicast
            or ip.is_unspecified
            or ip.is_reserved
            or ip.is_loopback
            or ip.is_link_local
            or getattr(ip, "is_site_local", False)
            or any(
                ip in network
                for network in _DISALLOWED_SPECIAL_NETWORKS
                if ip.version == network.version
            )
        ):
            self.record_scope_escape("non_routable_ip", original, "Blocked special/loopback/link-local IP")
            raise ScopeViolation(
                f"Target resolves to a non-routable address: {original}"
            )

        if _is_authorized_private_ip(ip):
            if not self.allow_private:
                self.record_scope_escape("private_ip_blocked", original, "Private RFC1918/ULA IP blocked")
                raise ScopeViolation(
                    f"Target resolves to a non-public address ({original}); "
                    "use allow_private=True only for an authorized internal assessment."
                )
            return

        if not ip.is_global:
            self.record_scope_escape("non_global_ip", original, "Non-global IP blocked")
            raise ScopeViolation(
                f"Target resolves to a non-routable address: {original}"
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
                value = canonical_ip_text(ipaddress.ip_address(value))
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

