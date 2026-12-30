"""Blocked address ranges, IPv6 embedded-IPv4 unwrapping, metadata/platform blocks,
and Admin-approved per-project lab target validation (SPEC.md Section 5.3)."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Sequence

from egress_guard.canonicalize import canonicalize_host
from egress_guard.errors import BlockedAddressError, InvalidUrlError

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

MAX_LAB_TARGET_DAYS = 90
MAX_LAB_PORTS = 16
MAX_LAB_IPV4_PREFIX = 24
MAX_LAB_IPV6_PREFIX = 112

# NEVER overridable by Admin Lab Target allowlist.
NEVER_METADATA_CIDRS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("169.254.170.2/32"),
    ipaddress.ip_network("169.254.169.253/32"),
    ipaddress.ip_network("169.254.169.123/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("168.63.129.16/32"),
    ipaddress.ip_network("192.0.0.192/32"),
)

NEVER_OTHER_CIDRS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("ff00::/8"),
    # RFC 6666 discard, deprecated site-local, 6to4 relay anycast, IPv6 benchmarking.
    ipaddress.ip_network("100::/64"),
    ipaddress.ip_network("fec0::/10"),
    ipaddress.ip_network("192.88.99.0/24"),
    ipaddress.ip_network("2001:2::/48"),
    # Local-use NAT64 & Teredo transition prefixes cannot be safely narrowed to public targets.
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("2001::/32"),
)

NEVER_ALL_CIDRS: tuple[IPNetwork, ...] = NEVER_METADATA_CIDRS + NEVER_OTHER_CIDRS

# Blocked by default; overridable only by explicit unexpired per-project LabTargetEntry (exact CIDR + port).
OVERRIDABLE_LOOPBACK_CIDRS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
)

OVERRIDABLE_PRIVATE_AND_SPECIAL_CIDRS: tuple[IPNetwork, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)

METADATA_HOSTNAMES = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
        "metadata.azure.com",
        "kubernetes.default",
        "kubernetes.default.svc",
        "kubernetes.default.svc.cluster.local",
        "host.docker.internal",
        "gateway.docker.internal",
    }
)

_IPV4_MAPPED_NET = ipaddress.IPv6Network("::ffff:0:0/96")
_IPV4_TRANSLATED_NET = ipaddress.IPv6Network("::ffff:0:0:0/96")
_IPV4_COMPAT_NET = ipaddress.IPv6Network("::/96")
_NAT64_WELL_KNOWN_NET = ipaddress.IPv6Network("64:ff9b::/96")
_NAT64_LOCAL_NET = ipaddress.IPv6Network("64:ff9b:1::/48")
_SIXTOFOUR_NET = ipaddress.IPv6Network("2002::/16")
_TEREDO_NET = ipaddress.IPv6Network("2001::/32")
_IPV6_TRANSITION_CIDRS: tuple[IPNetwork, ...] = (
    _IPV4_MAPPED_NET,
    _IPV4_TRANSLATED_NET,
    _IPV4_COMPAT_NET,
    _NAT64_WELL_KNOWN_NET,
    _NAT64_LOCAL_NET,
    _SIXTOFOUR_NET,
    _TEREDO_NET,
)


@dataclass(frozen=True, slots=True)
class PlatformAddressConfig:
    self_hosts: frozenset[str] = frozenset({"localhost", "127.0.0.1"})
    reserved_cidrs: tuple[IPNetwork, ...] = (
        ipaddress.ip_network("172.30.10.0/24"),  # edge_net
        ipaddress.ip_network("172.30.11.0/24"),  # proxy_internal_net
        ipaddress.ip_network("172.30.12.0/24"),  # app_internal_net
        ipaddress.ip_network("172.30.13.0/24"),  # data_net
        ipaddress.ip_network("172.30.15.0/24"),  # egress_net
        ipaddress.ip_network("172.30.16.0/24"),  # proxy_client_net
        ipaddress.ip_network("172.30.17.0/24"),  # proxy_control_net
    )
    reserved_ports: frozenset[int] = frozenset({443, 5432, 6379, 8000, 8080, 8443})


@dataclass(frozen=True, slots=True)
class LabTargetEntry:
    entry_id: str
    project_id: str
    cidr: IPNetwork
    ports: frozenset[int]
    label: str
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class IpEvaluationResult:
    allowed: bool
    ip: str
    lab_override: bool
    reason_code: str


def unwrap_embedded_ips(ip: IPAddress) -> tuple[IPAddress, ...]:
    """Return the IP itself plus any embedded IPv4 address unwrapped from IPv6 transition schemes."""
    result: list[IPAddress] = [ip]
    if isinstance(ip, ipaddress.IPv6Address):
        raw_int = int(ip)
        if ip.ipv4_mapped is not None:
            result.append(ip.ipv4_mapped)
        elif ip in _IPV4_TRANSLATED_NET:
            result.append(ipaddress.IPv4Address(raw_int & 0xFFFFFFFF))
        elif ip in _IPV4_COMPAT_NET and raw_int not in (0, 1):
            result.append(ipaddress.IPv4Address(raw_int & 0xFFFFFFFF))
        elif ip in _NAT64_WELL_KNOWN_NET:
            result.append(ipaddress.IPv4Address(raw_int & 0xFFFFFFFF))
        elif ip in _SIXTOFOUR_NET:
            result.append(ipaddress.IPv4Address((raw_int >> 80) & 0xFFFFFFFF))
        elif ip in _TEREDO_NET:
            result.append(ipaddress.IPv4Address((~raw_int) & 0xFFFFFFFF))
        # RFC 5214 ISATAP interface identifier: 0000:5efe:a.b.c.d or 0200:5efe:a.b.c.d
        if ((raw_int >> 32) & 0xFDFFFFFF) == 0x00005EFE:
            result.append(ipaddress.IPv4Address(raw_int & 0xFFFFFFFF))
    return tuple(result)


def _embedded_ipv4_networks(net: IPNetwork) -> tuple[ipaddress.IPv4Network, ...]:
    """Compute exact embedded IPv4 subnet ranges spanned by an IPv6 transition network."""
    if not isinstance(net, ipaddress.IPv6Network):
        return ()
    out: list[ipaddress.IPv4Network] = []
    for prefix_net in (_IPV4_MAPPED_NET, _IPV4_TRANSLATED_NET, _IPV4_COMPAT_NET, _NAT64_WELL_KNOWN_NET):
        if net.subnet_of(prefix_net):
            emb_prefix = max(0, net.prefixlen - 96)
            emb_start = ipaddress.IPv4Address(int(net.network_address) & 0xFFFFFFFF)
            out.append(ipaddress.ip_network((emb_start, emb_prefix), strict=False))
    if net.subnet_of(_SIXTOFOUR_NET) and net.prefixlen >= 48:
        emb_ip = ipaddress.IPv4Address((int(net.network_address) >> 80) & 0xFFFFFFFF)
        out.append(ipaddress.ip_network((emb_ip, 32), strict=True))
    if _spans_isatap(net) and net.prefixlen >= 96:
        emb_prefix = max(0, net.prefixlen - 96)
        emb_start = ipaddress.IPv4Address(int(net.network_address) & 0xFFFFFFFF)
        out.append(ipaddress.ip_network((emb_start, emb_prefix), strict=False))
    return tuple(out)


def _spans_isatap(net: IPNetwork) -> bool:
    """Return True if an IPv6 network can match any RFC 5214 ISATAP interface ID."""
    if not isinstance(net, ipaddress.IPv6Network):
        return False
    host_mask = (1 << (128 - net.prefixlen)) - 1
    net_int = int(net.network_address)
    marker_var = (host_mask >> 32) & 0xFFFFFFFF
    marker_val = (net_int >> 32) & 0xFFFFFFFF
    for target in (0x00005EFE, 0x02005EFE):
        if (target & ~marker_var) == (marker_val & ~marker_var):
            return True
    return False


def _in_any(ip: IPAddress, nets: Sequence[IPNetwork]) -> bool:
    for net in nets:
        if ip.version == net.version and ip in net:
            return True
    return False


def _overlaps_any(net: IPNetwork, forbidden: Sequence[IPNetwork]) -> bool:
    for fnet in forbidden:
        if net.version == fnet.version and net.overlaps(fnet):
            return True
    return False


def evaluate_hostname_blocklist(
    hostname: str,
    platform_config: PlatformAddressConfig | None = None,
    *,
    allowed_punycode_hosts: frozenset[str] = frozenset(),
) -> None:
    """Block metadata, orchestrator, and platform-self hostnames (NEVER overridable)."""
    cfg = platform_config or PlatformAddressConfig()
    try:
        canon, is_ip, _, _ = canonicalize_host(hostname, allowed_punycode_hosts=allowed_punycode_hosts)
    except InvalidUrlError as exc:
        raise BlockedAddressError("EGRESS_ADDRESS_BLOCKED", exc.message) from exc
    if is_ip:
        return
    if any(canon == mh or canon.endswith("." + mh) for mh in METADATA_HOSTNAMES):
        raise BlockedAddressError("EGRESS_METADATA_BLOCKED", "Cloud or orchestrator metadata hostname is blocked.")
    if canon == "localhost" or canon.endswith(".localhost"):
        raise BlockedAddressError("EGRESS_PLATFORM_BLOCKED", "Loopback hostname is blocked.")
    for sh in cfg.self_hosts:
        norm_sh = sh.lower().rstrip(".")
        if norm_sh and (canon == norm_sh or canon.endswith("." + norm_sh)):
            raise BlockedAddressError("EGRESS_PLATFORM_BLOCKED", "Platform self hostname is blocked.")


def _parse_strict_ip(raw_ip: str) -> IPAddress:
    if not isinstance(raw_ip, str) or not raw_ip or "%" in raw_ip or raw_ip != raw_ip.strip():
        raise BlockedAddressError("EGRESS_ADDRESS_BLOCKED", "Malformed IP address rejected fail-closed.")
    try:
        # Handle bracketed IPv6 if passed directly; reject anything obfuscated via canonicalize_host.
        if ":" in raw_ip and not raw_ip.startswith("["):
            return ipaddress.IPv6Address(raw_ip)
        canon, is_ip, ip_ver, _ = canonicalize_host(raw_ip, allow_bracketed_ipv6=True)
        if not is_ip:
            raise BlockedAddressError("EGRESS_ADDRESS_BLOCKED", "Non-canonical IP address rejected fail-closed.")
        return ipaddress.IPv4Address(canon) if ip_ver == 4 else ipaddress.IPv6Address(canon)
    except (InvalidUrlError, ValueError) as exc:
        raise BlockedAddressError("EGRESS_ADDRESS_BLOCKED", "Malformed or obfuscated IP address rejected fail-closed.") from exc


def _matching_lab_entry(
    ip: IPAddress,
    port: int,
    *,
    project_id: str | None,
    lab_targets: Sequence[LabTargetEntry],
    now: datetime,
) -> LabTargetEntry | None:
    if project_id is None:
        return None
    for entry in lab_targets:
        if entry.project_id != project_id:
            continue
        if entry.expires_at <= now:
            continue
        if port not in entry.ports:
            continue
        if ip.version == entry.cidr.version and ip in entry.cidr:
            return entry
    return None


def evaluate_ip(
    raw_ip: str,
    port: int,
    *,
    project_id: str | None = None,
    platform_config: PlatformAddressConfig | None = None,
    lab_targets: Sequence[LabTargetEntry] = (),
    now: datetime | None = None,
) -> IpEvaluationResult:
    """Evaluate a literal IP (and all unwrapped embedded IPv4 addresses) fail-closed."""
    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        raise BlockedAddressError("EGRESS_ADDRESS_BLOCKED", "Invalid target port.")
    cfg = platform_config or PlatformAddressConfig()
    current = now or datetime.now(timezone.utc)
    outer = _parse_strict_ip(raw_ip)
    candidates = unwrap_embedded_ips(outer)

    # First pass: hard-locked NEVER categories across outer IP AND every unwrapped embedded IPv4.
    for cand in candidates:
        if _in_any(cand, NEVER_METADATA_CIDRS):
            raise BlockedAddressError("EGRESS_METADATA_BLOCKED", "Metadata address is permanently blocked.")
        if _in_any(cand, NEVER_OTHER_CIDRS):
            raise BlockedAddressError("EGRESS_ADDRESS_BLOCKED", "Address is in a permanently blocked range.")
        if _in_any(cand, cfg.reserved_cidrs):
            raise BlockedAddressError("EGRESS_PLATFORM_BLOCKED", "Platform internal address is permanently blocked.")

    # Second pass: overridable categories (loopback, RFC1918/ULA, special-use).
    used_lab_override = False
    for cand in candidates:
        is_loopback = _in_any(cand, OVERRIDABLE_LOOPBACK_CIDRS)
        is_priv_or_special = _in_any(cand, OVERRIDABLE_PRIVATE_AND_SPECIAL_CIDRS)
        if not (is_loopback or is_priv_or_special):
            continue
        if is_loopback and port in cfg.reserved_ports:
            raise BlockedAddressError("EGRESS_PLATFORM_BLOCKED", "Platform reserved loopback port is blocked.")
        entry = _matching_lab_entry(cand, port, project_id=project_id, lab_targets=lab_targets, now=current)
        if entry is None:
            raise BlockedAddressError(
                "EGRESS_ADDRESS_BLOCKED",
                "Private, loopback, or special-use address is blocked without an approved Lab Target entry.",
            )
        used_lab_override = True

    return IpEvaluationResult(
        allowed=True,
        ip=str(outer),
        lab_override=used_lab_override,
        reason_code="LAB_OVERRIDE" if used_lab_override else "ALLOWED",
    )


def validate_lab_target_entry(
    raw_cidr: str,
    ports: Sequence[int],
    *,
    expires_at: datetime,
    now: datetime | None = None,
    platform_config: PlatformAddressConfig | None = None,
) -> tuple[IPNetwork, frozenset[int]]:
    """Validate an Admin Lab Target entry, rejecting any NEVER/platform range or overly broad CIDR."""
    cfg = platform_config or PlatformAddressConfig()
    current = now or datetime.now(timezone.utc)
    if expires_at <= current:
        raise BlockedAddressError("LAB_TARGET_INVALID", "Lab target expiry must be in the future.")
    if expires_at > current + timedelta(days=MAX_LAB_TARGET_DAYS):
        raise BlockedAddressError("LAB_TARGET_INVALID", f"Lab target expiry cannot exceed {MAX_LAB_TARGET_DAYS} days.")

    if not ports or len(ports) > MAX_LAB_PORTS:
        raise BlockedAddressError("LAB_TARGET_INVALID", f"Lab target must specify 1-{MAX_LAB_PORTS} explicit ports.")
    port_set: set[int] = set()
    for p in ports:
        if not isinstance(p, int) or isinstance(p, bool) or not (1 <= p <= 65535):
            raise BlockedAddressError("LAB_TARGET_INVALID", "Lab target ports must be integers in 1-65535.")
        port_set.add(p)

    if not isinstance(raw_cidr, str) or not raw_cidr or raw_cidr != raw_cidr.strip() or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in raw_cidr):
        raise BlockedAddressError("LAB_TARGET_INVALID", "Lab target CIDR must not be empty or contain whitespace or control characters.")
    try:
        net = ipaddress.ip_network(raw_cidr, strict=True)
    except ValueError as exc:
        raise BlockedAddressError("LAB_TARGET_INVALID", "Lab target CIDR must be a strict IPv4/IPv6 network.") from exc

    if net.version == 4 and net.prefixlen < MAX_LAB_IPV4_PREFIX:
        raise BlockedAddressError("LAB_TARGET_INVALID", f"IPv4 lab CIDR cannot be broader than /{MAX_LAB_IPV4_PREFIX}.")
    if net.version == 6 and net.prefixlen < MAX_LAB_IPV6_PREFIX:
        raise BlockedAddressError("LAB_TARGET_INVALID", f"IPv6 lab CIDR cannot be broader than /{MAX_LAB_IPV6_PREFIX}.")

    # Reject all IPv6 transition/embedded formats outright so no lab CIDR can span embedded NEVER/platform ranges.
    if isinstance(net, ipaddress.IPv6Network):
        if _overlaps_any(net, _IPV6_TRANSITION_CIDRS) or _spans_isatap(net):
            raise BlockedAddressError(
                "LAB_TARGET_FORBIDDEN",
                "IPv6 transition/embedded CIDR formats (including mapped, SIIT, NAT64, 6to4, Teredo, ISATAP) are forbidden as lab targets.",
            )
    # Check network itself, exact spanned embedded IPv4 subnets, and unwrapped boundary IPs.
    if _overlaps_any(net, NEVER_ALL_CIDRS) or _overlaps_any(net, cfg.reserved_cidrs):
        raise BlockedAddressError("LAB_TARGET_FORBIDDEN", "Lab target overlaps a permanently blocked or platform range.")
    for emb_net in _embedded_ipv4_networks(net):
        if _overlaps_any(emb_net, NEVER_ALL_CIDRS) or _overlaps_any(emb_net, cfg.reserved_cidrs):
            raise BlockedAddressError("LAB_TARGET_FORBIDDEN", "Lab target embeds a permanently blocked or platform range.")
        if _overlaps_any(emb_net, OVERRIDABLE_LOOPBACK_CIDRS) and (port_set & cfg.reserved_ports):
            raise BlockedAddressError("LAB_TARGET_FORBIDDEN", "Lab target embedded loopback ports overlap platform reserved services.")
    for sample_ip in (net.network_address, net.broadcast_address):
        for cand in unwrap_embedded_ips(sample_ip):
            if _in_any(cand, NEVER_ALL_CIDRS) or _in_any(cand, cfg.reserved_cidrs):
                raise BlockedAddressError("LAB_TARGET_FORBIDDEN", "Lab target embeds a permanently blocked address.")
            if _in_any(cand, OVERRIDABLE_LOOPBACK_CIDRS) and (port_set & cfg.reserved_ports):
                raise BlockedAddressError("LAB_TARGET_FORBIDDEN", "Lab target loopback ports overlap platform reserved services.")
    if _overlaps_any(net, OVERRIDABLE_LOOPBACK_CIDRS) and (port_set & cfg.reserved_ports):
        raise BlockedAddressError("LAB_TARGET_FORBIDDEN", "Lab target loopback ports overlap platform reserved services.")

    return net, frozenset(port_set)
