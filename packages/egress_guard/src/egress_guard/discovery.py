"""Stdlib-only local interface and gateway discovery for platform address protection.

Reads Linux `/proc/net/*` tables directly — NEVER mounts or touches `/var/run/docker.sock`.
Discovered non-loopback self IPs, default gateways, and control-plane peer IPs are merged
into an immutable `PlatformAddressConfig` as hard-locked `/32` or `/128` reserved CIDRs so
no project or Admin Lab Target entry can target BreachLab's own infrastructure even when
Compose subnets are customized.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from egress_guard.ip_policy import IPAddress, IPNetwork, PlatformAddressConfig


@dataclass(frozen=True, slots=True)
class DiscoveredPlatformAddresses:
    local_ips: frozenset[str] = frozenset()
    gateway_ips: frozenset[str] = frozenset()

    @property
    def all_ips(self) -> frozenset[str]:
        return self.local_ips | self.gateway_ips


def _is_pinable_platform_ip(ip: IPAddress) -> bool:
    """Exclude loopback/unspecified/multicast so loopback lab rules keep port-level rules."""
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
        return False
    return True


def parse_proc_net_fib_trie(text: str) -> frozenset[str]:
    """Extract local host IPv4 addresses (`/32 HOST LOCAL`) from `/proc/net/fib_trie`."""
    found: set[str] = set()
    lines = text.splitlines()
    last_ip: IPAddress | None = None
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("|-- ") or stripped.startswith("+-- "):
            candidate = stripped[4:].strip()
            if "/" in candidate:
                last_ip = None
                continue
            try:
                parsed = ipaddress.IPv4Address(candidate)
                last_ip = parsed
            except ValueError:
                last_ip = None
        elif "/32 host local" in stripped.lower() and last_ip is not None:
            if _is_pinable_platform_ip(last_ip):
                found.add(str(last_ip))
            last_ip = None
        elif stripped.startswith("/"):
            last_ip = None
    return frozenset(found)


def parse_proc_net_route(text: str) -> frozenset[str]:
    """Extract default IPv4 gateway(s) from `/proc/net/route` (little-endian hex)."""
    gateways: set[str] = set()
    for line in text.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 3:
            continue
        dest_hex, gw_hex = parts[1], parts[2]
        if dest_hex != "00000000" or gw_hex == "00000000" or len(gw_hex) != 8:
            continue
        try:
            raw_le = bytes.fromhex(gw_hex)
            # Linux /proc/net/route encodes IPv4 addresses in host/little-endian byte order on x86/arm64 LE.
            ip_obj = ipaddress.IPv4Address(raw_le[::-1])
        except ValueError:
            continue
        if _is_pinable_platform_ip(ip_obj):
            gateways.add(str(ip_obj))
    return frozenset(gateways)


def parse_proc_net_if_inet6(text: str) -> frozenset[str]:
    """Extract non-loopback local IPv6 addresses from `/proc/net/if_inet6`."""
    found: set[str] = set()
    for line in text.splitlines():
        parts = line.split()
        if not parts or len(parts[0]) != 32:
            continue
        try:
            ip_obj = ipaddress.IPv6Address(bytes.fromhex(parts[0]))
        except ValueError:
            continue
        if _is_pinable_platform_ip(ip_obj) and not ip_obj.is_link_local:
            found.add(str(ip_obj))
    return frozenset(found)


def parse_proc_net_ipv6_route(text: str) -> frozenset[str]:
    """Extract default IPv6 gateway(s) from `/proc/net/ipv6_route`."""
    gateways: set[str] = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        dest_hex, prefix_hex, next_hop_hex = parts[0], parts[1], parts[4]
        if dest_hex != "0" * 32 or prefix_hex != "00" or next_hop_hex == "0" * 32 or len(next_hop_hex) != 32:
            continue
        try:
            ip_obj = ipaddress.IPv6Address(bytes.fromhex(next_hop_hex))
        except ValueError:
            continue
        if _is_pinable_platform_ip(ip_obj) and not ip_obj.is_link_local:
            gateways.add(str(ip_obj))
    return frozenset(gateways)


def _read_text_safe(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return ""


def discover_local_platform_addresses(*, proc_root: Path = Path("/proc")) -> DiscoveredPlatformAddresses:
    """Discover local container/host interface IPs and default gateways without docker.sock."""
    local_ips = set(parse_proc_net_fib_trie(_read_text_safe(proc_root / "net" / "fib_trie")))
    local_ips.update(parse_proc_net_if_inet6(_read_text_safe(proc_root / "net" / "if_inet6")))
    gateway_ips = set(parse_proc_net_route(_read_text_safe(proc_root / "net" / "route")))
    gateway_ips.update(parse_proc_net_ipv6_route(_read_text_safe(proc_root / "net" / "ipv6_route")))
    return DiscoveredPlatformAddresses(
        local_ips=frozenset(local_ips),
        gateway_ips=frozenset(gateway_ips),
    )


def _ip_to_host_network(raw_ip: str) -> IPNetwork | None:
    try:
        ip_obj = ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return None
    if not _is_pinable_platform_ip(ip_obj):
        return None
    prefix = 32 if ip_obj.version == 4 else 128
    return ipaddress.ip_network(f"{ip_obj}/{prefix}", strict=True)


def merge_platform_config(
    base: PlatformAddressConfig | None = None,
    *,
    extra_cidrs: Iterable[str | IPNetwork] = (),
    extra_hosts: Iterable[str] = (),
    extra_ports: Iterable[int] = (),
    peer_ips: Iterable[str] = (),
    discover_local: bool = False,
    proc_root: Path = Path("/proc"),
) -> PlatformAddressConfig:
    """Merge static, env, peer-snapshot, and `/proc`-discovered platform addresses fail-closed."""
    cfg = base or PlatformAddressConfig()
    hosts = set(cfg.self_hosts)
    for h in extra_hosts:
        cleaned = h.strip().lower().rstrip(".")
        if cleaned:
            hosts.add(cleaned)

    ports = set(cfg.reserved_ports)
    for p in extra_ports:
        if isinstance(p, int) and not isinstance(p, bool) and 1 <= p <= 65535:
            ports.add(p)

    cidrs: list[IPNetwork] = list(cfg.reserved_cidrs)
    seen = {str(n) for n in cidrs}

    def _add_net(net: IPNetwork | None) -> None:
        if net is None:
            return
        key = str(net)
        if key not in seen:
            seen.add(key)
            cidrs.append(net)

    for raw_net in extra_cidrs:
        if isinstance(raw_net, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            _add_net(raw_net)
        else:
            s = str(raw_net).strip()
            if s:
                _add_net(ipaddress.ip_network(s, strict=True))

    for raw_ip in peer_ips:
        _add_net(_ip_to_host_network(raw_ip))

    if discover_local:
        discovered = discover_local_platform_addresses(proc_root=proc_root)
        for raw_ip in discovered.all_ips:
            _add_net(_ip_to_host_network(raw_ip))

    return PlatformAddressConfig(
        self_hosts=frozenset(hosts),
        reserved_cidrs=tuple(cidrs),
        reserved_ports=frozenset(ports),
    )
