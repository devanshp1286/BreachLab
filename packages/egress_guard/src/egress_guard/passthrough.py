"""Approved per-project pass-through blind-tunnel guard (SPEC.md §5.2 item 10).

Pass-through traffic:
- Must explicitly match an approved per-project PassthroughRule (host + port; bare * forbidden)
- Is blindly tunneled only (never TLS MITM'd, never stored, never testable by Repeater/scanners)
- Still enforces Stop-All kill switch, strict host canonicalization, DNS rebinding defense,
  and ALL blocked address ranges (LabTargetEntry overrides are NEVER permitted for pass-through)
- Terminates within <= 5 s on Stop-All or removal from the project pass-through list.
"""

from __future__ import annotations

import ipaddress
import socket
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Sequence

from egress_guard.canonicalize import canonicalize_host
from egress_guard.dns_resolver import ValidatedDnsResolver
from egress_guard.errors import EgressGuardError, InvalidUrlError, ScopeViolationError
from egress_guard.ip_policy import PlatformAddressConfig, evaluate_hostname_blocklist
from egress_guard.public_suffix import is_public_suffix
from egress_guard.state_provider import FailClosedStateGuard

MAX_PASSTHROUGH_PORTS = 16
MAX_WATCH_INTERVAL_S = 1.0


@dataclass(frozen=True, slots=True)
class PassthroughRule:
    rule_id: str
    host_pattern: str
    ports: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class CompiledPassthroughRule:
    rule_id: str
    is_wildcard: bool
    domain: str
    ports: frozenset[int]


@dataclass(frozen=True, slots=True)
class PassthroughDecision:
    allowed: bool
    host: str
    port: int
    pinned_ip: str
    matched_rule_id: str
    blind_tunnel_only: bool = True
    store_traffic: bool = False
    testable: bool = False


def compile_passthrough_rule(rule: PassthroughRule) -> CompiledPassthroughRule:
    if not rule.rule_id or not rule.rule_id.strip():
        raise ScopeViolationError("Pass-through rule must have a non-empty rule_id.")
    if not rule.ports or len(rule.ports) > MAX_PASSTHROUGH_PORTS:
        raise ScopeViolationError(f"Pass-through rule must specify 1-{MAX_PASSTHROUGH_PORTS} explicit ports.")
    port_set: set[int] = set()
    for p in rule.ports:
        if not isinstance(p, int) or isinstance(p, bool) or not (1 <= p <= 65535):
            raise ScopeViolationError("Pass-through ports must be integers in 1-65535.")
        port_set.add(p)

    if not isinstance(rule.host_pattern, str) or not rule.host_pattern:
        raise ScopeViolationError("Pass-through host_pattern must not be empty.")
    if rule.host_pattern != rule.host_pattern.strip() or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in rule.host_pattern):
        raise ScopeViolationError("Pass-through host_pattern must not contain whitespace or control characters.")
    raw = rule.host_pattern
    if "*" in raw:
        if not raw.startswith("*.") or raw.count("*") != 1:
            raise ScopeViolationError("Only anchored leading subdomain wildcards ('*.example.com') are allowed.")
        try:
            base, is_ip, _, _ = canonicalize_host(raw[2:], allow_bracketed_ipv6=False)
        except InvalidUrlError as exc:
            raise ScopeViolationError(f"Invalid pass-through wildcard: {exc.message}") from exc
        if is_ip or len(base.split(".")) < 2:
            raise ScopeViolationError("Wildcard pass-through domain must have at least two labels.")
        if is_public_suffix(base):
            raise ScopeViolationError(f"Wildcard pass-through on public suffix '*.{base}' is forbidden.")
        return CompiledPassthroughRule(rule.rule_id.strip(), True, base, frozenset(port_set))

    try:
        host, is_ip, _, _ = canonicalize_host(raw, allow_bracketed_ipv6=False)
    except InvalidUrlError as exc:
        raise ScopeViolationError(f"Invalid pass-through hostname: {exc.message}") from exc
    if is_ip:
        raise ScopeViolationError("Pass-through rules must use canonical hostnames, not raw IPs.")
    return CompiledPassthroughRule(rule.rule_id.strip(), False, host, frozenset(port_set))


def _matches_passthrough(host: str, port: int, rules: Sequence[PassthroughRule]) -> CompiledPassthroughRule | None:
    for r in rules:
        comp = compile_passthrough_rule(r)
        if port not in comp.ports:
            continue
        if comp.is_wildcard:
            if host.endswith("." + comp.domain):
                return comp
        else:
            if host == comp.domain:
                return comp
    return None


def evaluate_passthrough(
    raw_host: str,
    port: int,
    *,
    project_id: str,
    rules: Sequence[PassthroughRule],
    state_guard: FailClosedStateGuard,
    dns_resolver: ValidatedDnsResolver,
    platform_config: PlatformAddressConfig | None = None,
    now_utc: datetime | None = None,
) -> PassthroughDecision:
    """Validate a pass-through CONNECT target; NEVER honors LabTargetEntry overrides."""
    if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
        raise ScopeViolationError("Invalid pass-through port.")
    # 1. Kill-switch enforced.
    state_guard.assert_not_stopped(project_id)
    # 2. Strict hostname canonicalization.
    canon_host, is_ip, _, _ = canonicalize_host(raw_host, allow_bracketed_ipv6=False)
    if is_ip:
        raise ScopeViolationError("Raw IP pass-through targets are not allowed.")
    # 3. Must match explicit project pass-through list.
    matched = _matches_passthrough(canon_host, port, rules)
    if matched is None:
        raise ScopeViolationError("Target is not on the project pass-through allowlist.")
    # 4. Metadata/platform hostnames always blocked.
    evaluate_hostname_blocklist(canon_host, platform_config=platform_config)
    # 5. DNS + ALL blocked address ranges enforced (lab_targets=() strictly!).
    resolved = dns_resolver.resolve_and_validate(
        canon_host,
        port,
        project_id=project_id,
        platform_config=platform_config,
        lab_targets=(),
        now_utc=now_utc or datetime.now(timezone.utc),
    )
    return PassthroughDecision(
        allowed=True,
        host=canon_host,
        port=port,
        pinned_ip=resolved.primary_ip,
        matched_rule_id=matched.rule_id,
    )


class GuardedPassthroughTunnel:
    """IP-pinned blind TCP tunnel terminated <= 5 s on Stop-All or pass-through rule removal."""

    def __init__(
        self,
        *,
        sock: socket.socket,
        decision: PassthroughDecision,
        project_id: str,
        state_guard: FailClosedStateGuard,
        get_current_rules: Callable[[], Sequence[PassthroughRule]],
        dns_resolver: ValidatedDnsResolver | None = None,
        platform_config: PlatformAddressConfig | None = None,
        pin_expires_at: float | None = None,
        watch_interval_s: float = 0.2,
    ) -> None:
        if not (0.0 < watch_interval_s <= MAX_WATCH_INTERVAL_S):
            raise ValueError(f"watch_interval_s must be in (0, {MAX_WATCH_INTERVAL_S}] to satisfy <= 5 s termination SLA.")
        self._sock = sock
        self._decision = decision
        self._project_id = project_id
        self._state_guard = state_guard
        self._get_current_rules = get_current_rules
        self._dns_resolver = dns_resolver
        self._platform_config = platform_config
        self._pin_expires_at = pin_expires_at
        self._watch_interval_s = watch_interval_s
        self._lock = threading.Lock()
        self._closed = False
        self._close_reason: str | None = None
        self._stop_event = threading.Event()
        self._watcher = threading.Thread(target=self._watch_loop, daemon=True)
        self._watcher.start()

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def close_reason(self) -> str | None:
        return self._close_reason

    @property
    def decision(self) -> PassthroughDecision:
        return self._decision

    def _watch_loop(self) -> None:
        while not self._stop_event.wait(self._watch_interval_s):
            if self._closed:
                return
            try:
                self._state_guard.assert_not_stopped(self._project_id)
                cur_rules = self._get_current_rules()
                if _matches_passthrough(self._decision.host, self._decision.port, cur_rules) is None:
                    self.close(reason="PASSTHROUGH_REMOVED")
                    return
                if (
                    self._dns_resolver is not None
                    and self._pin_expires_at is not None
                    and self._dns_resolver.monotonic() >= self._pin_expires_at
                ):
                    resolved = self._dns_resolver.resolve_and_validate(
                        self._decision.host,
                        self._decision.port,
                        project_id=self._project_id,
                        platform_config=self._platform_config,
                        lab_targets=(),
                        bypass_cache=True,
                    )
                    self._pin_expires_at = resolved.expires_at
            except EgressGuardError as exc:
                self.close(reason=exc.error_code)
                return
            except Exception:
                self.close(reason="STATE_UNAVAILABLE")
                return

    def close(self, *, reason: str = "CLOSED") -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._close_reason = reason
            self._stop_event.set()
            try:
                self._sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self._sock.close()
            except OSError:
                pass


def open_passthrough_tunnel(
    raw_host: str,
    port: int,
    *,
    project_id: str,
    rules: Sequence[PassthroughRule],
    state_guard: FailClosedStateGuard,
    dns_resolver: ValidatedDnsResolver,
    get_current_rules: Callable[[], Sequence[PassthroughRule]],
    platform_config: PlatformAddressConfig | None = None,
    connect_timeout: float = 10.0,
    watch_interval_s: float = 0.2,
) -> GuardedPassthroughTunnel:
    if not (0.0 < watch_interval_s <= MAX_WATCH_INTERVAL_S):
        raise ValueError(f"watch_interval_s must be in (0, {MAX_WATCH_INTERVAL_S}] to satisfy <= 5 s termination SLA.")
    decision = evaluate_passthrough(
        raw_host,
        port,
        project_id=project_id,
        rules=rules,
        state_guard=state_guard,
        dns_resolver=dns_resolver,
        platform_config=platform_config,
    )
    resolved = dns_resolver.resolve_and_validate(
        decision.host,
        decision.port,
        project_id=project_id,
        platform_config=platform_config,
        lab_targets=(),
    )
    ip_obj = ipaddress.ip_address(resolved.primary_ip)
    family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(connect_timeout)
    try:
        sock.connect((resolved.primary_ip, decision.port))
    except OSError as exc:
        sock.close()
        raise EgressGuardError("UPSTREAM_CONNECT_FAILED", "Failed to open pass-through tunnel.", http_status=502) from exc
    return GuardedPassthroughTunnel(
        sock=sock,
        decision=PassthroughDecision(
            allowed=True,
            host=decision.host,
            port=decision.port,
            pinned_ip=resolved.primary_ip,
            matched_rule_id=decision.matched_rule_id,
        ),
        project_id=project_id,
        state_guard=state_guard,
        get_current_rules=get_current_rules,
        dns_resolver=dns_resolver,
        platform_config=platform_config,
        pin_expires_at=resolved.expires_at,
        watch_interval_s=watch_interval_s,
    )
