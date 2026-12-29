"""Fail-closed DNS resolution policy, CNAME loop/depth checks, mixed-answer blocking, and IP pinning.

Note (Task 9 Part A): No raw network/socket client lives here yet; callers inject a
DnsLookupBackend implementation. Real DNS/lab integration is added in Part B.
"""

from __future__ import annotations

import queue
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Protocol, Sequence

from egress_guard.canonicalize import canonicalize_host
from egress_guard.errors import BlockedAddressError, DnsResolutionError, InvalidUrlError
from egress_guard.ip_policy import (
    LabTargetEntry,
    PlatformAddressConfig,
    evaluate_hostname_blocklist,
    evaluate_ip,
)

DNS_TIMEOUT_SECONDS = 3.0
MAX_CNAME_DEPTH = 5
MAX_PIN_TTL_SECONDS = 60.0
DEFAULT_DNS_MAX_WORKERS = 4
DEFAULT_DNS_CACHE_MAX_ENTRIES = 1024


@dataclass(frozen=True, slots=True)
class DnsQueryResponse:
    addresses: tuple[str, ...] = ()
    cnames: tuple[str, ...] = ()
    ttl_seconds: int = 0


class DnsLookupBackend(Protocol):
    def query(self, name: str, qtype: str) -> DnsQueryResponse:
        """Query records of type 'A' or 'AAAA' for canonical hostname `name`."""


@dataclass(frozen=True, slots=True)
class ResolvedTarget:
    hostname: str
    port: int
    pinned_ips: tuple[str, ...]
    primary_ip: str
    cname_chain: tuple[str, ...]
    lab_override: bool
    resolved_at: float
    expires_at: float
    ttl_seconds: int


class DnsPinCache:
    """Thread-safe bounded per-(project_id, hostname, port) pin cache clamped to <= 60 s."""

    def __init__(self, *, max_entries: int = DEFAULT_DNS_CACHE_MAX_ENTRIES) -> None:
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        self._max_entries = max_entries
        self._lock = threading.Lock()
        self._entries: OrderedDict[tuple[str, str, int], ResolvedTarget] = OrderedDict()
        self._had_pin: OrderedDict[tuple[str, str, int], None] = OrderedDict()

    def get_fresh(self, project_id: str, host: str, port: int, *, now_mono: float) -> ResolvedTarget | None:
        key = (project_id, host, port)
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            if now_mono >= entry.expires_at:
                self._entries.pop(key, None)
                return None
            self._entries.move_to_end(key)
            return entry

    def had_prior_pin(self, project_id: str, host: str, port: int) -> bool:
        with self._lock:
            return (project_id, host, port) in self._had_pin

    def put(self, project_id: str, entry: ResolvedTarget) -> None:
        key = (project_id, entry.hostname, entry.port)
        with self._lock:
            # Prune expired entries opportunistically before enforcing cap.
            expired_keys = [k for k, v in self._entries.items() if entry.resolved_at >= v.expires_at]
            for ek in expired_keys:
                self._entries.pop(ek, None)
            self._had_pin[key] = None
            self._had_pin.move_to_end(key)
            while len(self._had_pin) > self._max_entries * 2:
                self._had_pin.popitem(last=False)
            if entry.ttl_seconds > 0:
                self._entries[key] = entry
                self._entries.move_to_end(key)
                while len(self._entries) > self._max_entries:
                    self._entries.popitem(last=False)
            else:
                self._entries.pop(key, None)

    def evict(self, project_id: str, host: str, port: int) -> None:
        key = (project_id, host, port)
        with self._lock:
            self._entries.pop(key, None)


class _BoundedDnsExecutor:
    """Fixed-size daemon worker pool preventing unbounded thread leaks on hung DNS backends."""

    def __init__(self, max_workers: int) -> None:
        if max_workers < 1:
            raise ValueError("max_workers must be >= 1")
        self.max_workers = max_workers
        self._sem = threading.BoundedSemaphore(max_workers)
        self._lock = threading.Lock()
        self._workers_started = 0
        self._tasks: queue.Queue[tuple[Callable[[], DnsQueryResponse], queue.Queue[tuple[bool, object]]]] = queue.Queue()

    def _worker_loop(self) -> None:
        while True:
            fn, result_q = self._tasks.get()
            try:
                res = fn()
                result_q.put((True, res))
            except Exception as exc:
                result_q.put((False, exc))
            finally:
                self._sem.release()

    def call(self, fn: Callable[[], DnsQueryResponse], timeout_s: float) -> DnsQueryResponse:
        if timeout_s <= 0:
            raise DnsResolutionError("DNS_TIMEOUT", "DNS resolution timed out.", http_status=504, retryable=True)
        # Fail fast instead of queuing unbounded tasks / spawning unbounded threads when workers are stuck.
        if not self._sem.acquire(blocking=False):
            raise DnsResolutionError("DNS_RESOLUTION_FAILED", "DNS resolver capacity exhausted.", http_status=503, retryable=True)
        with self._lock:
            if self._workers_started < self.max_workers:
                t = threading.Thread(target=self._worker_loop, daemon=True)
                t.start()
                self._workers_started += 1
        result_q: queue.Queue[tuple[bool, object]] = queue.Queue(maxsize=1)
        self._tasks.put((fn, result_q))
        try:
            ok, payload = result_q.get(timeout=timeout_s)
        except queue.Empty as exc:
            raise DnsResolutionError("DNS_TIMEOUT", "DNS resolution timed out.", http_status=504, retryable=True) from exc
        if ok:
            return payload  # type: ignore[return-value]
        if isinstance(payload, DnsResolutionError):
            raise payload
        raise DnsResolutionError("DNS_RESOLUTION_FAILED", "DNS resolver failed closed.", http_status=503, retryable=True) from (
            payload if isinstance(payload, BaseException) else None
        )


class ValidatedDnsResolver:
    """Validates CNAME chains, mixed A/AAAA answers, timeouts, TTL pinning, and DNS rebinding."""

    def __init__(
        self,
        backend: DnsLookupBackend,
        *,
        timeout_seconds: float = DNS_TIMEOUT_SECONDS,
        max_cname_depth: int = MAX_CNAME_DEPTH,
        max_pin_ttl_seconds: float = MAX_PIN_TTL_SECONDS,
        max_workers: int = DEFAULT_DNS_MAX_WORKERS,
        cache: DnsPinCache | None = None,
        monotonic_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self._backend = backend
        self._timeout_seconds = timeout_seconds
        self._max_cname_depth = max_cname_depth
        self._max_pin_ttl_seconds = max_pin_ttl_seconds
        self._executor = _BoundedDnsExecutor(max_workers=max_workers)
        self._cache = cache or DnsPinCache()
        self._monotonic = monotonic_fn

    @property
    def max_workers(self) -> int:
        return self._executor.max_workers

    def monotonic(self) -> float:
        return self._monotonic()

    @property
    def cache(self) -> DnsPinCache:
        return self._cache

    def resolve_and_validate(
        self,
        raw_host: str,
        port: int,
        *,
        project_id: str,
        platform_config: PlatformAddressConfig | None = None,
        lab_targets: Sequence[LabTargetEntry] = (),
        now_utc: datetime | None = None,
        bypass_cache: bool = False,
        ip_allow_check: Callable[[tuple[str, ...]], None] | None = None,
        allowed_punycode_hosts: frozenset[str] = frozenset(),
    ) -> ResolvedTarget:
        current_utc = now_utc or datetime.now(timezone.utc)
        now_mono = self._monotonic()
        try:
            host, is_ip, _, _ = canonicalize_host(raw_host, allowed_punycode_hosts=allowed_punycode_hosts)
        except InvalidUrlError as exc:
            raise DnsResolutionError("DNS_RESOLUTION_FAILED", exc.message, http_status=403) from exc

        evaluate_hostname_blocklist(
            host,
            platform_config=platform_config,
            allowed_punycode_hosts=allowed_punycode_hosts,
        )

        if is_ip:
            res = evaluate_ip(
                host,
                port,
                project_id=project_id,
                platform_config=platform_config,
                lab_targets=lab_targets,
                now=current_utc,
            )
            pinned = (res.ip,)
            if ip_allow_check is not None:
                ip_allow_check(pinned)
            return ResolvedTarget(
                hostname=host,
                port=port,
                pinned_ips=pinned,
                primary_ip=res.ip,
                cname_chain=(),
                lab_override=res.lab_override,
                resolved_at=now_mono,
                expires_at=now_mono,
                ttl_seconds=0,
            )

        if not bypass_cache:
            cached = self._cache.get_fresh(project_id, host, port, now_mono=now_mono)
            if cached is not None:
                # Re-verify cached IPs against current lab targets / platform config on every lookup.
                try:
                    used_lab = False
                    for ip_str in cached.pinned_ips:
                        ev = evaluate_ip(
                            ip_str,
                            port,
                            project_id=project_id,
                            platform_config=platform_config,
                            lab_targets=lab_targets,
                            now=current_utc,
                        )
                        used_lab = used_lab or ev.lab_override
                    if ip_allow_check is not None:
                        ip_allow_check(cached.pinned_ips)
                    return ResolvedTarget(
                        hostname=cached.hostname,
                        port=cached.port,
                        pinned_ips=cached.pinned_ips,
                        primary_ip=cached.primary_ip,
                        cname_chain=cached.cname_chain,
                        lab_override=used_lab,
                        resolved_at=cached.resolved_at,
                        expires_at=cached.expires_at,
                        ttl_seconds=cached.ttl_seconds,
                    )
                except Exception:
                    self._cache.evict(project_id, host, port)
                    raise

        had_prior = self._cache.had_prior_pin(project_id, host, port)
        deadline = now_mono + self._timeout_seconds
        current_name = host
        visited = {host}
        cname_chain: list[str] = []
        collected_ips: list[str] = []
        min_ttl: int | None = None

        while True:
            remaining = deadline - self._monotonic()
            resp_a = self._executor.call(lambda n=current_name: self._backend.query(n, "A"), remaining)
            remaining = deadline - self._monotonic()
            resp_aaaa = self._executor.call(lambda n=current_name: self._backend.query(n, "AAAA"), remaining)

            if not isinstance(resp_a, DnsQueryResponse) or not isinstance(resp_aaaa, DnsQueryResponse):
                raise DnsResolutionError("DNS_RESOLUTION_FAILED", "Malformed DNS resolver response.", http_status=503)

            for r in (resp_a, resp_aaaa):
                if not isinstance(r.ttl_seconds, int) or isinstance(r.ttl_seconds, bool) or r.ttl_seconds < 0:
                    raise DnsResolutionError("DNS_RESOLUTION_FAILED", "Invalid DNS TTL value.", http_status=503)
                if r.addresses or r.cnames:
                    min_ttl = r.ttl_seconds if min_ttl is None else min(min_ttl, r.ttl_seconds)

            # Inspect any direct addresses returned on this hop (fail closed even if a CNAME is also present).
            for addr in (*resp_a.addresses, *resp_aaaa.addresses):
                collected_ips.append(addr)

            # Canonicalize and check CNAMEs across A and AAAA responses.
            raw_cnames: list[str] = []
            for cn in (*resp_a.cnames, *resp_aaaa.cnames):
                try:
                    c_host, c_is_ip, _, _ = canonicalize_host(cn)
                except InvalidUrlError as exc:
                    raise DnsResolutionError("DNS_RESOLUTION_FAILED", "Malformed CNAME target rejected.", http_status=403) from exc
                if c_is_ip:
                    raise DnsResolutionError("DNS_RESOLUTION_FAILED", "IP literal CNAME target rejected.", http_status=403)
                raw_cnames.append(c_host)

            unique_cnames = sorted(set(raw_cnames))
            if len(unique_cnames) > 1:
                raise DnsResolutionError("DNS_RESOLUTION_FAILED", "Conflicting CNAME targets rejected.", http_status=503)

            if unique_cnames:
                next_name = unique_cnames[0]
                evaluate_hostname_blocklist(next_name, platform_config=platform_config)
                if next_name in visited:
                    self._cache.evict(project_id, host, port)
                    raise DnsResolutionError(
                        "EGRESS_CNAME_LOOP_BLOCKED",
                        "DNS CNAME loop detected and blocked.",
                        http_status=403,
                    )
                if len(cname_chain) >= self._max_cname_depth:
                    self._cache.evict(project_id, host, port)
                    raise DnsResolutionError(
                        "EGRESS_CNAME_DEPTH_EXCEEDED",
                        f"DNS CNAME chain exceeded maximum depth of {self._max_cname_depth}.",
                        http_status=403,
                    )
                visited.add(next_name)
                cname_chain.append(next_name)
                current_name = next_name
                continue
            break

        if not collected_ips:
            self._cache.evict(project_id, host, port)
            raise DnsResolutionError("DNS_RESOLUTION_FAILED", "Hostname returned no IP addresses.", http_status=503)

        # Validate EVERY SINGLE IP across both A and AAAA responses (one bad IP blocks the entire host).
        validated_ips: list[str] = []
        seen_ips: set[str] = set()
        used_lab_override = False
        try:
            for raw_ip in collected_ips:
                ev = evaluate_ip(
                    raw_ip,
                    port,
                    project_id=project_id,
                    platform_config=platform_config,
                    lab_targets=lab_targets,
                    now=current_utc,
                )
                used_lab_override = used_lab_override or ev.lab_override
                if ev.ip not in seen_ips:
                    seen_ips.add(ev.ip)
                    validated_ips.append(ev.ip)
            if ip_allow_check is not None:
                ip_allow_check(tuple(validated_ips))
        except BlockedAddressError as exc:
            self._cache.evict(project_id, host, port)
            if had_prior:
                raise DnsResolutionError(
                    "EGRESS_DNS_REBIND_BLOCKED",
                    "DNS re-resolution returned a blocked address; pin evicted fail-closed.",
                    http_status=403,
                ) from exc
            raise
        except Exception:
            self._cache.evict(project_id, host, port)
            if had_prior:
                raise DnsResolutionError(
                    "EGRESS_DNS_REBIND_BLOCKED",
                    "DNS re-resolution failed scope validation; pin evicted fail-closed.",
                    http_status=403,
                )
            raise

        clamped_ttl = int(max(0.0, min(float(min_ttl or 0), self._max_pin_ttl_seconds)))
        resolved_at = self._monotonic()
        target = ResolvedTarget(
            hostname=host,
            port=port,
            pinned_ips=tuple(validated_ips),
            primary_ip=validated_ips[0],
            cname_chain=tuple(cname_chain),
            lab_override=used_lab_override,
            resolved_at=resolved_at,
            expires_at=resolved_at + clamped_ttl,
            ttl_seconds=clamped_ttl,
        )
        self._cache.put(project_id, target)
        return target
