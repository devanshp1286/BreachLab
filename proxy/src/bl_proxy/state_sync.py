"""Redis ACL (`breachlab_proxy`) sync, atomic Lua budgets/leases, caches & zero-loss history engine."""

from __future__ import annotations

import base64
import datetime
import hashlib
import ipaddress
import json
import logging
import queue
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable

import redis
from redis.exceptions import NoScriptError, RedisError

from egress_guard import (
    AuthorizationSnapshot,
    BudgetExceededError,
    ConcurrencyLease,
    KillSwitchActiveError,
    LabTargetEntry,
    PassthroughRule,
    ProjectPolicySnapshot,
    ScopeRule,
    StateUnavailableError,
)

from bl_proxy.ca_store import ProjectCACache
from bl_proxy.config import ProxySettings
from bl_proxy.control_client import ControlPlaneError, InternalControlClient

logger = logging.getLogger("bl_proxy.state")

PUBSUB_CHANNELS = (
    "kill_switch:events",
    "scope:events",
    "authz:events",
    "proxy_creds:revocations",
    "ca:events",
)

GLOBAL_KS_KEY = "global:kill_switch"
BCFG_GLOBAL_KEY = "bcfg:global"
DEFAULT_LEASE_TTL_MS = 30_000
DEFAULT_WS_CONN_FRAME_RPS = 30
DEFAULT_WS_PROJECT_FRAME_RPS = 100

_CSV_CFG_PARSE_LUA = """
local function parse_cfg(raw)
  if not raw then return nil end
  local a, b, c, d, e, f = string.match(raw, "^(%d+),(%d+),(%d+),(%d+),(%d+),(%d+)$")
  if not a then return nil end
  return {tonumber(a), tonumber(b), tonumber(c), tonumber(d), tonumber(e), tonumber(f)}
end
"""

# Executed with numkeys=0 so Redis 7 strictly enforces %R~ on kill-switch & bcfg keys.
RESERVE_BUDGET_LUA = (
    _CSV_CFG_PARSE_LUA
    + """
local gks = redis.call('GET', ARGV[1])
if gks ~= '0' then return {'KILL_SWITCH', 'global', 0} end
local pks = redis.call('GET', ARGV[2])
if pks ~= '0' then return {'KILL_SWITCH', 'project', 0} end
local gcfg = parse_cfg(redis.call('GET', ARGV[3]))
if not gcfg then return {'STATE_MISSING', 'global_budget_config', 0} end
local pcfg = parse_cfg(redis.call('GET', ARGV[4]))
if not pcfg then return {'STATE_MISSING', 'project_budget_config', 0} end
local pid, uid, ttag, nbytes = ARGV[5], ARGV[6], ARGV[7], tonumber(ARGV[8])
local user_rps, user_rpm, target_rps, target_rpm = tonumber(ARGV[9]), tonumber(ARGV[10]), tonumber(ARGV[11]), tonumber(ARGV[12])
if not nbytes or nbytes < 0 then return {'INVALID', 'byte_count', 0} end
local t = redis.call('TIME')
local now_sec = tonumber(t[1])
local min_b = math.floor(now_sec / 60)
local day_b = math.floor(now_sec / 86400)
local retry_min = math.max(1, 60 - (now_sec % 60))
local retry_day = math.max(1, 86400 - (now_sec % 86400))
local checks = {
  {'budget:g:rps:' .. now_sec, 1, gcfg[1], 2, 'global_rps', 1},
  {'budget:g:rpm:' .. min_b, 1, gcfg[2], 65, 'global_rpm', retry_min},
  {'budget:g:rpd:' .. day_b, 1, gcfg[3], 86460, 'global_rpd', retry_day},
  {'budget:p:' .. pid .. ':rps:' .. now_sec, 1, math.min(pcfg[1], gcfg[1]), 2, 'project_rps', 1},
  {'budget:p:' .. pid .. ':rpm:' .. min_b, 1, math.min(pcfg[2], gcfg[2]), 65, 'project_rpm', retry_min},
  {'budget:p:' .. pid .. ':rpd:' .. day_b, 1, math.min(pcfg[3], gcfg[3]), 86460, 'project_rpd', retry_day},
  {'budget:u:' .. uid .. ':rps:' .. now_sec, 1, user_rps, 2, 'user_rps', 1},
  {'budget:u:' .. uid .. ':rpm:' .. min_b, 1, user_rpm, 65, 'user_rpm', retry_min},
  {'budget:t:' .. ttag .. ':rps:' .. now_sec, 1, target_rps, 2, 'target_rps', 1},
  {'budget:t:' .. ttag .. ':rpm:' .. min_b, 1, target_rpm, 65, 'target_rpm', retry_min},
}
if nbytes > 0 then
  checks[#checks + 1] = {'budget:g:bytes:' .. day_b, nbytes, gcfg[4], 86460, 'global_bytes_day', retry_day}
  checks[#checks + 1] = {'budget:p:' .. pid .. ':bytes:' .. day_b, nbytes, math.min(pcfg[4], gcfg[4]), 86460, 'project_bytes_day', retry_day}
end
for i = 1, #checks do
  local c = checks[i]
  local cur = tonumber(redis.call('GET', c[1]) or '0')
  if cur + c[2] > c[3] then return {'LIMIT', c[5], c[6]} end
end
for i = 1, #checks do
  local c = checks[i]
  if c[2] > 0 then
    redis.call('INCRBY', c[1], c[2])
    if redis.call('TTL', c[1]) < 0 then redis.call('EXPIRE', c[1], c[4]) end
  end
end
return {'OK', 'ok', 0}
"""
)

RESERVE_WS_FRAME_LUA = (
    _CSV_CFG_PARSE_LUA
    + """
local gks = redis.call('GET', ARGV[1])
if gks ~= '0' then return {'KILL_SWITCH', 'global', 0} end
local pks = redis.call('GET', ARGV[2])
if pks ~= '0' then return {'KILL_SWITCH', 'project', 0} end
local gcfg = parse_cfg(redis.call('GET', ARGV[3]))
if not gcfg then return {'STATE_MISSING', 'global_budget_config', 0} end
local pcfg = parse_cfg(redis.call('GET', ARGV[4]))
if not pcfg then return {'STATE_MISSING', 'project_budget_config', 0} end
local pid, conn_id, nbytes = ARGV[5], ARGV[6], tonumber(ARGV[7])
local conn_rps, proj_rps = tonumber(ARGV[8]), tonumber(ARGV[9])
if not nbytes or nbytes < 0 then return {'INVALID', 'byte_count', 0} end
local t = redis.call('TIME')
local now_sec = tonumber(t[1])
local day_b = math.floor(now_sec / 86400)
local retry_day = math.max(1, 86400 - (now_sec % 86400))
local checks = {
  {'budget:wsc:' .. conn_id .. ':rps:' .. now_sec, 1, conn_rps, 2, 'ws_conn_rps', 1},
  {'budget:wsp:' .. pid .. ':rps:' .. now_sec, 1, proj_rps, 2, 'ws_project_rps', 1},
}
if nbytes > 0 then
  checks[#checks + 1] = {'budget:g:bytes:' .. day_b, nbytes, gcfg[4], 86460, 'global_bytes_day', retry_day}
  checks[#checks + 1] = {'budget:p:' .. pid .. ':bytes:' .. day_b, nbytes, math.min(pcfg[4], gcfg[4]), 86460, 'project_bytes_day', retry_day}
end
for i = 1, #checks do
  local c = checks[i]
  local cur = tonumber(redis.call('GET', c[1]) or '0')
  if cur + c[2] > c[3] then return {'LIMIT', c[5], c[6]} end
end
for i = 1, #checks do
  local c = checks[i]
  if c[2] > 0 then
    redis.call('INCRBY', c[1], c[2])
    if redis.call('TTL', c[1]) < 0 then redis.call('EXPIRE', c[1], c[4]) end
  end
end
return {'OK', 'ok', 0}
"""
)

ACQUIRE_LEASE_LUA = (
    _CSV_CFG_PARSE_LUA
    + """
local gks = redis.call('GET', ARGV[1])
if gks ~= '0' then return {'KILL_SWITCH', 'global', 0} end
local pks = redis.call('GET', ARGV[2])
if pks ~= '0' then return {'KILL_SWITCH', 'project', 0} end
local gcfg = parse_cfg(redis.call('GET', ARGV[3]))
if not gcfg then return {'STATE_MISSING', 'global_budget_config', 0} end
local pcfg = parse_cfg(redis.call('GET', ARGV[4]))
if not pcfg then return {'STATE_MISSING', 'project_budget_config', 0} end
local lease_id, ttl_ms, pid, ttag, t_cap, kind = ARGV[5], tonumber(ARGV[6]), ARGV[7], ARGV[8], tonumber(ARGV[9]), ARGV[10]
local idx = 5
local prefix = 'conc:http:'
local label = '_http_conn'
if kind == 'ws' then
  idx = 6
  prefix = 'conc:ws:'
  label = '_ws_conn'
end
local pools = {
  {prefix .. 'global', gcfg[idx], 'global' .. label},
  {prefix .. 'proj:' .. pid, math.min(pcfg[idx], gcfg[idx]), 'project' .. label},
  {prefix .. 'target:' .. ttag, t_cap, 'target' .. label},
}
local t = redis.call('TIME')
local now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local exp_ms = now_ms + ttl_ms
local key_ttl_ms = ttl_ms * 2 + 5000
for i = 1, #pools do
  redis.call('ZREMRANGEBYSCORE', pools[i][1], '-inf', now_ms)
  if redis.call('ZCARD', pools[i][1]) >= pools[i][2] then
    return {'LIMIT', pools[i][3], 1}
  end
end
for i = 1, #pools do
  redis.call('ZADD', pools[i][1], exp_ms, lease_id)
  redis.call('PEXPIRE', pools[i][1], key_ttl_ms)
end
return {'OK', lease_id, exp_ms}
"""
)

RENEW_LEASE_LUA = """
local lease_id, ttl_ms = ARGV[1], tonumber(ARGV[2])
local t = redis.call('TIME')
local now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local exp_ms = now_ms + ttl_ms
local key_ttl_ms = ttl_ms * 2 + 5000
for i = 1, #KEYS do
  if not redis.call('ZSCORE', KEYS[i], lease_id) then return 0 end
end
for i = 1, #KEYS do
  redis.call('ZADD', KEYS[i], exp_ms, lease_id)
  redis.call('PEXPIRE', KEYS[i], key_ttl_ms)
end
return 1
"""

RELEASE_LEASE_LUA = """
local lease_id = ARGV[1]
local removed = 0
for i = 1, #KEYS do removed = removed + redis.call('ZREM', KEYS[i], lease_id) end
return removed
"""

_RESERVE_SHA = hashlib.sha1(RESERVE_BUDGET_LUA.encode("utf-8")).hexdigest()
_RESERVE_WS_SHA = hashlib.sha1(RESERVE_WS_FRAME_LUA.encode("utf-8")).hexdigest()
_ACQUIRE_SHA = hashlib.sha1(ACQUIRE_LEASE_LUA.encode("utf-8")).hexdigest()
_RENEW_SHA = hashlib.sha1(RENEW_LEASE_LUA.encode("utf-8")).hexdigest()
_RELEASE_SHA = hashlib.sha1(RELEASE_LEASE_LUA.encode("utf-8")).hexdigest()


def _target_tag(host: str, port: int) -> str:
    return hashlib.sha256(f"{host.strip().lower().rstrip('.')}:{int(port)}".encode("utf-8")).hexdigest()[:16]


def _eval_script(rclient: redis.Redis, script: str, sha: str, numkeys: int, *args: Any) -> Any:
    try:
        return rclient.evalsha(sha, numkeys, *args)
    except NoScriptError:
        return rclient.eval(script, numkeys, *args)


def _parse_iso_utc(raw: str) -> datetime.datetime:
    dt = datetime.datetime.fromisoformat(raw.replace("Z", "+00:00"))
    return dt.replace(tzinfo=datetime.timezone.utc) if dt.tzinfo is None else dt.astimezone(datetime.timezone.utc)


@dataclass(frozen=True, slots=True)
class VerifiedProxyAuth:
    credential_id: str
    user_id: str
    project_id: str
    session_id: str
    platform_role: str
    project_role: str | None
    expires_at: datetime.datetime
    secret_digest: str


@dataclass(frozen=True, slots=True)
class InterceptConfig:
    intercept_http_requests: bool = False
    intercept_http_responses: bool = False
    intercept_ws_messages: bool = False
    queue_soft_cap: int = 100
    queue_hard_cap: int = 500
    hold_timeout_seconds: int = 120


@dataclass(frozen=True, slots=True)
class PolicyRecord:
    snapshot: ProjectPolicySnapshot
    allow_invalid_upstream_tls: bool
    capacity_blocked: bool
    active_ca_id: str | None
    fetched_mono: float
    intercept: InterceptConfig = field(default_factory=InterceptConfig)


@dataclass
class HistoryBeginJob:
    history_id: str
    proxy_secret: str
    project_id: str
    protocol: str
    method: str
    scheme: str
    host: str
    port: int
    raw_url: str
    request_headers: list[tuple[str, str]]
    request_body: bytes
    request_truncated: bool
    tls_version: str | None
    scope_rule_id: str | None
    authz_id: str | None
    lab_override: bool
    done: threading.Event = field(default_factory=threading.Event)
    error: BaseException | None = None
    notify_cb: Callable[[BaseException | None], None] | None = None

    def _finish(self, exc: BaseException | None = None) -> None:
        self.error = exc
        self.done.set()
        if self.notify_cb is not None:
            self.notify_cb(exc)

    def to_payload(self) -> dict[str, Any]:
        return {
            "history_id": self.history_id,
            "protocol": self.protocol,
            "method": self.method,
            "scheme": self.scheme,
            "host": self.host,
            "port": int(self.port),
            "raw_url": self.raw_url[:8192],
            "request_headers": [{"name": k[:128], "value": v[:16384]} for k, v in self.request_headers[:256]],
            "request_body_b64": base64.b64encode(self.request_body).decode("ascii") if self.request_body else None,
            "request_truncated": bool(self.request_truncated),
            "tls_version": self.tls_version[:32] if self.tls_version else None,
            "scope_rule_id": self.scope_rule_id,
            "authz_id": self.authz_id,
            "lab_override": bool(self.lab_override),
        }


@dataclass(frozen=True, slots=True)
class HistoryCompleteJob:
    history_id: str
    proxy_secret: str
    project_id: str
    raw_url: str
    request_body: bytes | None
    request_truncated: bool
    status_code: int | None
    mime_type: str | None
    response_headers: list[tuple[str, str]]
    response_body: bytes
    response_truncated: bool
    duration_ms: int
    tls_version: str | None

    def to_payload(self) -> dict[str, Any]:
        return {
            "history_id": self.history_id,
            "raw_url": self.raw_url[:8192],
            "request_body_b64": base64.b64encode(self.request_body).decode("ascii") if self.request_body else None,
            "request_truncated": bool(self.request_truncated),
            "status_code": self.status_code,
            "mime_type": self.mime_type[:256] if self.mime_type else None,
            "response_headers": [{"name": k[:128], "value": v[:16384]} for k, v in self.response_headers[:256]],
            "response_body_b64": base64.b64encode(self.response_body).decode("ascii") if self.response_body else None,
            "response_truncated": bool(self.response_truncated),
            "duration_ms": max(0, int(self.duration_ms)),
            "tls_version": self.tls_version[:32] if self.tls_version else None,
        }


@dataclass(frozen=True, slots=True)
class WsMessageJob:
    proxy_secret: str
    project_id: str
    history_id: str
    seq_no: int
    direction: str
    opcode: str
    compressed: bool
    payload: bytes

    def to_payload(self) -> dict[str, Any]:
        return {
            "history_id": self.history_id,
            "seq_no": int(self.seq_no),
            "direction": self.direction,
            "opcode": self.opcode,
            "compressed": bool(self.compressed),
            "payload_b64": base64.b64encode(self.payload).decode("ascii") if self.payload else None,
        }


def _build_snapshot(data: dict[str, Any]) -> PolicyRecord:
    pid = str(data["project_id"])
    ks = data.get("kill_switch") or {}
    rules = tuple(
        ScopeRule(
            rule_id=str(r["rule_id"]),
            effect=str(r["effect"]),  # type: ignore[arg-type]
            host_pattern=str(r["host_pattern"]),
            scheme=r.get("scheme"),
            ports=tuple(int(p) for p in (r.get("ports") or ())),
            path_prefix=str(r.get("path_prefix") or "/"),
        )
        for r in (data.get("scope_rules") or ())
    )
    labs = tuple(
        LabTargetEntry(
            entry_id=str(lt["entry_id"]),
            project_id=str(lt["project_id"]),
            cidr=ipaddress.ip_network(str(lt["cidr"]), strict=True),
            ports=frozenset(int(p) for p in lt["ports"]),
            label=str(lt["label"]),
            expires_at=_parse_iso_utc(str(lt["expires_at"])),
        )
        for lt in (data.get("lab_targets") or ())
    )
    pts = tuple(
        PassthroughRule(
            rule_id=str(pt["rule_id"]),
            host_pattern=str(pt["host_pattern"]),
            ports=tuple(int(p) for p in pt["ports"]),
        )
        for pt in (data.get("passthrough_rules") or ())
    )
    authzs = tuple(
        AuthorizationSnapshot(
            authorization_id=str(a["authorization_id"]),
            project_id=pid,
            status=str(a["status"]),
            approved_scope_hash=str(a["approved_scope_hash"]),
            effective_scope_hash=str(a["effective_scope_hash"]),
            start_at=_parse_iso_utc(str(a["start_at"])),
            expires_at=_parse_iso_utc(str(a["expires_at"])),
            allowed_modes=frozenset(str(m) for m in (a.get("allowed_modes") or ())),
        )
        for a in (data.get("authorizations") or ())
    )
    snap = ProjectPolicySnapshot(
        project_id=pid,
        project_stopped=bool(ks.get("project_stopped", True)),
        global_stopped=bool(ks.get("global_stopped", True)),
        current_scope_version=int(data.get("target_scope_version", 0)),
        current_scope_hash=str(data.get("scope_hash") or ""),
        scope_rules=rules,
        lab_targets=labs,
        authorizations=authzs,
        passthrough_rules=pts,
    )
    hist_cap = data.get("history_capacity") or {}
    active_ca = data.get("active_ca") or {}
    ic_raw = data.get("intercept_settings") or {}
    ic_cfg = InterceptConfig(
        intercept_http_requests=bool(ic_raw.get("intercept_http_requests", False)),
        intercept_http_responses=bool(ic_raw.get("intercept_http_responses", False)),
        intercept_ws_messages=bool(ic_raw.get("intercept_ws_messages", False)),
        queue_soft_cap=int(ic_raw.get("queue_soft_cap", 100)),
        queue_hard_cap=int(ic_raw.get("queue_hard_cap", 500)),
        hold_timeout_seconds=int(ic_raw.get("hold_timeout_seconds", 120)),
    )
    return PolicyRecord(
        snapshot=snap,
        allow_invalid_upstream_tls=bool(data.get("allow_invalid_upstream_tls", False)),
        capacity_blocked=bool(hist_cap.get("capacity_blocked", False)),
        active_ca_id=str(active_ca["ca_id"]) if active_ca.get("ca_id") else None,
        fetched_mono=time.monotonic(),
        intercept=ic_cfg,
    )


def _group_by_secret(items: list[Any]) -> dict[str, list[Any]]:
    grouped: dict[str, list[Any]] = {}
    for it in items:
        grouped.setdefault(it.proxy_secret, []).append(it)
    return grouped


def _drain_batch(
    q: queue.Queue[Any],
    *,
    max_size: int,
    coalesce_s: float,
    stop_flag: threading.Event,
) -> tuple[list[Any], bool]:
    """Pull up to max_size items waiting briefly to coalesce bursts into one batch."""
    batch: list[Any] = []
    saw_sentinel = False
    try:
        first = q.get(timeout=0.1)
    except queue.Empty:
        return batch, False
    if first is None:
        return batch, True
    batch.append(first)
    deadline = time.monotonic() + coalesce_s
    while len(batch) < max_size:
        try:
            nxt = q.get_nowait()
        except queue.Empty:
            if stop_flag.is_set():
                break
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            try:
                nxt = q.get(timeout=rem)
            except queue.Empty:
                break
        if nxt is None:
            saw_sentinel = True
            break
        batch.append(nxt)
    return batch, saw_sentinel


class ProxyStateCoordinator:
    """Coordinates auth/policy caches, Redis pub/sub invalidation, budgets, leases, CA RAM cache & zero-loss history."""

    def __init__(
        self,
        settings: ProxySettings,
        control: InternalControlClient,
        ca_cache: ProjectCACache,
        *,
        on_abort_project: Callable[[str, str], int],
        on_abort_all: Callable[[str], int],
        user_rps: int = 20,
        user_rpm: int = 600,
        target_rps: int = 10,
        target_rpm: int = 600,
        target_max_http_conn: int = 10,
        target_max_ws_conn: int = 5,
        ws_conn_frame_rps: int = DEFAULT_WS_CONN_FRAME_RPS,
        ws_project_frame_rps: int = DEFAULT_WS_PROJECT_FRAME_RPS,
    ) -> None:
        self._settings = settings
        self._control = control
        self._ca_cache = ca_cache
        self._on_abort_project = on_abort_project
        self._on_abort_all = on_abort_all
        self._user_rps = user_rps
        self._user_rpm = user_rpm
        self._target_rps = target_rps
        self._target_rpm = target_rpm
        self._target_max_http_conn = target_max_http_conn
        self._target_max_ws_conn = target_max_ws_conn
        self._ws_conn_frame_rps = ws_conn_frame_rps
        self._ws_project_frame_rps = ws_project_frame_rps

        self._redis = redis.Redis(
            host=settings.redis_host,
            port=settings.redis_port,
            username=settings.redis_proxy_username,
            password=settings.redis_proxy_password,
            socket_connect_timeout=2.0,
            socket_timeout=2.0,
            decode_responses=True,
        )
        self._redis_pubsub = redis.Redis(
            host=settings.redis_host,
            port=settings.redis_port,
            username=settings.redis_proxy_username,
            password=settings.redis_proxy_password,
            socket_connect_timeout=2.0,
            socket_timeout=None,
            health_check_interval=2,
            decode_responses=True,
        )

        self._lock = threading.Lock()
        self._auth_cache: dict[str, tuple[VerifiedProxyAuth, float]] = {}
        self._policy_cache: dict[str, tuple[PolicyRecord, float]] = {}
        self._auth_inflight: dict[str, threading.Lock] = {}
        self._policy_inflight: dict[str, threading.Lock] = {}
        self._last_project_secret: dict[str, str] = {}
        self._capacity_blocked: set[str] = set()
        self._lease_keys: dict[str, list[str]] = {}
        self._pubsub_healthy = False
        self._accepting = False
        self._history_unavailable = False
        self._retry_complete: list[HistoryCompleteJob] = []
        self._retry_ws: list[WsMessageJob] = []

        self._stop_event = threading.Event()
        self._drain_event = threading.Event()
        self._begin_q: queue.Queue[HistoryBeginJob | None] = queue.Queue(maxsize=settings.history_begin_queue_size)
        self._complete_q: queue.Queue[HistoryCompleteJob | None] = queue.Queue(maxsize=settings.history_complete_queue_size)
        self._ws_q: queue.Queue[WsMessageJob | None] = queue.Queue(maxsize=settings.history_ws_queue_size)
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        self._stop_event.clear()
        self._drain_event.clear()
        with self._lock:
            self._accepting = True
        ps_thread = threading.Thread(target=self._run_pubsub, name="bl-proxy-pubsub", daemon=True)
        ps_thread.start()
        self._threads.append(ps_thread)
        for i in range(max(1, self._settings.history_begin_workers)):
            t = threading.Thread(target=self._run_begin_worker, name=f"bl-hist-begin-{i}", daemon=True)
            t.start()
            self._threads.append(t)
        for i in range(max(1, self._settings.history_complete_workers)):
            t = threading.Thread(target=self._run_complete_worker, name=f"bl-hist-comp-{i}", daemon=True)
            t.start()
            self._threads.append(t)
        for i in range(max(1, self._settings.history_ws_workers)):
            t = threading.Thread(target=self._run_ws_worker, name=f"bl-hist-ws-{i}", daemon=True)
            t.start()
            self._threads.append(t)
        rec_t = threading.Thread(target=self._run_history_recovery, name="bl-hist-recover", daemon=True)
        rec_t.start()
        self._threads.append(rec_t)

        deadline = time.monotonic() + 3.0
        while not self._pubsub_healthy and time.monotonic() < deadline:
            time.sleep(0.05)

    def stop(self) -> None:
        """Stop accepting new traffic and drain pending begin/complete/WS queues before exit."""
        with self._lock:
            self._accepting = False
        self._drain_event.set()

        drain_deadline = time.monotonic() + max(1.0, self._settings.history_shutdown_drain_s)
        while time.monotonic() < drain_deadline:
            with self._lock:
                retry_empty = (not self._retry_complete) and (not self._retry_ws)
            if self._begin_q.empty() and self._complete_q.empty() and self._ws_q.empty() and retry_empty:
                break
            time.sleep(0.05)

        self._stop_event.set()
        for q, count in (
            (self._begin_q, max(1, self._settings.history_begin_workers)),
            (self._complete_q, max(1, self._settings.history_complete_workers)),
            (self._ws_q, max(1, self._settings.history_ws_workers)),
        ):
            for _ in range(count):
                try:
                    q.put_nowait(None)
                except queue.Full:
                    pass
        for t in self._threads:
            t.join(timeout=3.0)
        self._threads.clear()

        # Fail any begin waiter that never finished before shutdown.
        while True:
            try:
                leftover = self._begin_q.get_nowait()
            except queue.Empty:
                break
            if isinstance(leftover, HistoryBeginJob) and not leftover.done.is_set():
                leftover._finish(ControlPlaneError(503, "HISTORY_UNAVAILABLE", "Proxy is shutting down.", retryable=True))

        try:
            self._redis_pubsub.close()
        except Exception:
            pass
        try:
            self._redis.close()
        except Exception:
            pass

    @property
    def pubsub_healthy(self) -> bool:
        return self._pubsub_healthy

    @property
    def history_healthy(self) -> bool:
        with self._lock:
            return (not self._history_unavailable) and self._accepting

    def check_can_forward(self, project_id: str) -> None:
        """Fail closed BEFORE forwarding if history storage is unavailable, full, or shutting down."""
        with self._lock:
            if not self._accepting or self._history_unavailable:
                raise ControlPlaneError(
                    503,
                    "HISTORY_UNAVAILABLE",
                    "History storage is unavailable; new traffic is blocked fail-closed.",
                    retryable=True,
                )
            if project_id in self._capacity_blocked:
                raise ControlPlaneError(
                    503,
                    "HISTORY_CAPACITY_FULL",
                    "Project history storage is at capacity.",
                    retryable=False,
                )
            has_retry = bool(self._retry_complete) or bool(self._retry_ws)
        if has_retry:
            raise ControlPlaneError(
                503,
                "HISTORY_UNAVAILABLE",
                "History persistence is recovering; new traffic is blocked fail-closed.",
                retryable=True,
            )
        if (
            self._begin_q.full()
            or self._complete_q.qsize() >= self._settings.history_complete_high_water
            or self._ws_q.qsize() >= self._settings.history_ws_high_water
        ):
            raise ControlPlaneError(
                503,
                "HISTORY_QUEUE_FULL",
                "History capture queue is full; new traffic is blocked fail-closed.",
                retryable=True,
            )

    def _run_pubsub(self) -> None:
        while not self._stop_event.is_set():
            pubsub = self._redis_pubsub.pubsub()
            try:
                pubsub.subscribe(*PUBSUB_CHANNELS)
                self._pubsub_healthy = True
                while not self._stop_event.is_set():
                    msg = pubsub.get_message(ignore_subscribe_messages=True, timeout=0.2)
                    if not msg:
                        continue
                    raw = msg.get("data")
                    if not isinstance(raw, str):
                        continue
                    try:
                        event = json.loads(raw)
                    except json.JSONDecodeError:
                        continue
                    self._handle_event(event)
            except Exception as exc:
                self._pubsub_healthy = False
                logger.warning("Proxy Redis pub/sub interrupted (%s); clearing caches fail-closed.", type(exc).__name__)
                self.invalidate_all()
                self._on_abort_all("redis_unavailable")
                time.sleep(0.5)
            finally:
                try:
                    pubsub.close()
                except Exception:
                    pass

    def _handle_event(self, event: dict[str, Any]) -> None:
        etype = str(event.get("type") or "")
        pid = str(event["project_id"]) if event.get("project_id") else None
        if etype == "kill_switch":
            scope_key = str(event.get("scope_key") or "")
            stopped = bool(event.get("stopped", True))
            if scope_key == "global":
                self.invalidate_all()
                if stopped:
                    self._ca_cache.evict_all()
                    count = self._on_abort_all("stop_all_global")
                    self._send_acks_for_all("stop_all_global", count)
            elif scope_key.startswith("project:"):
                proj_id = scope_key[len("project:") :]
                self.invalidate_project(proj_id)
                if stopped:
                    self._ca_cache.evict_project(proj_id)
                    count = self._on_abort_project(proj_id, "stop_all_project")
                    self._send_ack_for_project(proj_id, "stop_all_project", count)
            return
        if etype in {"scope_invalidated", "scope_tightened", "passthrough_updated", "intercept_settings_updated"} and pid:
            self.invalidate_project(pid)
            if etype == "scope_invalidated":
                self._on_abort_project(pid, "scope_invalidated")
            elif etype == "passthrough_updated":
                self._on_abort_project(pid, "passthrough_updated")
            return
        if etype in {"authz_revoked", "authz_expired"} and pid:
            self.invalidate_project(pid)
            self._on_abort_project(pid, etype)
            return
        if etype in {
            "proxy_credential_revoked",
            "project_member_revoked",
            "project_member_updated",
            "project_revoked",
            "user_revoked",
            "session_revoked",
        }:
            if pid:
                self.invalidate_project(pid)
                self._ca_cache.evict_project(pid)
                self._on_abort_project(pid, etype)
            else:
                self.invalidate_all()
                self._ca_cache.evict_all()
                self._on_abort_all(etype)
            return
        if etype == "ca_rotated" and pid:
            self._ca_cache.evict_project(pid)
            self.invalidate_project(pid)
            self._on_abort_project(pid, "ca_rotated")
            return
        if etype == "tls_settings_updated" and pid:
            self.invalidate_project(pid)
            return
        if etype == "history_capacity_updated" and pid:
            blocked = bool(event.get("blocked", True))
            with self._lock:
                if blocked:
                    self._capacity_blocked.add(pid)
                else:
                    self._capacity_blocked.discard(pid)
                self._policy_cache.pop(pid, None)

    def _send_ack_for_project(self, project_id: str, trigger: str, aborted_http: int) -> None:
        with self._lock:
            secret = self._last_project_secret.get(project_id)
        if not secret:
            return
        threading.Thread(target=self._safe_send_ack, args=(secret, trigger, aborted_http), daemon=True).start()

    def _send_acks_for_all(self, trigger: str, aborted_http: int) -> None:
        with self._lock:
            secrets = list(self._last_project_secret.values())
        for sec in secrets:
            threading.Thread(target=self._safe_send_ack, args=(sec, trigger, aborted_http), daemon=True).start()

    def _safe_send_ack(self, secret: str, trigger: str, aborted_http: int) -> None:
        try:
            self._control.send_abort_ack(proxy_secret=secret, trigger=trigger, aborted_http=aborted_http)
        except Exception:
            pass

    def invalidate_project(self, project_id: str) -> None:
        with self._lock:
            self._policy_cache.pop(project_id, None)
            stale_auth = [k for k, (a, _) in self._auth_cache.items() if a.project_id == project_id]
            for k in stale_auth:
                self._auth_cache.pop(k, None)

    def invalidate_all(self) -> None:
        with self._lock:
            self._policy_cache.clear()
            self._auth_cache.clear()

    def try_authenticate_cached(self, proxy_secret: str) -> VerifiedProxyAuth | None:
        if not self._pubsub_healthy:
            raise ControlPlaneError(503, "SERVICE_UNAVAILABLE", "Revocation channel is unavailable.", retryable=True)
        digest = hashlib.sha256(proxy_secret.encode("utf-8")).hexdigest()
        now_mono = time.monotonic()
        with self._lock:
            cached = self._auth_cache.get(digest)
            if cached is not None and (now_mono - cached[1]) < self._settings.auth_cache_ttl_s:
                return cached[0]
        return None

    def try_get_policy_cached(self, project_id: str) -> PolicyRecord | None:
        if not self._pubsub_healthy:
            raise StateUnavailableError("Revocation channel is unavailable.")
        now_mono = time.monotonic()
        with self._lock:
            blocked_local = project_id in self._capacity_blocked
            cached = self._policy_cache.get(project_id)
            if cached is not None and (now_mono - cached[1]) < self._settings.policy_cache_ttl_s:
                rec = cached[0]
                if blocked_local and not rec.capacity_blocked:
                    return PolicyRecord(rec.snapshot, rec.allow_invalid_upstream_tls, True, rec.active_ca_id, rec.fetched_mono, rec.intercept)
                return rec
        return None

    def authenticate(self, proxy_secret: str) -> VerifiedProxyAuth:
        if not self._pubsub_healthy:
            raise ControlPlaneError(503, "SERVICE_UNAVAILABLE", "Revocation channel is unavailable.", retryable=True)
        digest = hashlib.sha256(proxy_secret.encode("utf-8")).hexdigest()
        now_mono = time.monotonic()
        with self._lock:
            cached = self._auth_cache.get(digest)
            if cached is not None and (now_mono - cached[1]) < self._settings.auth_cache_ttl_s:
                return cached[0]
            sf_lock = self._auth_inflight.setdefault(digest, threading.Lock())
        with sf_lock:
            now_mono = time.monotonic()
            with self._lock:
                cached = self._auth_cache.get(digest)
                if cached is not None and (now_mono - cached[1]) < self._settings.auth_cache_ttl_s:
                    return cached[0]
            fetch_started = time.monotonic()
            data = self._control.verify_credential(proxy_secret)
            auth = VerifiedProxyAuth(
                credential_id=str(data["credential_id"]),
                user_id=str(data["user_id"]),
                project_id=str(data["project_id"]),
                session_id=str(data["session_id"]),
                platform_role=str(data["platform_role"]),
                project_role=str(data["project_role"]) if data.get("project_role") else None,
                expires_at=_parse_iso_utc(str(data["expires_at"])),
                secret_digest=digest,
            )
            with self._lock:
                self._auth_cache[digest] = (auth, fetch_started)
                self._last_project_secret[auth.project_id] = proxy_secret
            return auth

    def get_policy(self, proxy_secret: str, project_id: str) -> PolicyRecord:
        if not self._pubsub_healthy:
            raise StateUnavailableError("Revocation channel is unavailable.")
        now_mono = time.monotonic()
        with self._lock:
            blocked_local = project_id in self._capacity_blocked
            cached = self._policy_cache.get(project_id)
            if cached is not None and (now_mono - cached[1]) < self._settings.policy_cache_ttl_s:
                rec = cached[0]
                if blocked_local and not rec.capacity_blocked:
                    return PolicyRecord(rec.snapshot, rec.allow_invalid_upstream_tls, True, rec.active_ca_id, rec.fetched_mono, rec.intercept)
                return rec
            sf_lock = self._policy_inflight.setdefault(project_id, threading.Lock())
        with sf_lock:
            now_mono = time.monotonic()
            with self._lock:
                blocked_local = project_id in self._capacity_blocked
                cached = self._policy_cache.get(project_id)
                if cached is not None and (now_mono - cached[1]) < self._settings.policy_cache_ttl_s:
                    rec = cached[0]
                    if blocked_local and not rec.capacity_blocked:
                        return PolicyRecord(rec.snapshot, rec.allow_invalid_upstream_tls, True, rec.active_ca_id, rec.fetched_mono, rec.intercept)
                    return rec
            fetch_started = time.monotonic()
            data = self._control.get_policy(proxy_secret)
            rec = _build_snapshot(data)
            with self._lock:
                self._policy_cache[project_id] = (rec, fetch_started)
                if rec.capacity_blocked:
                    self._capacity_blocked.add(project_id)
                else:
                    self._capacity_blocked.discard(project_id)
            return rec

    def ensure_project_ca_loaded(self, proxy_secret: str, project_id: str) -> None:
        if self._ca_cache.has_active_ca(project_id):
            return
        mat = self._control.fetch_ca_material(proxy_secret, project_id)
        self._ca_cache.put_ca_material(
            project_id=str(mat["project_id"]),
            ca_id=str(mat["ca_id"]),
            cert_pem=str(mat["cert_pem"]),
            private_key_pem=str(mat["private_key_pem"]),
        )

    def assert_not_stopped_live(self, project_id: str) -> None:
        try:
            g_raw, p_raw = self._redis.mget(GLOBAL_KS_KEY, f"proj:{project_id}:kill_switch")
        except RedisError as exc:
            raise StateUnavailableError("Kill-switch state store unavailable.") from exc
        if g_raw != "0" or p_raw != "0":
            raise KillSwitchActiveError("Stop-All kill switch is active.")

    def reserve_http_budget(self, *, project_id: str, user_id: str, host: str, port: int, byte_count: int) -> None:
        ttag = _target_tag(host, port)
        try:
            res = _eval_script(
                self._redis,
                RESERVE_BUDGET_LUA,
                _RESERVE_SHA,
                0,
                GLOBAL_KS_KEY,
                f"proj:{project_id}:kill_switch",
                BCFG_GLOBAL_KEY,
                f"bcfg:proj:{project_id}",
                project_id,
                user_id,
                ttag,
                max(0, int(byte_count)),
                self._user_rps,
                self._user_rpm,
                self._target_rps,
                self._target_rpm,
            )
        except RedisError as exc:
            raise StateUnavailableError(f"Budget store unavailable ({type(exc).__name__}).") from exc
        status = str(res[0])
        detail = str(res[1])
        retry_after = int(res[2]) if len(res) > 2 else 1
        if status == "OK":
            return
        if status == "LIMIT":
            raise BudgetExceededError(f"Request budget exceeded ({detail}).", retry_after_seconds=max(1, retry_after))
        if status == "KILL_SWITCH":
            raise KillSwitchActiveError("Stop-All kill switch is active.")
        raise StateUnavailableError(f"Budget state missing ({detail}).")

    def reserve_ws_frame_budget(self, *, project_id: str, conn_id: str, byte_count: int) -> None:
        try:
            res = _eval_script(
                self._redis,
                RESERVE_WS_FRAME_LUA,
                _RESERVE_WS_SHA,
                0,
                GLOBAL_KS_KEY,
                f"proj:{project_id}:kill_switch",
                BCFG_GLOBAL_KEY,
                f"bcfg:proj:{project_id}",
                project_id,
                conn_id,
                max(0, int(byte_count)),
                self._ws_conn_frame_rps,
                self._ws_project_frame_rps,
            )
        except RedisError as exc:
            raise StateUnavailableError(f"WS budget store unavailable ({type(exc).__name__}).") from exc
        status = str(res[0])
        detail = str(res[1])
        retry_after = int(res[2]) if len(res) > 2 else 1
        if status == "OK":
            return
        if status == "LIMIT":
            raise BudgetExceededError(f"WebSocket frame budget exceeded ({detail}).", retry_after_seconds=max(1, retry_after))
        if status == "KILL_SWITCH":
            raise KillSwitchActiveError("Stop-All kill switch is active.")
        raise StateUnavailableError(f"WS budget state missing ({detail}).")

    def _acquire_lease(self, *, project_id: str, host: str, port: int, kind: str) -> ConcurrencyLease:
        lease_id = str(uuid.uuid4())
        ttag = _target_tag(host, port)
        cap = self._target_max_ws_conn if kind == "ws" else self._target_max_http_conn
        prefix = "conc:ws:" if kind == "ws" else "conc:http:"
        try:
            res = _eval_script(
                self._redis,
                ACQUIRE_LEASE_LUA,
                _ACQUIRE_SHA,
                0,
                GLOBAL_KS_KEY,
                f"proj:{project_id}:kill_switch",
                BCFG_GLOBAL_KEY,
                f"bcfg:proj:{project_id}",
                lease_id,
                DEFAULT_LEASE_TTL_MS,
                project_id,
                ttag,
                cap,
                kind,
            )
        except RedisError as exc:
            raise StateUnavailableError(f"Concurrency store unavailable ({type(exc).__name__}).") from exc
        status = str(res[0])
        detail = str(res[1])
        if status == "OK":
            keys = [f"{prefix}global", f"{prefix}proj:{project_id}", f"{prefix}target:{ttag}"]
            with self._lock:
                self._lease_keys[lease_id] = keys
            return ConcurrencyLease(lease_id=lease_id, project_id=project_id, target_hp=(host, port), kind=kind)
        if status == "LIMIT":
            raise BudgetExceededError(f"Concurrency limit exceeded ({detail}).", retry_after_seconds=1)
        if status == "KILL_SWITCH":
            raise KillSwitchActiveError("Stop-All kill switch is active.")
        raise StateUnavailableError(f"Concurrency state missing ({detail}).")

    def acquire_http_lease(self, *, project_id: str, host: str, port: int) -> ConcurrencyLease:
        return self._acquire_lease(project_id=project_id, host=host, port=port, kind="http")

    def acquire_ws_lease(self, *, project_id: str, host: str, port: int) -> ConcurrencyLease:
        return self._acquire_lease(project_id=project_id, host=host, port=port, kind="ws")

    def renew_lease(self, lease: ConcurrencyLease | None) -> bool:
        if lease is None:
            return False
        with self._lock:
            keys = self._lease_keys.get(lease.lease_id)
        if not keys:
            return False
        try:
            ok = _eval_script(self._redis, RENEW_LEASE_LUA, _RENEW_SHA, len(keys), *keys, lease.lease_id, DEFAULT_LEASE_TTL_MS)
            return int(ok or 0) == 1
        except RedisError:
            return False

    def release_lease(self, lease: ConcurrencyLease | None) -> None:
        if lease is None:
            return
        with self._lock:
            keys = self._lease_keys.pop(lease.lease_id, None)
        if not keys:
            return
        try:
            _eval_script(self._redis, RELEASE_LEASE_LUA, _RELEASE_SHA, len(keys), *keys, lease.lease_id)
        except RedisError:
            pass

    async def submit_history_begin_async(self, loop: Any, job: HistoryBeginJob) -> None:
        """Non-blocking pre-forward commit wait via asyncio.Future (zero executor thread held)."""
        self.check_can_forward(job.project_id)
        fut = loop.create_future()

        def _notify(exc: BaseException | None) -> None:
            def _resolve() -> None:
                if fut.done():
                    return
                if exc is not None:
                    fut.set_exception(exc)
                else:
                    fut.set_result(None)

            try:
                loop.call_soon_threadsafe(_resolve)
            except RuntimeError:
                pass

        job.notify_cb = _notify
        try:
            self._begin_q.put_nowait(job)
        except queue.Full as exc:
            raise ControlPlaneError(
                503,
                "HISTORY_QUEUE_FULL",
                "History capture queue is full; new traffic is blocked fail-closed.",
                retryable=True,
            ) from exc
        import asyncio

        try:
            await asyncio.wait_for(fut, timeout=self._settings.history_begin_timeout_s)
        except asyncio.TimeoutError as exc:
            self._latch_unavailable("begin_timeout")
            raise ControlPlaneError(
                503,
                "HISTORY_UNAVAILABLE",
                "History persistence timed out; request was not forwarded.",
                retryable=True,
            ) from exc

    def record_history_begin_sync(self, job: HistoryBeginJob) -> None:
        """Durably commit pre-forward request record BEFORE sending upstream; raises on any failure."""
        self.check_can_forward(job.project_id)
        try:
            self._begin_q.put_nowait(job)
        except queue.Full as exc:
            raise ControlPlaneError(
                503,
                "HISTORY_QUEUE_FULL",
                "History capture queue is full; new traffic is blocked fail-closed.",
                retryable=True,
            ) from exc
        if not job.done.wait(timeout=self._settings.history_begin_timeout_s):
            self._latch_unavailable("begin_timeout")
            raise ControlPlaneError(
                503,
                "HISTORY_UNAVAILABLE",
                "History persistence timed out; request was not forwarded.",
                retryable=True,
            )
        if job.error is not None:
            raise job.error

    def _latch_unavailable(self, reason: str) -> None:
        with self._lock:
            changed = not self._history_unavailable
            self._history_unavailable = True
        if changed:
            logger.warning("History capture marked UNAVAILABLE (%s); blocking new traffic fail-closed.", reason)

    def _stash_retry_complete(self, jobs: list[HistoryCompleteJob]) -> None:
        with self._lock:
            self._history_unavailable = True
            for j in jobs:
                if len(self._retry_complete) < self._settings.history_retry_cap:
                    self._retry_complete.append(j)
                else:
                    logger.error("History complete retry buffer full; new traffic remains blocked fail-closed.")

    def _stash_retry_ws(self, jobs: list[WsMessageJob]) -> None:
        with self._lock:
            self._history_unavailable = True
            for j in jobs:
                if len(self._retry_ws) < self._settings.history_retry_cap:
                    self._retry_ws.append(j)
                else:
                    logger.error("WS retry buffer full; new traffic remains blocked fail-closed.")

    def enqueue_history_complete(self, job: HistoryCompleteJob) -> None:
        """Queue response completion for an already-forwarded request; latches fail-closed if saturated."""
        if self._complete_q.qsize() >= self._settings.history_complete_high_water:
            # New traffic is already blocked by check_can_forward; still preserve this in-flight response.
            logger.warning("History complete queue above high-water (%d); backpressure active.", self._complete_q.qsize())
        try:
            self._complete_q.put_nowait(job)
        except queue.Full:
            self._stash_retry_complete([job])

    def enqueue_ws_message(self, job: WsMessageJob) -> None:
        """Queue WS frame persistence; raises ControlPlaneError if unhealthy or full (fail-closed)."""
        with self._lock:
            if not self._accepting or self._history_unavailable:
                raise ControlPlaneError(503, "HISTORY_UNAVAILABLE", "History storage is unavailable.", retryable=True)
        try:
            self._ws_q.put_nowait(job)
        except queue.Full as exc:
            self._latch_unavailable("ws_queue_full")
            raise ControlPlaneError(503, "HISTORY_QUEUE_FULL", "WebSocket history queue is full.", retryable=True) from exc

    def _run_begin_worker(self) -> None:
        while True:
            batch, saw_sentinel = _drain_batch(
                self._begin_q,
                max_size=self._settings.history_begin_batch_size,
                coalesce_s=self._settings.history_begin_coalesce_s,
                stop_flag=self._drain_event,
            )
            if batch:
                for secret, jobs in _group_by_secret(batch).items():
                    try:
                        self._control.persist_history_begin_batch(
                            proxy_secret=secret,
                            items=[j.to_payload() for j in jobs],
                        )
                        for j in jobs:
                            j._finish(None)
                    except ControlPlaneError as exc:
                        if exc.error_code == "HISTORY_CAPACITY_FULL":
                            with self._lock:
                                for j in jobs:
                                    self._capacity_blocked.add(j.project_id)
                        elif exc.status_code >= 500 or exc.retryable:
                            self._latch_unavailable(f"begin_{exc.error_code}")
                        for j in jobs:
                            j._finish(exc)
                    except Exception as exc:
                        self._latch_unavailable(f"begin_{type(exc).__name__}")
                        wrapped = ControlPlaneError(
                            503,
                            "HISTORY_UNAVAILABLE",
                            "History persistence failed; request was not forwarded.",
                            retryable=True,
                        )
                        for j in jobs:
                            j._finish(wrapped)
            if saw_sentinel or (self._stop_event.is_set() and self._begin_q.empty()):
                return

    def _run_complete_worker(self) -> None:
        while True:
            batch, saw_sentinel = _drain_batch(
                self._complete_q,
                max_size=self._settings.history_complete_batch_size,
                coalesce_s=self._settings.history_complete_coalesce_s,
                stop_flag=self._drain_event,
            )
            if batch:
                for secret, jobs in _group_by_secret(batch).items():
                    try:
                        self._control.persist_history_complete_batch(
                            proxy_secret=secret,
                            items=[j.to_payload() for j in jobs],
                        )
                    except ControlPlaneError as exc:
                        if exc.status_code >= 500 or exc.retryable:
                            self._stash_retry_complete(jobs)
                        else:
                            logger.warning("History complete rejected code=%s status=%d", exc.error_code, exc.status_code)
                    except Exception:
                        self._stash_retry_complete(jobs)
            if saw_sentinel or (self._stop_event.is_set() and self._complete_q.empty()):
                return

    def _run_ws_worker(self) -> None:
        while True:
            batch, saw_sentinel = _drain_batch(
                self._ws_q,
                max_size=self._settings.history_ws_batch_size,
                coalesce_s=self._settings.history_complete_coalesce_s,
                stop_flag=self._drain_event,
            )
            if batch:
                for secret, jobs in _group_by_secret(batch).items():
                    try:
                        self._control.persist_ws_messages_batch(
                            proxy_secret=secret,
                            items=[j.to_payload() for j in jobs],
                        )
                    except ControlPlaneError as exc:
                        if exc.status_code >= 500 or exc.retryable:
                            self._stash_retry_ws(jobs)
                        else:
                            logger.warning("WS history batch rejected code=%s status=%d", exc.error_code, exc.status_code)
                    except Exception:
                        self._stash_retry_ws(jobs)
            if saw_sentinel or (self._stop_event.is_set() and self._ws_q.empty()):
                return

    def _run_history_recovery(self) -> None:
        while not self._stop_event.is_set():
            with self._lock:
                needs_check = self._history_unavailable or bool(self._retry_complete) or bool(self._retry_ws)
            if not needs_check:
                self._stop_event.wait(0.25)
                continue

            healthy = False
            try:
                self._control.ping_health()
                healthy = True
            except Exception:
                self._stop_event.wait(0.5)
                continue

            if not healthy:
                continue

            # Drain retry buffers while keeping new traffic blocked until BOTH buffers are completely empty.
            with self._lock:
                comp_batch = self._retry_complete[: self._settings.history_complete_batch_size]
                self._retry_complete = self._retry_complete[len(comp_batch) :]
                ws_batch = self._retry_ws[: self._settings.history_ws_batch_size]
                self._retry_ws = self._retry_ws[len(ws_batch) :]

            failed_comp: list[HistoryCompleteJob] = []
            for secret, jobs in _group_by_secret(comp_batch).items():
                try:
                    self._control.persist_history_complete_batch(
                        proxy_secret=secret,
                        items=[j.to_payload() for j in jobs],
                    )
                except ControlPlaneError as exc:
                    if exc.status_code >= 500 or exc.retryable:
                        failed_comp.extend(jobs)
                except Exception:
                    failed_comp.extend(jobs)

            failed_ws: list[WsMessageJob] = []
            for secret, jobs in _group_by_secret(ws_batch).items():
                try:
                    self._control.persist_ws_messages_batch(
                        proxy_secret=secret,
                        items=[j.to_payload() for j in jobs],
                    )
                except ControlPlaneError as exc:
                    if exc.status_code >= 500 or exc.retryable:
                        failed_ws.extend(jobs)
                except Exception:
                    failed_ws.extend(jobs)

            if failed_comp or failed_ws:
                with self._lock:
                    self._retry_complete = failed_comp + self._retry_complete
                    self._retry_ws = failed_ws + self._retry_ws
                self._stop_event.wait(0.5)
                continue

            with self._lock:
                if (not self._retry_complete) and (not self._retry_ws) and self._history_unavailable:
                    self._history_unavailable = False
                    logger.info("History capture recovered and retry queues drained; resuming new traffic.")
            if not comp_batch and not ws_batch:
                self._stop_event.wait(0.25)
