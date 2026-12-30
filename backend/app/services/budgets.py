"""Atomic Redis Lua request budgets, leased concurrency limits, and budget config API service (SPEC.md §8.1–8.2)."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterator

import redis
from redis.exceptions import NoScriptError, RedisError
from sqlalchemy import Connection, Engine, text

from app.schemas.errors import AppError
from app.services.audit import AuditEventInput, AuditWriteError, append_audit_event
from app.services.audit_aggregator import AuditNoiseAggregator
from app.services.projects import _load_project_and_role
from app.services.sessions import ActiveSession, WS_REVOCATION_CHANNEL, require_fresh_step_up, utc_now
from egress_guard.errors import BudgetExceededError, KillSwitchActiveError, StateUnavailableError
from egress_guard.state_provider import BudgetReservation, ConcurrencyLease


class ScopedBudgetExceededError(BudgetExceededError):
    """BudgetExceededError carrying the exact breached budget/concurrency scope label."""

    def __init__(self, message: str, *, scope: str, retry_after_seconds: int = 1) -> None:
        super().__init__(message, retry_after_seconds=retry_after_seconds)
        self.scope = scope

logger = logging.getLogger("breachlab.budgets")

GLOBAL_SCOPE_KEY = "global"
BCFG_GLOBAL_KEY = "bcfg:global"
GLOBAL_KS_KEY = "global:kill_switch"

# SPEC.md §8.1 & §8.2 approved defaults.
DEFAULT_GLOBAL_RPS = 200
DEFAULT_GLOBAL_RPM = 6_000
DEFAULT_GLOBAL_RPD = 500_000
DEFAULT_GLOBAL_BYTES_PER_DAY = 50 * 1024 * 1024 * 1024  # 50 GiB
DEFAULT_GLOBAL_MAX_HTTP_CONN = 200
DEFAULT_GLOBAL_MAX_WS_CONN = 50

DEFAULT_PROJECT_RPS = 50
DEFAULT_PROJECT_RPM = 1_500
DEFAULT_PROJECT_RPD = 100_000
DEFAULT_PROJECT_BYTES_PER_DAY = 10 * 1024 * 1024 * 1024  # 10 GiB
DEFAULT_PROJECT_MAX_HTTP_CONN = 50
DEFAULT_PROJECT_MAX_WS_CONN = 20

DEFAULT_USER_RPS = 20
DEFAULT_USER_RPM = 600
DEFAULT_TARGET_RPS = 10
DEFAULT_TARGET_RPM = 600
DEFAULT_TARGET_MAX_HTTP_CONN = 10
DEFAULT_TARGET_MAX_WS_CONN = 5
DEFAULT_WS_CONN_FRAME_RPS = 30
DEFAULT_WS_PROJECT_FRAME_RPS = 100
DEFAULT_USER_MAX_REPEATER_CONN = 5
DEFAULT_USER_MAX_EXPORT_JOBS = 2
DEFAULT_GLOBAL_MAX_WORKER_JOBS = 10

# Admin hard ceilings (SPEC.md §8.1).
HARD_CEILING_GLOBAL_RPS = 2_000
HARD_CEILING_GLOBAL_RPM = 60_000
HARD_CEILING_GLOBAL_RPD = 5_000_000
HARD_CEILING_GLOBAL_BYTES_PER_DAY = 500 * 1024 * 1024 * 1024  # 500 GiB
HARD_CEILING_GLOBAL_MAX_HTTP_CONN = 1_000
HARD_CEILING_GLOBAL_MAX_WS_CONN = 500

DEFAULT_LEASE_TTL_MS = 30_000
DEFAULT_LEASE_RENEW_INTERVAL_S = 10.0

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}\Z")
_CSV_CFG_PARSE_LUA = """
local function parse_cfg(raw)
  if not raw then return nil end
  local a, b, c, d, e, f = string.match(raw, "^(%d+),(%d+),(%d+),(%d+),(%d+),(%d+)$")
  if not a then return nil end
  return {tonumber(a), tonumber(b), tonumber(c), tonumber(d), tonumber(e), tonumber(f)}
end
"""

# Single-round-trip atomic budget check & commit (check ALL levels BEFORE mutating ANY counter).
# Executed with numkeys=0 so Redis 7 enforces %R~ strictly on GET of kill-switch/bcfg keys
# (Redis 7 treats declared KEYS[] on EVAL as RW, while inner redis.call() checks exact R/W ACLs).
# ARGV: [1]=gks_key, [2]=pks_key, [3]=gcfg_key, [4]=pcfg_key,
#       [5]=mode ('http'|'ws_frame'), [6]=project_id, [7]=user_id, [8]=target_tag, [9]=byte_count, [10]=conn_id,
#       [11]=user_rps, [12]=user_rpm, [13]=target_rps, [14]=target_rpm, [15]=ws_conn_rps, [16]=ws_proj_rps
RESERVE_BUDGET_LUA = (
    _CSV_CFG_PARSE_LUA
    + """
local gks = redis.call('GET', ARGV[1])
if gks ~= '0' then
  return {'KILL_SWITCH', 'global', 0}
end
local pks = redis.call('GET', ARGV[2])
if pks ~= '0' then
  return {'KILL_SWITCH', 'project', 0}
end

local gcfg = parse_cfg(redis.call('GET', ARGV[3]))
if not gcfg then
  return {'STATE_MISSING', 'global_budget_config', 0}
end
local pcfg = parse_cfg(redis.call('GET', ARGV[4]))
if not pcfg then
  return {'STATE_MISSING', 'project_budget_config', 0}
end

local mode = ARGV[5]
local pid = ARGV[6]
local uid = ARGV[7]
local ttag = ARGV[8]
local nbytes = tonumber(ARGV[9])
local conn_id = ARGV[10]
if not nbytes or nbytes < 0 then
  return {'INVALID', 'byte_count', 0}
end
local user_rps = tonumber(ARGV[11])
local user_rpm = tonumber(ARGV[12])
local target_rps = tonumber(ARGV[13])
local target_rpm = tonumber(ARGV[14])
local ws_conn_rps = tonumber(ARGV[15])
local ws_proj_rps = tonumber(ARGV[16])

local t = redis.call('TIME')
local now_sec = tonumber(t[1])
local sec_b = now_sec
local min_b = math.floor(now_sec / 60)
local day_b = math.floor(now_sec / 86400)
local retry_min = math.max(1, 60 - (now_sec % 60))
local retry_day = math.max(1, 86400 - (now_sec % 86400))

-- Build (key, increment, limit, ttl_s, scope_label, retry_after_s) list.
local checks = {}
local function add_check(key, inc, lim, ttl, label, retry)
  checks[#checks + 1] = {key, inc, lim, ttl, label, retry}
end

if mode == 'http' then
  -- Global
  add_check('budget:g:rps:' .. sec_b, 1, gcfg[1], 2, 'global_rps', 1)
  add_check('budget:g:rpm:' .. min_b, 1, gcfg[2], 65, 'global_rpm', retry_min)
  add_check('budget:g:rpd:' .. day_b, 1, gcfg[3], 86460, 'global_rpd', retry_day)
  if nbytes > 0 then
    add_check('budget:g:bytes:' .. day_b, nbytes, gcfg[4], 86460, 'global_bytes_day', retry_day)
  end
  -- Project
  add_check('budget:p:' .. pid .. ':rps:' .. sec_b, 1, math.min(pcfg[1], gcfg[1]), 2, 'project_rps', 1)
  add_check('budget:p:' .. pid .. ':rpm:' .. min_b, 1, math.min(pcfg[2], gcfg[2]), 65, 'project_rpm', retry_min)
  add_check('budget:p:' .. pid .. ':rpd:' .. day_b, 1, math.min(pcfg[3], gcfg[3]), 86460, 'project_rpd', retry_day)
  if nbytes > 0 then
    add_check('budget:p:' .. pid .. ':bytes:' .. day_b, nbytes, math.min(pcfg[4], gcfg[4]), 86460, 'project_bytes_day', retry_day)
  end
  -- User
  add_check('budget:u:' .. uid .. ':rps:' .. sec_b, 1, user_rps, 2, 'user_rps', 1)
  add_check('budget:u:' .. uid .. ':rpm:' .. min_b, 1, user_rpm, 65, 'user_rpm', retry_min)
  -- Target (host, port)
  add_check('budget:t:' .. ttag .. ':rps:' .. sec_b, 1, target_rps, 2, 'target_rps', 1)
  add_check('budget:t:' .. ttag .. ':rpm:' .. min_b, 1, target_rpm, 65, 'target_rpm', retry_min)
elseif mode == 'ws_frame' then
  add_check('budget:wsc:' .. conn_id .. ':rps:' .. sec_b, 1, ws_conn_rps, 2, 'ws_conn_rps', 1)
  add_check('budget:wsp:' .. pid .. ':rps:' .. sec_b, 1, ws_proj_rps, 2, 'ws_project_rps', 1)
  if nbytes > 0 then
    add_check('budget:g:bytes:' .. day_b, nbytes, gcfg[4], 86460, 'global_bytes_day', retry_day)
    add_check('budget:p:' .. pid .. ':bytes:' .. day_b, nbytes, math.min(pcfg[4], gcfg[4]), 86460, 'project_bytes_day', retry_day)
  end
else
  return {'INVALID', 'mode', 0}
end

-- Phase 1: strictly read-only check across ALL levels.
for i = 1, #checks do
  local c = checks[i]
  local cur = tonumber(redis.call('GET', c[1]) or '0')
  if cur + c[2] > c[3] then
    return {'LIMIT', c[5], c[6]}
  end
end

-- Phase 2: commit atomically only when EVERY check succeeded.
for i = 1, #checks do
  local c = checks[i]
  if c[2] > 0 then
    redis.call('INCRBY', c[1], c[2])
    if redis.call('TTL', c[1]) < 0 then
      redis.call('EXPIRE', c[1], c[4])
    end
  end
end

return {'OK', 'ok', 0}
"""
)

# Atomic crash-safe ZSET concurrency lease acquire (executed with numkeys=0 so %R~ stays read-only).
# ARGV: [1]=gks_key, [2]=pks_key, [3]=gcfg_key, [4]=pcfg_key,
#       [5]=check_project_ks ('1'|'0'), [6]=lease_id, [7]=ttl_ms, [8]=kind,
#       [9]=pid, [10]=uid, [11]=ttag, [12]=target_http, [13]=target_ws, [14]=user_rep, [15]=user_exp, [16]=worker_glob
ACQUIRE_LEASE_LUA = (
    _CSV_CFG_PARSE_LUA
    + """
local gks = redis.call('GET', ARGV[1])
if gks ~= '0' then
  return {'KILL_SWITCH', 'global', 0}
end
local check_pks = ARGV[5] == '1'
if check_pks then
  local pks = redis.call('GET', ARGV[2])
  if pks ~= '0' then
    return {'KILL_SWITCH', 'project', 0}
  end
end

local gcfg = parse_cfg(redis.call('GET', ARGV[3]))
if not gcfg then
  return {'STATE_MISSING', 'global_budget_config', 0}
end
local pcfg = nil
if check_pks then
  pcfg = parse_cfg(redis.call('GET', ARGV[4]))
  if not pcfg then
    return {'STATE_MISSING', 'project_budget_config', 0}
  end
end

local lease_id = ARGV[6]
local ttl_ms = tonumber(ARGV[7])
local kind = ARGV[8]
local pid = ARGV[9]
local uid = ARGV[10]
local ttag = ARGV[11]
local t_http = tonumber(ARGV[12])
local t_ws = tonumber(ARGV[13])
local u_rep = tonumber(ARGV[14])
local u_exp = tonumber(ARGV[15])
local w_glob = tonumber(ARGV[16])
if not ttl_ms or ttl_ms < 200 then
  return {'INVALID', 'ttl_ms', 0}
end

local pools = {}
local function add_pool(key, lim, label)
  pools[#pools + 1] = {key, lim, label}
end

if kind == 'http' then
  add_pool('conc:http:global', gcfg[5], 'global_http_conn')
  add_pool('conc:http:proj:' .. pid, math.min(pcfg[5], gcfg[5]), 'project_http_conn')
  add_pool('conc:http:target:' .. ttag, t_http, 'target_http_conn')
elseif kind == 'ws' then
  add_pool('conc:ws:global', gcfg[6], 'global_ws_conn')
  add_pool('conc:ws:proj:' .. pid, math.min(pcfg[6], gcfg[6]), 'project_ws_conn')
  add_pool('conc:ws:target:' .. ttag, t_ws, 'target_ws_conn')
elseif kind == 'repeater' then
  add_pool('conc:repeater:user:' .. uid, u_rep, 'user_repeater_conn')
elseif kind == 'export' then
  add_pool('conc:export:user:' .. uid, u_exp, 'user_export_jobs')
elseif kind == 'worker' then
  add_pool('conc:worker:global', w_glob, 'global_worker_jobs')
else
  return {'INVALID', 'kind', 0}
end

local t = redis.call('TIME')
local now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local exp_ms = now_ms + ttl_ms
local key_ttl_ms = ttl_ms * 2 + 5000

-- Phase 1: prune expired/crashed leases & verify ALL caps before adding ANY lease.
for i = 1, #pools do
  local p = pools[i]
  redis.call('ZREMRANGEBYSCORE', p[1], '-inf', now_ms)
  local cnt = redis.call('ZCARD', p[1])
  if cnt >= p[2] then
    return {'LIMIT', p[3], 1}
  end
end

-- Phase 2: commit lease across ALL pools.
for i = 1, #pools do
  local p = pools[i]
  redis.call('ZADD', p[1], exp_ms, lease_id)
  redis.call('PEXPIRE', p[1], key_ttl_ms)
end

return {'OK', lease_id, exp_ms}
"""
)

# Renew an active lease without resurrecting expired/reaped leases.
# KEYS: list of ZSET pool keys for the lease
# ARGV: [1]=lease_id, [2]=ttl_ms
RENEW_LEASE_LUA = """
local lease_id = ARGV[1]
local ttl_ms = tonumber(ARGV[2])
if not ttl_ms or ttl_ms < 200 then
  return {'INVALID', 'ttl_ms', 0}
end
local t = redis.call('TIME')
local now_ms = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local exp_ms = now_ms + ttl_ms
local key_ttl_ms = ttl_ms * 2 + 5000

for i = 1, #KEYS do
  redis.call('ZREMRANGEBYSCORE', KEYS[i], '-inf', now_ms)
  if not redis.call('ZSCORE', KEYS[i], lease_id) then
    return {'LOST', KEYS[i], 0}
  end
end
for i = 1, #KEYS do
  redis.call('ZADD', KEYS[i], exp_ms, lease_id)
  redis.call('PEXPIRE', KEYS[i], key_ttl_ms)
end
return {'OK', lease_id, exp_ms}
"""

# Idempotent lease release across all ZSET pool keys.
# KEYS: list of ZSET pool keys
# ARGV: [1]=lease_id
RELEASE_LEASE_LUA = """
local lease_id = ARGV[1]
local removed = 0
for i = 1, #KEYS do
  removed = removed + redis.call('ZREM', KEYS[i], lease_id)
end
return removed
"""

_RESERVE_BUDGET_SHA = hashlib.sha1(RESERVE_BUDGET_LUA.encode("utf-8")).hexdigest()
_ACQUIRE_LEASE_SHA = hashlib.sha1(ACQUIRE_LEASE_LUA.encode("utf-8")).hexdigest()
_RENEW_LEASE_SHA = hashlib.sha1(RENEW_LEASE_LUA.encode("utf-8")).hexdigest()
_RELEASE_LEASE_SHA = hashlib.sha1(RELEASE_LEASE_LUA.encode("utf-8")).hexdigest()


def _project_scope_key(project_id: uuid.UUID | str) -> str:
    return f"project:{project_id}"


def _project_cfg_redis_key(project_id: uuid.UUID | str) -> str:
    return f"bcfg:proj:{project_id}"


def _project_ks_redis_key(project_id: uuid.UUID | str) -> str:
    return f"proj:{project_id}:kill_switch"


def _encode_csv_cfg(cfg: "BudgetLimits") -> str:
    return f"{cfg.rps},{cfg.rpm},{cfg.rpd},{cfg.bytes_per_day},{cfg.max_http_conn},{cfg.max_ws_conn}"


def _target_tag(host: str, port: int) -> str:
    norm = f"{host.strip().lower().rstrip('.')}:{int(port)}"
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


def _validate_safe_id(label: str, raw: str) -> str:
    if not _SAFE_ID_RE.fullmatch(raw):
        raise ValueError(f"Invalid {label} identifier for Redis key.")
    return raw


@dataclass(frozen=True, slots=True)
class BudgetLimits:
    rps: int
    rpm: int
    rpd: int
    bytes_per_day: int
    max_http_conn: int
    max_ws_conn: int

    def to_dict(self) -> dict[str, int]:
        return {
            "rps": self.rps,
            "rpm": self.rpm,
            "rpd": self.rpd,
            "bytes_per_day": self.bytes_per_day,
            "max_http_conn": self.max_http_conn,
            "max_ws_conn": self.max_ws_conn,
        }


DEFAULT_GLOBAL_LIMITS = BudgetLimits(
    rps=DEFAULT_GLOBAL_RPS,
    rpm=DEFAULT_GLOBAL_RPM,
    rpd=DEFAULT_GLOBAL_RPD,
    bytes_per_day=DEFAULT_GLOBAL_BYTES_PER_DAY,
    max_http_conn=DEFAULT_GLOBAL_MAX_HTTP_CONN,
    max_ws_conn=DEFAULT_GLOBAL_MAX_WS_CONN,
)

DEFAULT_PROJECT_LIMITS = BudgetLimits(
    rps=DEFAULT_PROJECT_RPS,
    rpm=DEFAULT_PROJECT_RPM,
    rpd=DEFAULT_PROJECT_RPD,
    bytes_per_day=DEFAULT_PROJECT_BYTES_PER_DAY,
    max_http_conn=DEFAULT_PROJECT_MAX_HTTP_CONN,
    max_ws_conn=DEFAULT_PROJECT_MAX_WS_CONN,
)


def _eval_script(rclient: redis.Redis, script: str, sha: str, numkeys: int, *keys_and_args: Any) -> Any:
    """Execute Lua via EVALSHA with transparent EVAL fallback (works with Redis SCRIPT disabled)."""
    try:
        return rclient.evalsha(sha, numkeys, *keys_and_args)
    except NoScriptError:
        return rclient.eval(script, numkeys, *keys_and_args)


def _lease_pool_keys(kind: str, project_id: str, user_id: str, target_hp: tuple[str, int]) -> list[str]:
    if kind == "http":
        return [
            "conc:http:global",
            f"conc:http:proj:{project_id}",
            f"conc:http:target:{_target_tag(target_hp[0], target_hp[1])}",
        ]
    if kind == "ws":
        return [
            "conc:ws:global",
            f"conc:ws:proj:{project_id}",
            f"conc:ws:target:{_target_tag(target_hp[0], target_hp[1])}",
        ]
    if kind == "repeater":
        return [f"conc:repeater:user:{user_id}"]
    if kind == "export":
        return [f"conc:export:user:{user_id}"]
    if kind == "worker":
        return ["conc:worker:global"]
    raise ValueError(f"Unsupported concurrency lease kind: {kind!r}")


class RedisBudgetClient:
    """Fail-closed atomic Redis budget & concurrency client (safe for `breachlab_proxy` ACL)."""

    def __init__(
        self,
        rclient: redis.Redis,
        *,
        user_rps: int = DEFAULT_USER_RPS,
        user_rpm: int = DEFAULT_USER_RPM,
        target_rps: int = DEFAULT_TARGET_RPS,
        target_rpm: int = DEFAULT_TARGET_RPM,
        target_max_http_conn: int = DEFAULT_TARGET_MAX_HTTP_CONN,
        target_max_ws_conn: int = DEFAULT_TARGET_MAX_WS_CONN,
        ws_conn_frame_rps: int = DEFAULT_WS_CONN_FRAME_RPS,
        ws_project_frame_rps: int = DEFAULT_WS_PROJECT_FRAME_RPS,
        user_max_repeater_conn: int = DEFAULT_USER_MAX_REPEATER_CONN,
        user_max_export_jobs: int = DEFAULT_USER_MAX_EXPORT_JOBS,
        global_max_worker_jobs: int = DEFAULT_GLOBAL_MAX_WORKER_JOBS,
        lease_ttl_ms: int = DEFAULT_LEASE_TTL_MS,
        aggregator: AuditNoiseAggregator | None = None,
    ) -> None:
        self._rclient = rclient
        self._user_rps = user_rps
        self._user_rpm = user_rpm
        self._target_rps = target_rps
        self._target_rpm = target_rpm
        self._target_max_http_conn = target_max_http_conn
        self._target_max_ws_conn = target_max_ws_conn
        self._ws_conn_frame_rps = ws_conn_frame_rps
        self._ws_project_frame_rps = ws_project_frame_rps
        self._user_max_repeater_conn = user_max_repeater_conn
        self._user_max_export_jobs = user_max_export_jobs
        self._global_max_worker_jobs = global_max_worker_jobs
        self._lease_ttl_ms = lease_ttl_ms
        self._aggregator = aggregator or AuditNoiseAggregator(window_seconds=60.0)
        self._lease_owners: dict[str, tuple[str, str, str, tuple[str, int]]] = {}
        self._lease_lock = threading.Lock()

    def reserve_http(
        self,
        *,
        project_id: str,
        user_id: str,
        host: str,
        port: int,
        byte_count: int = 0,
    ) -> BudgetReservation:
        return self._reserve(
            mode="http",
            project_id=project_id,
            user_id=user_id,
            host=host,
            port=port,
            byte_count=byte_count,
            conn_id="none",
        )

    def reserve_ws_frame(
        self,
        *,
        project_id: str,
        user_id: str,
        host: str,
        port: int,
        conn_id: str,
        byte_count: int = 0,
    ) -> BudgetReservation:
        return self._reserve(
            mode="ws_frame",
            project_id=project_id,
            user_id=user_id,
            host=host,
            port=port,
            byte_count=byte_count,
            conn_id=conn_id,
        )

    def _reserve(
        self,
        *,
        mode: str,
        project_id: str,
        user_id: str,
        host: str,
        port: int,
        byte_count: int,
        conn_id: str,
    ) -> BudgetReservation:
        pid = _validate_safe_id("project_id", project_id)
        uid = _validate_safe_id("user_id", user_id)
        cid = _validate_safe_id("conn_id", conn_id)
        if byte_count < 0:
            raise ValueError("byte_count must be non-negative.")
        ttag = _target_tag(host, port)
        try:
            res = _eval_script(
                self._rclient,
                RESERVE_BUDGET_LUA,
                _RESERVE_BUDGET_SHA,
                0,
                GLOBAL_KS_KEY,
                _project_ks_redis_key(pid),
                BCFG_GLOBAL_KEY,
                _project_cfg_redis_key(pid),
                mode,
                pid,
                uid,
                ttag,
                int(byte_count),
                cid,
                self._user_rps,
                self._user_rpm,
                self._target_rps,
                self._target_rpm,
                self._ws_conn_frame_rps,
                self._ws_project_frame_rps,
            )
        except RedisError as exc:
            raise StateUnavailableError(f"Budget service unavailable ({type(exc).__name__}).") from exc

        status = str(res[0])
        detail = str(res[1])
        retry_after = int(res[2]) if len(res) > 2 else 1
        if status == "OK":
            return BudgetReservation(allowed=True, scope=None, retry_after_seconds=None)
        if status == "LIMIT":
            return BudgetReservation(allowed=False, scope=detail, retry_after_seconds=max(1, retry_after))
        if status == "KILL_SWITCH":
            raise KillSwitchActiveError(f"Kill switch active or missing ({detail}).")
        raise StateUnavailableError(f"Budget state unavailable ({detail}).")

    def acquire_lease(
        self,
        *,
        project_id: str,
        user_id: str,
        target_hp: tuple[str, int],
        kind: str,
        ttl_ms: int | None = None,
    ) -> ConcurrencyLease:
        effective_ttl = self._lease_ttl_ms if ttl_ms is None else int(ttl_ms)
        pid = _validate_safe_id("project_id", project_id) if project_id else "global"
        uid = _validate_safe_id("user_id", user_id) if user_id else "system"
        check_pks = "1" if kind in {"http", "ws", "repeater"} else "0"
        lease_id = str(uuid.uuid4())
        ttag = _target_tag(target_hp[0], target_hp[1]) if target_hp[0] else "none"
        try:
            res = _eval_script(
                self._rclient,
                ACQUIRE_LEASE_LUA,
                _ACQUIRE_LEASE_SHA,
                0,
                GLOBAL_KS_KEY,
                _project_ks_redis_key(pid),
                BCFG_GLOBAL_KEY,
                _project_cfg_redis_key(pid),
                check_pks,
                lease_id,
                effective_ttl,
                kind,
                pid,
                uid,
                ttag,
                self._target_max_http_conn,
                self._target_max_ws_conn,
                self._user_max_repeater_conn,
                self._user_max_export_jobs,
                self._global_max_worker_jobs,
            )
        except RedisError as exc:
            raise StateUnavailableError(f"Concurrency service unavailable ({type(exc).__name__}).") from exc

        status = str(res[0])
        detail = str(res[1])
        retry_after = int(res[2]) if len(res) > 2 else 1
        if status == "OK":
            lease = ConcurrencyLease(lease_id=lease_id, project_id=pid, target_hp=target_hp, kind=kind)
            with self._lease_lock:
                self._lease_owners[lease_id] = (kind, pid, uid, target_hp)
            return lease
        if status == "LIMIT":
            raise ScopedBudgetExceededError(
                f"Concurrency limit exceeded for {detail}.",
                scope=detail,
                retry_after_seconds=max(1, retry_after),
            )
        if status == "KILL_SWITCH":
            raise KillSwitchActiveError(f"Kill switch active or missing ({detail}).")
        raise StateUnavailableError(f"Concurrency state unavailable ({detail}).")

    def renew_lease(self, lease: ConcurrencyLease, *, ttl_ms: int | None = None) -> bool:
        effective_ttl = self._lease_ttl_ms if ttl_ms is None else int(ttl_ms)
        with self._lease_lock:
            owner = self._lease_owners.get(lease.lease_id)
        if owner is None:
            return False
        kind, pid, uid, target_hp = owner
        keys = _lease_pool_keys(kind, pid, uid, target_hp)
        try:
            res = _eval_script(
                self._rclient,
                RENEW_LEASE_LUA,
                _RENEW_LEASE_SHA,
                len(keys),
                *keys,
                lease.lease_id,
                effective_ttl,
            )
        except RedisError as exc:
            raise StateUnavailableError(f"Concurrency renewal failed ({type(exc).__name__}).") from exc
        if str(res[0]) == "OK":
            return True
        with self._lease_lock:
            self._lease_owners.pop(lease.lease_id, None)
        return False

    def release_lease(self, lease: ConcurrencyLease) -> None:
        with self._lease_lock:
            owner = self._lease_owners.pop(lease.lease_id, None)
        if owner is None:
            return
        kind, pid, uid, target_hp = owner
        keys = _lease_pool_keys(kind, pid, uid, target_hp)
        try:
            _eval_script(
                self._rclient,
                RELEASE_LEASE_LUA,
                _RELEASE_LEASE_SHA,
                len(keys),
                *keys,
                lease.lease_id,
            )
        except RedisError:
            # Lease expires automatically via TTL even if Redis disconnects during release.
            logger.warning("Concurrency lease release failed for kind=%s; relying on TTL expiry.", kind)

    @contextmanager
    def lease_heartbeat(
        self,
        lease: ConcurrencyLease,
        *,
        ttl_ms: int | None = None,
        interval_s: float = DEFAULT_LEASE_RENEW_INTERVAL_S,
    ) -> Iterator[threading.Event]:
        """Keep a concurrency lease alive during long streams/WebSockets; sets `lost_event` if lost."""
        stop_event = threading.Event()
        lost_event = threading.Event()

        def _beat() -> None:
            while not stop_event.wait(interval_s):
                try:
                    ok = self.renew_lease(lease, ttl_ms=ttl_ms)
                except Exception:
                    lost_event.set()
                    return
                if not ok:
                    lost_event.set()
                    return

        thread = threading.Thread(target=_beat, name=f"bl-lease-{lease.lease_id[:8]}", daemon=True)
        thread.start()
        try:
            yield lost_event
        finally:
            stop_event.set()
            thread.join(timeout=2.0)

    def record_budget_exceeded(
        self,
        engine: Engine,
        rclient_publish: redis.Redis | None = None,
        *,
        project_id: uuid.UUID | None,
        target_host: str | None,
        budget_scope: str,
        actor_user_id: uuid.UUID | None = None,
        actor_role: str = "system",
        service_id: str | None = "proxy",
    ) -> bool:
        """Record a 60 s aggregated `budget.exceeded` audit event + live WS update."""
        emit_now, flushed = self._aggregator.record(
            action="budget.exceeded",
            project_id=project_id,
            target_host=target_host,
            reason_code=budget_scope,
            actor_user_id=actor_user_id,
            service_id=service_id,
            actor_role=actor_role,
            actor_ip=None,
            user_agent=None,
            session_id_hash=None,
            target_resource_type="budget",
            target_resource_id=budget_scope,
            outcome="denied",
            lab_override=False,
            metadata={"budget_scope": budget_scope, "target_host": target_host},
        )
        if emit_now or flushed:
            with engine.begin() as conn:
                for rec in flushed:
                    append_audit_event(
                        conn,
                        AuditEventInput(
                            actor_user_id=rec.actor_user_id,
                            service_id=rec.service_id,
                            actor_role=rec.actor_role,
                            project_id=rec.project_id,
                            action=rec.action,
                            target_resource_type=rec.target_resource_type,
                            target_resource_id=rec.target_resource_id,
                            outcome=rec.outcome,
                            reason_code=rec.reason_code,
                            suppressed_count=rec.suppressed_count,
                            metadata=rec.metadata,
                        ),
                    )
                if emit_now:
                    append_audit_event(
                        conn,
                        AuditEventInput(
                            actor_user_id=actor_user_id,
                            service_id=service_id,
                            actor_role=actor_role,
                            project_id=project_id,
                            action="budget.exceeded",
                            target_resource_type="budget",
                            target_resource_id=budget_scope,
                            outcome="denied",
                            reason_code=budget_scope,
                            metadata={"budget_scope": budget_scope, "target_host": target_host},
                        ),
                    )
        if emit_now and rclient_publish is not None and project_id is not None:
            try:
                rclient_publish.publish(
                    WS_REVOCATION_CHANNEL,
                    json.dumps(
                        {
                            "type": "budget_exceeded",
                            "project_id": str(project_id),
                            "budget_scope": budget_scope,
                            "target_host": target_host,
                        },
                        separators=(",", ":"),
                    ),
                )
            except RedisError:
                pass
        return emit_now


class RedisConcurrencyHook:
    """Adapter exposing `RedisBudgetClient` as `egress_guard.state_provider.ConcurrencyHook`."""

    def __init__(self, budget_client: RedisBudgetClient) -> None:
        self._budget = budget_client

    def acquire_slot(
        self,
        *,
        project_id: str,
        user_id: str,
        target_hp: tuple[str, int],
        kind: str,
    ) -> ConcurrencyLease:
        return self._budget.acquire_lease(
            project_id=project_id,
            user_id=user_id,
            target_hp=target_hp,
            kind=kind,
        )

    def renew_slot(self, lease: ConcurrencyLease) -> bool:
        return self._budget.renew_lease(lease)

    def release_slot(self, lease: ConcurrencyLease) -> None:
        self._budget.release_lease(lease)


def _audit_or_503(conn: Connection, event: AuditEventInput) -> None:
    try:
        append_audit_event(conn, event)
    except AuditWriteError as exc:
        raise AppError(
            503,
            "AUDIT_UNAVAILABLE",
            "Action aborted because audit logging is unavailable.",
            retryable=True,
        ) from exc


def _row_to_limits(row: Any) -> BudgetLimits:
    return BudgetLimits(
        rps=int(row.rps),
        rpm=int(row.rpm),
        rpd=int(row.rpd),
        bytes_per_day=int(row.bytes_per_day),
        max_http_conn=int(row.max_http_conn),
        max_ws_conn=int(row.max_ws_conn),
    )


def _validate_limits(limits: BudgetLimits, *, ceiling: BudgetLimits, scope_label: str) -> None:
    if limits.rpm < limits.rps:
        raise AppError(422, "VALIDATION_ERROR", f"{scope_label} rpm must be greater than or equal to rps.")
    if limits.rpd < limits.rpm:
        raise AppError(422, "VALIDATION_ERROR", f"{scope_label} rpd must be greater than or equal to rpm.")
    for field_name in ("rps", "rpm", "rpd", "bytes_per_day", "max_http_conn", "max_ws_conn"):
        val = getattr(limits, field_name)
        cap = getattr(ceiling, field_name)
        if val < 1:
            raise AppError(422, "VALIDATION_ERROR", f"{scope_label} {field_name} must be at least 1.")
        if val > cap:
            raise AppError(
                422,
                "BUDGET_CEILING_EXCEEDED",
                f"{scope_label} {field_name} ({val}) exceeds maximum allowed ceiling ({cap}).",
            )


def _publish_budget_update(rclient: redis.Redis, *, scope_key: str, limits: BudgetLimits, project_id: uuid.UUID | None) -> None:
    try:
        if project_id is None:
            rclient.set(BCFG_GLOBAL_KEY, _encode_csv_cfg(limits))
        else:
            rclient.set(_project_cfg_redis_key(project_id), _encode_csv_cfg(limits))
        rclient.publish(
            WS_REVOCATION_CHANNEL,
            json.dumps(
                {
                    "type": "budget_updated",
                    "scope_key": scope_key,
                    "project_id": str(project_id) if project_id is not None else None,
                    "limits": limits.to_dict(),
                },
                separators=(",", ":"),
            ),
        )
    except Exception as exc:
        raise AppError(
            503,
            "SERVICE_UNAVAILABLE",
            "Budget control channel is temporarily unavailable.",
            retryable=True,
        ) from exc


def hydrate_global_and_projects_to_redis(engine: Engine, rclient: redis.Redis) -> None:
    """Hydrate authoritative kill-switch states and budget configs from PostgreSQL into Redis."""
    with engine.begin() as conn:
        conn.execute(text("SELECT pg_catalog.set_config('app.platform_role', 'admin', true)"))
        g_ks = conn.execute(
            text("SELECT stopped FROM public.kill_switch_state WHERE scope_key = 'global'")
        ).scalar_one_or_none()
        g_bcfg = conn.execute(
            text(
                "SELECT rps, rpm, rpd, bytes_per_day, max_http_conn, max_ws_conn "
                "FROM public.budget_configs WHERE scope_key = 'global'"
            )
        ).one_or_none()
        p_ks_rows = conn.execute(
            text("SELECT scope_key, stopped FROM public.kill_switch_state WHERE scope_key LIKE 'project:%'")
        ).all()
        p_bcfg_rows = conn.execute(
            text(
                "SELECT scope_key, rps, rpm, rpd, bytes_per_day, max_http_conn, max_ws_conn "
                "FROM public.budget_configs WHERE scope_key LIKE 'project:%'"
            )
        ).all()
        project_ids = [
            str(r[0])
            for r in conn.execute(text("SELECT id FROM public.projects WHERE status != 'soft_deleted'")).all()
        ]

    g_limits = _row_to_limits(g_bcfg) if g_bcfg is not None else DEFAULT_GLOBAL_LIMITS
    p_ks_map = {str(r.scope_key): bool(r.stopped) for r in p_ks_rows}
    p_bcfg_map = {str(r.scope_key): _row_to_limits(r) for r in p_bcfg_rows}

    pipe = rclient.pipeline(transaction=True)
    # Fail closed if global kill_switch row is unexpectedly missing -> treat as stopped.
    pipe.set(GLOBAL_KS_KEY, "1" if (g_ks is None or bool(g_ks)) else "0")
    pipe.set(BCFG_GLOBAL_KEY, _encode_csv_cfg(g_limits))
    for pid in project_ids:
        sk = f"project:{pid}"
        pipe.set(_project_ks_redis_key(pid), "1" if p_ks_map.get(sk, False) else "0")
        p_lim = p_bcfg_map.get(sk, DEFAULT_PROJECT_LIMITS)
        pipe.set(_project_cfg_redis_key(pid), _encode_csv_cfg(p_lim))
    pipe.execute()


def sync_project_budget_to_redis(engine: Engine, rclient: redis.Redis, *, project_id: uuid.UUID) -> None:
    """Hydrate a single project's kill-switch and budget config from PostgreSQL into Redis."""
    sk = _project_scope_key(project_id)
    with engine.begin() as conn:
        conn.execute(text("SELECT pg_catalog.set_config('app.platform_role', 'admin', true)"))
        p_ks = conn.execute(
            text("SELECT stopped FROM public.kill_switch_state WHERE scope_key = CAST(:sk AS pg_catalog.text)"),
            {"sk": sk},
        ).scalar_one_or_none()
        p_bcfg = conn.execute(
            text(
                "SELECT rps, rpm, rpd, bytes_per_day, max_http_conn, max_ws_conn "
                "FROM public.budget_configs WHERE scope_key = CAST(:sk AS pg_catalog.text)"
            ),
            {"sk": sk},
        ).one_or_none()
    p_lim = _row_to_limits(p_bcfg) if p_bcfg is not None else DEFAULT_PROJECT_LIMITS
    pipe = rclient.pipeline(transaction=True)
    pipe.set(_project_ks_redis_key(project_id), "1" if bool(p_ks) else "0")
    pipe.set(_project_cfg_redis_key(project_id), _encode_csv_cfg(p_lim))
    pipe.execute()


def _read_current_usage(rclient: redis.Redis, *, project_id: uuid.UUID | None) -> dict[str, Any]:
    try:
        t = rclient.time()
        now_sec = int(t[0])
        min_b = now_sec // 60
        day_b = now_sec // 86400
        if project_id is None:
            vals = rclient.mget(
                f"budget:g:rps:{now_sec}",
                f"budget:g:rpm:{min_b}",
                f"budget:g:rpd:{day_b}",
                f"budget:g:bytes:{day_b}",
            )
            http_c = int(rclient.zcard("conc:http:global") or 0)
            ws_c = int(rclient.zcard("conc:ws:global") or 0)
        else:
            pid = str(project_id)
            vals = rclient.mget(
                f"budget:p:{pid}:rps:{now_sec}",
                f"budget:p:{pid}:rpm:{min_b}",
                f"budget:p:{pid}:rpd:{day_b}",
                f"budget:p:{pid}:bytes:{day_b}",
            )
            http_c = int(rclient.zcard(f"conc:http:proj:{pid}") or 0)
            ws_c = int(rclient.zcard(f"conc:ws:proj:{pid}") or 0)
        return {
            "rps": int(vals[0] or 0),
            "rpm": int(vals[1] or 0),
            "rpd": int(vals[2] or 0),
            "bytes_today": int(vals[3] or 0),
            "active_http_conn": http_c,
            "active_ws_conn": ws_c,
            "available": True,
        }
    except RedisError:
        return {
            "rps": None,
            "rpm": None,
            "rpd": None,
            "bytes_today": None,
            "active_http_conn": None,
            "active_ws_conn": None,
            "available": False,
        }


def get_global_budget(engine: Engine, rclient: redis.Redis) -> dict[str, Any]:
    with engine.begin() as conn:
        row = conn.execute(
            text(
                "SELECT rps, rpm, rpd, bytes_per_day, max_http_conn, max_ws_conn, updated_by, updated_at "
                "FROM public.budget_configs WHERE scope_key = 'global'"
            )
        ).one_or_none()
    limits = _row_to_limits(row) if row is not None else DEFAULT_GLOBAL_LIMITS
    return {
        "scope_key": GLOBAL_SCOPE_KEY,
        "limits": limits.to_dict(),
        "hard_ceilings": {
            "rps": HARD_CEILING_GLOBAL_RPS,
            "rpm": HARD_CEILING_GLOBAL_RPM,
            "rpd": HARD_CEILING_GLOBAL_RPD,
            "bytes_per_day": HARD_CEILING_GLOBAL_BYTES_PER_DAY,
            "max_http_conn": HARD_CEILING_GLOBAL_MAX_HTTP_CONN,
            "max_ws_conn": HARD_CEILING_GLOBAL_MAX_WS_CONN,
        },
        "usage": _read_current_usage(rclient, project_id=None),
        "updated_by": str(row.updated_by) if (row is not None and row.updated_by is not None) else None,
        "updated_at": row.updated_at.isoformat() if (row is not None and row.updated_at is not None) else None,
    }


def update_global_budget(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    limits: BudgetLimits,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    if actor.platform_role != "admin":
        raise AppError(403, "FORBIDDEN", "Administrator access is required.")
    current = now or utc_now()
    require_fresh_step_up(actor, now=current)
    ceiling = BudgetLimits(
        rps=HARD_CEILING_GLOBAL_RPS,
        rpm=HARD_CEILING_GLOBAL_RPM,
        rpd=HARD_CEILING_GLOBAL_RPD,
        bytes_per_day=HARD_CEILING_GLOBAL_BYTES_PER_DAY,
        max_http_conn=HARD_CEILING_GLOBAL_MAX_HTTP_CONN,
        max_ws_conn=HARD_CEILING_GLOBAL_MAX_WS_CONN,
    )
    _validate_limits(limits, ceiling=ceiling, scope_label="global")

    with engine.begin() as conn:
        prev = conn.execute(
            text(
                "SELECT rps, rpm, rpd, bytes_per_day, max_http_conn, max_ws_conn "
                "FROM public.budget_configs WHERE scope_key = 'global' FOR UPDATE"
            )
        ).one_or_none()
        row = conn.execute(
            text(
                """
                INSERT INTO public.budget_configs (
                    scope_key, rps, rpm, rpd, bytes_per_day, max_http_conn, max_ws_conn, updated_by, updated_at
                ) VALUES (
                    'global', :rps, :rpm, :rpd, :bpd, :mhc, :mwc, CAST(:uid AS pg_catalog.uuid), CAST(:now AS pg_catalog.timestamptz)
                )
                ON CONFLICT (scope_key) DO UPDATE
                   SET rps = EXCLUDED.rps,
                       rpm = EXCLUDED.rpm,
                       rpd = EXCLUDED.rpd,
                       bytes_per_day = EXCLUDED.bytes_per_day,
                       max_http_conn = EXCLUDED.max_http_conn,
                       max_ws_conn = EXCLUDED.max_ws_conn,
                       updated_by = EXCLUDED.updated_by,
                       updated_at = EXCLUDED.updated_at
                RETURNING rps, rpm, rpd, bytes_per_day, max_http_conn, max_ws_conn, updated_by, updated_at
                """
            ),
            {
                "rps": limits.rps,
                "rpm": limits.rpm,
                "rpd": limits.rpd,
                "bpd": limits.bytes_per_day,
                "mhc": limits.max_http_conn,
                "mwc": limits.max_ws_conn,
                "uid": str(actor.user_id),
                "now": current,
            },
        ).one()
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                action="budget.updated",
                target_resource_type="budget",
                target_resource_id=GLOBAL_SCOPE_KEY,
                outcome="success",
                metadata={
                    "scope": "global",
                    "before": _row_to_limits(prev).to_dict() if prev is not None else None,
                    "after": limits.to_dict(),
                },
            ),
        )
        _publish_budget_update(rclient, scope_key=GLOBAL_SCOPE_KEY, limits=limits, project_id=None)

    return {
        "scope_key": GLOBAL_SCOPE_KEY,
        "limits": _row_to_limits(row).to_dict(),
        "usage": _read_current_usage(rclient, project_id=None),
        "updated_by": str(row.updated_by),
        "updated_at": row.updated_at.isoformat(),
    }


def get_project_budget(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
) -> dict[str, Any]:
    with engine.begin() as conn:
        _proj, _role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        if actor.platform_role == "auditor":
            raise AppError(403, "FORBIDDEN", "Auditors cannot access project budget counters.")
        sk = _project_scope_key(project_id)
        rows = conn.execute(
            text(
                "SELECT scope_key, rps, rpm, rpd, bytes_per_day, max_http_conn, max_ws_conn, updated_by, updated_at "
                "FROM public.budget_configs WHERE scope_key IN ('global', CAST(:sk AS pg_catalog.text))"
            ),
            {"sk": sk},
        ).all()
    by_key = {str(r.scope_key): r for r in rows}
    g_row = by_key.get(GLOBAL_SCOPE_KEY)
    p_row = by_key.get(sk)
    g_limits = _row_to_limits(g_row) if g_row is not None else DEFAULT_GLOBAL_LIMITS
    p_limits = _row_to_limits(p_row) if p_row is not None else DEFAULT_PROJECT_LIMITS
    return {
        "scope_key": sk,
        "project_id": str(project_id),
        "limits": p_limits.to_dict(),
        "global_limits": g_limits.to_dict(),
        "usage": _read_current_usage(rclient, project_id=project_id),
        "updated_by": str(p_row.updated_by) if (p_row is not None and p_row.updated_by is not None) else None,
        "updated_at": p_row.updated_at.isoformat() if (p_row is not None and p_row.updated_at is not None) else None,
    }


def update_project_budget(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    limits: BudgetLimits,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    if actor.platform_role != "admin":
        raise AppError(403, "FORBIDDEN", "Only Administrators can modify budget limits.")
    current = now or utc_now()
    require_fresh_step_up(actor, now=current)

    with engine.begin() as conn:
        _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        sk = _project_scope_key(project_id)
        g_row = conn.execute(
            text(
                "SELECT rps, rpm, rpd, bytes_per_day, max_http_conn, max_ws_conn "
                "FROM public.budget_configs WHERE scope_key = 'global'"
            )
        ).one_or_none()
        g_limits = _row_to_limits(g_row) if g_row is not None else DEFAULT_GLOBAL_LIMITS
        _validate_limits(limits, ceiling=g_limits, scope_label="project")

        prev = conn.execute(
            text(
                "SELECT rps, rpm, rpd, bytes_per_day, max_http_conn, max_ws_conn "
                "FROM public.budget_configs WHERE scope_key = CAST(:sk AS pg_catalog.text) FOR UPDATE"
            ),
            {"sk": sk},
        ).one_or_none()
        row = conn.execute(
            text(
                """
                INSERT INTO public.budget_configs (
                    scope_key, rps, rpm, rpd, bytes_per_day, max_http_conn, max_ws_conn, updated_by, updated_at
                ) VALUES (
                    CAST(:sk AS pg_catalog.text), :rps, :rpm, :rpd, :bpd, :mhc, :mwc, CAST(:uid AS pg_catalog.uuid), CAST(:now AS pg_catalog.timestamptz)
                )
                ON CONFLICT (scope_key) DO UPDATE
                   SET rps = EXCLUDED.rps,
                       rpm = EXCLUDED.rpm,
                       rpd = EXCLUDED.rpd,
                       bytes_per_day = EXCLUDED.bytes_per_day,
                       max_http_conn = EXCLUDED.max_http_conn,
                       max_ws_conn = EXCLUDED.max_ws_conn,
                       updated_by = EXCLUDED.updated_by,
                       updated_at = EXCLUDED.updated_at
                RETURNING rps, rpm, rpd, bytes_per_day, max_http_conn, max_ws_conn, updated_by, updated_at
                """
            ),
            {
                "sk": sk,
                "rps": limits.rps,
                "rpm": limits.rpm,
                "rpd": limits.rpd,
                "bpd": limits.bytes_per_day,
                "mhc": limits.max_http_conn,
                "mwc": limits.max_ws_conn,
                "uid": str(actor.user_id),
                "now": current,
            },
        ).one()
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="budget.updated",
                target_resource_type="budget",
                target_resource_id=sk,
                outcome="success",
                metadata={
                    "scope": "project",
                    "before": _row_to_limits(prev).to_dict() if prev is not None else None,
                    "after": limits.to_dict(),
                },
            ),
        )
        _publish_budget_update(rclient, scope_key=sk, limits=limits, project_id=project_id)

    return {
        "scope_key": sk,
        "project_id": str(project_id),
        "limits": _row_to_limits(row).to_dict(),
        "global_limits": g_limits.to_dict(),
        "usage": _read_current_usage(rclient, project_id=project_id),
        "updated_by": str(row.updated_by),
        "updated_at": row.updated_at.isoformat(),
    }
