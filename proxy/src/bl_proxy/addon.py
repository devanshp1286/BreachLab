"""BreachLab isolated mitmproxy addon (Phase 2 Task 6 Part B + zero-loss durable history).

Enforces:
- Mandatory proxy authentication (407 Proxy Authentication Required; zero trust in username)
- HTTP/1.1, HTTPS (RAM-only per-project CA + distinct ECDSA P-256 90 d leaves), HTTP/2,
  WebSocket (`ws`/`wss`), and blind pass-through (`CONNECT`) strictly through `egress_guard`
- Zero unrecorded forwarded requests: pre-forward durable `begin-batch` MUST commit on
  `internal_api:8001` before a single byte leaves for upstream; bounded queues with high-water
  backpressure block new traffic (`503`) whenever full, saving fails, or shutting down
- Pass-through enforces Stop-All, DNS rebinding defense, and ALL blocked ranges with zero
  lab overrides (`lab_targets=()`), zero TLS MITM, zero history storage, zero testability
- WebSocket strips `permessage-deflate`, rejects negotiated compression, enforces 1 MB frames,
  30/s conn & 100/s project frame budgets, 50/20/5 concurrency leases, and <= 5 s termination
- Stop-All (<= 1 s block new via live Redis Lua, <= 5 s hard abort of active sockets)
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import concurrent.futures
import json
import logging
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from egress_guard import (
    AuthorizationError,
    BudgetExceededError,
    ConcurrencyLease,
    EgressGuardError,
    FailClosedStateGuard,
    KillSwitchActiveError,
    ScopeRule,
    ScopeViolationError,
    StateUnavailableError,
    ValidatedDnsResolver,
    canonicalize_url,
    evaluate_passthrough,
    evaluate_scope,
    merge_platform_config,
    validate_http_method,
    validate_request_headers,
    validate_upload_framing,
)
from mitmproxy import http, tls, websocket
from mitmproxy.connection import ConnectionState
from mitmproxy.proxy import layer as base_layer, layers

from bl_proxy.ca_store import ProjectCACache, load_dhparams_readonly
from bl_proxy.config import ProxySettings
from bl_proxy.control_client import ControlPlaneError, InternalControlClient
from bl_proxy.egress_adapter import (
    ProxyDnsBackend,
    bind_client_project,
    build_client_tls_connection,
    build_server_tls_connection,
    force_close_all,
    force_close_conn_id,
    force_close_project,
    install_adapter_hooks,
    issue_ticket,
    set_lease_release_callback,
    unbind_client_conn,
)
from bl_proxy.errors import make_json_error, make_proxy_auth_required
from bl_proxy.state_sync import (
    HistoryBeginJob,
    HistoryCompleteJob,
    PolicyRecord,
    ProxyStateCoordinator,
    VerifiedProxyAuth,
    WsMessageJob,
)

logger = logging.getLogger("bl_proxy.addon")

# Install egress_guard socket, read-only CertStore, and JSON error overrides at import time.
install_adapter_hooks()


@dataclass
class _FlowMeta:
    history_id: str
    proxy_secret: str
    auth: VerifiedProxyAuth
    policy: PolicyRecord
    protocol: str
    scheme: str
    host: str
    port: int
    raw_url: str
    request_headers: list[tuple[str, str]]
    started_mono: float
    scope_rule_id: str | None
    authz_id: str | None
    lab_override: bool
    is_ws: bool
    is_chunked: bool
    policy_tag: tuple[str, str, int, str, str, str, bool]
    resolved_ip: str
    resolved_expires_at: float
    canon_url: Any
    begun: bool = False
    req_chunks: list[bytes] = field(default_factory=list)
    req_bytes_seen: int = 0
    req_truncated: bool = False
    resp_chunks: list[bytes] = field(default_factory=list)
    resp_bytes_seen: int = 0
    resp_truncated: bool = False
    ws_lease: ConcurrencyLease | None = None
    intercept_http_requests: bool = False
    intercept_http_responses: bool = False


INTERCEPT_ENVELOPE_CONTENT_TYPE = "application/vnd.breachlab.intercept+json"
_INTERCEPT_POLL_S = 0.12
_RESP_TOKEN_CHARS = frozenset("!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")


@dataclass
class _WsConnState:
    conn_id: str
    history_id: str
    proxy_secret: str
    project_id: str
    user_id: str
    host: str
    port: int
    canon_url: Any
    pin_expires_at: float
    lease: ConcurrencyLease | None
    last_renew_mono: float
    seq_no: int = 0


@dataclass
class _PassthroughState:
    conn_id: str
    proxy_secret: str
    project_id: str
    host: str
    port: int
    pin_expires_at: float


class _LivePolicyProvider:
    """Adapter exposing ProxyStateCoordinator policy snapshots to egress_guard.FailClosedStateGuard."""

    def __init__(self, get_record_fn: Any) -> None:
        self._get_record_fn = get_record_fn

    def is_stopped(self, project_id: str) -> bool:
        rec: PolicyRecord = self._get_record_fn(project_id)
        return rec.snapshot.project_stopped or rec.snapshot.global_stopped

    def get_policy_snapshot(self, project_id: str) -> Any:
        rec: PolicyRecord = self._get_record_fn(project_id)
        return rec.snapshot

    def reserve_budget(self, project_id: str, user_id: str, host: str, port: int, byte_count: int) -> Any:
        from egress_guard import BudgetReservation

        return BudgetReservation(allowed=True)


def _extract_proxy_secret(flow: http.HTTPFlow) -> str | None:
    vals = [v.decode("latin-1") for k, v in flow.request.headers.fields if k.lower() == b"proxy-authorization"]
    if len(vals) != 1:
        return None
    raw = vals[0].strip()
    if " " not in raw:
        return None
    scheme, cred = raw.split(" ", 1)
    if scheme.lower() != "basic":
        return None
    try:
        decoded = base64.b64decode(cred.strip(), validate=True).decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    if ":" not in decoded:
        return None
    _ignored_user, secret = decoded.split(":", 1)
    secret = secret.strip()
    if not secret or len(secret) > 256:
        return None
    return secret


def _connect_target_might_be_in_scope(host: str, port: int, rules: tuple[Any, ...]) -> bool:
    """Allow CONNECT when at least one include rule matches (https/wss, host, port) and no root '/' exclude blocks it."""
    broad_rules: list[ScopeRule] = []
    for r in rules:
        eff_scheme = None if r.scheme in (None, "any") else ("https" if r.scheme == "wss" else r.scheme)
        if r.effect == "include":
            broad_rules.append(
                ScopeRule(
                    rule_id=r.rule_id,
                    effect="include",
                    host_pattern=r.host_pattern,
                    scheme=eff_scheme,
                    ports=r.ports,
                    path_prefix="/",
                )
            )
        elif r.effect == "exclude" and (r.path_prefix or "/") == "/":
            broad_rules.append(
                ScopeRule(
                    rule_id=r.rule_id,
                    effect="exclude",
                    host_pattern=r.host_pattern,
                    scheme=eff_scheme,
                    ports=r.ports,
                    path_prefix="/",
                )
            )
    if not broad_rules:
        return False
    canon = canonicalize_url(f"https://{host}:{port}/")
    try:
        dec = evaluate_scope(canon, broad_rules)
        return dec.allowed
    except ScopeViolationError:
        return False


def _matches_passthrough_host_port(host: str, port: int, rules: tuple[Any, ...]) -> bool:
    h = host.lower().rstrip(".")
    for r in rules:
        if port not in r.ports:
            continue
        pat = r.host_pattern.lower().rstrip(".")
        if pat.startswith("*."):
            suffix = pat[1:]  # ".example.com"
            if h.endswith(suffix) and len(h) > len(suffix):
                return True
        elif h == pat:
            return True
    return False


def _strip_mitmproxy_headers(headers: http.Headers) -> None:
    if "server" in headers and "mitmproxy" in headers["server"].lower():
        del headers["server"]


class BreachLabProxyAddon:
    def __init__(self, settings: ProxySettings | None = None) -> None:
        self._settings = settings or ProxySettings.load()
        self._ca_cache = ProjectCACache(idle_ttl_s=self._settings.ca_idle_ttl_s)
        self._control = InternalControlClient(self._settings)
        self._state = ProxyStateCoordinator(
            self._settings,
            self._control,
            self._ca_cache,
            on_abort_project=lambda pid, reason: self._abort_project_all(pid, reason=reason),
            on_abort_all=lambda reason: self._abort_everything(reason=reason),
        )
        set_lease_release_callback(self._state.release_lease)
        self._dns = ValidatedDnsResolver(ProxyDnsBackend(self._settings.lab_dns_overrides))
        self._platform_cfg = merge_platform_config(
            extra_hosts=self._settings.platform_self_hosts,
            extra_cidrs=self._settings.platform_reserved_cidrs,
            discover_local=True,
        )
        self._dhparams = load_dhparams_readonly(Path("/etc/breachlab/mitm_conf/mitmproxy-dhparam.pem"))

        self._conn_secret: dict[str, str] = {}
        self._conn_auth: dict[str, VerifiedProxyAuth] = {}
        self._conn_hp: dict[str, tuple[str, int]] = {}
        self._srv_policy_tag: dict[str, tuple[str, str, int, str, str, str, bool]] = {}
        self._flow_meta: dict[str, _FlowMeta] = {}
        self._pending_ws_meta: dict[str, _FlowMeta] = {}
        self._active_ws: dict[str, _WsConnState] = {}
        self._passthrough_conns: dict[str, _PassthroughState] = {}
        self._held_cancels: dict[str, list[tuple[str, threading.Event]]] = {}
        self._held_lock = threading.Lock()
        self._watcher_task: asyncio.Task[None] | None = None
        self._executor: concurrent.futures.ThreadPoolExecutor | None = None

    def _abort_project_all(self, project_id: str, *, reason: str = "unspecified") -> int:
        with self._held_lock:
            entries = list(self._held_cancels.get(project_id, ()))
        for _cid, ev in entries:
            ev.set()
        pt_removed = 0
        for cid, pt in list(self._passthrough_conns.items()):
            if pt.project_id == project_id:
                self._passthrough_conns.pop(cid, None)
                pt_removed += 1
        closed = force_close_project(project_id)
        if pt_removed > 0:
            logger.warning("PT_CLOSED source=pubsub reason=%s count=%d", reason, pt_removed)
        return closed

    def _abort_everything(self, *, reason: str = "unspecified") -> int:
        with self._held_lock:
            for entries in self._held_cancels.values():
                for _cid, ev in entries:
                    ev.set()
        pt_removed = len(self._passthrough_conns)
        self._passthrough_conns.clear()
        closed = force_close_all()
        if pt_removed > 0:
            logger.warning("PT_CLOSED source=pubsub reason=%s count=%d", reason, pt_removed)
        return closed

    def _cancel_conn_intercepts(self, conn_id: str) -> None:
        with self._held_lock:
            for entries in self._held_cancels.values():
                for cid, ev in entries:
                    if cid == conn_id:
                        ev.set()

    def running(self) -> None:
        self._state.start()
        try:
            loop = asyncio.get_running_loop()
            self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=64, thread_name_prefix="bl-mitm-exec")
            loop.set_default_executor(self._executor)
            self._watcher_task = loop.create_task(self._watch_live_connections())
        except RuntimeError:
            self._watcher_task = None

    def done(self) -> None:
        if self._watcher_task is not None:
            self._watcher_task.cancel()
            self._watcher_task = None
        self._abort_everything()
        self._state.stop()
        self._control.close()
        self._ca_cache.evict_all()
        if self._executor is not None:
            self._executor.shutdown(wait=False)
            self._executor = None

    async def _await_intercept_decision(
        self,
        *,
        conn_id: str,
        proxy_secret: str,
        project_id: str,
        item_kind: str,
        method: str | None,
        target_host: str,
        target_port: int,
        scheme: str,
        raw_url: str,
        scope_hash: str,
        authz_id: str | None,
        lab_override: bool,
        envelope: dict[str, Any],
        hold_timeout_s: int,
    ) -> tuple[bool, dict[str, Any] | None, str, int, str]:
        """Hold an HTTP/WS item encrypted in backend until Forward/Drop/Timeout/Stop-All (fail-closed)."""
        loop = asyncio.get_running_loop()
        raw_bytes = json.dumps(envelope, separators=(",", ":"), sort_keys=True).encode("utf-8")
        cancel_ev = threading.Event()
        with self._held_lock:
            self._held_cancels.setdefault(project_id, []).append((conn_id, cancel_ev))
        try:
            try:
                enq = await loop.run_in_executor(
                    None,
                    lambda: self._control.enqueue_intercept_item(
                        proxy_secret=proxy_secret,
                        item_kind=item_kind,
                        method=method,
                        target_host=target_host,
                        target_port=target_port,
                        scheme=scheme,
                        raw_url=raw_url,
                        scope_hash_at_capture=scope_hash,
                        authz_id=authz_id,
                        lab_override=lab_override,
                        content_type=INTERCEPT_ENVELOPE_CONTENT_TYPE,
                        payload_bytes=raw_bytes,
                    ),
                )
            except ControlPlaneError as exc:
                return False, None, exc.error_code, (exc.status_code if exc.status_code in (403, 409, 413, 422, 503) else 503), exc.message
            except Exception:
                return False, None, "INTERCEPT_UNAVAILABLE", 503, "Intercept queue unavailable; item dropped fail-closed."

            item_id = str(enq["item_id"])
            deadline = time.monotonic() + max(5.0, float(hold_timeout_s) + 2.0)
            while time.monotonic() < deadline:
                if cancel_ev.is_set():
                    return False, None, "KILL_SWITCH_ACTIVE", 503, "Intercepted item aborted by policy or Stop-All."
                try:
                    await loop.run_in_executor(None, self._state.assert_not_stopped_live, project_id)
                    dec = await loop.run_in_executor(
                        None,
                        lambda: self._control.get_intercept_decision(proxy_secret=proxy_secret, item_id=item_id),
                    )
                except ControlPlaneError as exc:
                    return False, None, exc.error_code, (407 if exc.status_code == 401 else 503), exc.message
                except KillSwitchActiveError:
                    return False, None, "KILL_SWITCH_ACTIVE", 503, "Stop-All engaged; intercepted item dropped."
                except Exception:
                    return False, None, "INTERCEPT_UNAVAILABLE", 503, "Intercept state unavailable; item dropped fail-closed."

                decision = str(dec.get("decision") or "")
                st = str(dec.get("status") or "")
                if decision == "forward":
                    raw_b64 = dec.get("payload_b64")
                    if not isinstance(raw_b64, str):
                        return False, None, "INTERCEPT_INVALID", 503, "Missing forwarded intercept payload."
                    try:
                        decoded = base64.b64decode(raw_b64, validate=True)
                        parsed = json.loads(decoded.decode("utf-8"))
                        if not isinstance(parsed, dict):
                            raise ValueError("not dict")
                        return True, parsed, "FORWARDED", 200, ""
                    except Exception:
                        return False, None, "INTERCEPT_INVALID", 503, "Malformed forwarded intercept payload."
                if decision == "drop":
                    code = "KILL_SWITCH_ACTIVE" if st == "kill_switch_dropped" else ("INTERCEPT_EXPIRED" if st == "expired_dropped" else "INTERCEPT_DROPPED")
                    return False, None, code, 503, "Intercepted item was dropped."
                await asyncio.sleep(_INTERCEPT_POLL_S)
            return False, None, "INTERCEPT_EXPIRED", 503, "Intercept hold timed out; item dropped fail-closed."
        finally:
            with self._held_lock:
                lst = self._held_cancels.get(project_id)
                if lst:
                    self._held_cancels[project_id] = [(c, e) for c, e in lst if e is not cancel_ev]
                    if not self._held_cancels[project_id]:
                        self._held_cancels.pop(project_id, None)

    def _submit_egress_blocked_audit(self, proxy_secret: str, *, host: str, reason_code: str, lab_override: bool) -> None:
        try:
            self._control.submit_audit(
                proxy_secret=proxy_secret,
                action="egress.blocked",
                target_resource_type="proxy_intercept",
                outcome="denied",
                reason_code=reason_code,
                target_host=host,
                lab_override=lab_override,
            )
        except Exception:
            pass

    async def _watch_live_connections(self) -> None:
        """Re-validate idle WebSockets & pass-through tunnels every 0.25 s (<= 5 s SLA)."""
        loop = asyncio.get_running_loop()
        while True:
            try:
                await asyncio.sleep(0.25)
                ws_items = list(self._active_ws.values())
                pt_items = list(self._passthrough_conns.values())
                if ws_items or pt_items:
                    await loop.run_in_executor(None, self._check_live_batch, ws_items, pt_items)
            except asyncio.CancelledError:
                return
            except Exception as exc:
                logger.warning("Live connection watcher error type=%s", type(exc).__name__)

    def _check_one_ws(self, ws: _WsConnState, now_mono: float) -> None:
        try:
            self._state.assert_not_stopped_live(ws.project_id)
            self._state.authenticate(ws.proxy_secret)
            pol = self._state.get_policy(ws.proxy_secret, ws.project_id)
            if _matches_passthrough_host_port(ws.host, ws.port, pol.snapshot.passthrough_rules):
                raise ScopeViolationError("Target moved to pass-through list.")
            guard = FailClosedStateGuard(_LivePolicyProvider(lambda _pid, p=pol: p))
            guard.assert_authorized(pol.snapshot, mode="proxy")
            evaluate_scope(ws.canon_url, pol.snapshot.scope_rules)
            if now_mono >= ws.pin_expires_at:
                res = self._dns.resolve_and_validate(
                    ws.host,
                    ws.port,
                    project_id=ws.project_id,
                    platform_config=self._platform_cfg,
                    lab_targets=pol.snapshot.lab_targets,
                    bypass_cache=True,
                )
                ws.pin_expires_at = res.expires_at
            if ws.lease is not None and (time.monotonic() - ws.last_renew_mono) >= 10.0:
                if not self._state.renew_lease(ws.lease):
                    raise StateUnavailableError("WebSocket lease could not be renewed.")
                ws.last_renew_mono = time.monotonic()
        except Exception as exc:
            logger.info("Closing live WebSocket conn=%s reason=%s", ws.conn_id[:8], type(exc).__name__)
            self._active_ws.pop(ws.conn_id, None)
            self._state.release_lease(ws.lease)
            force_close_conn_id(ws.conn_id)

    def _check_one_pt(self, pt: _PassthroughState, now_mono: float) -> None:
        try:
            self._state.assert_not_stopped_live(pt.project_id)
            self._state.authenticate(pt.proxy_secret)
            pol = self._state.get_policy(pt.proxy_secret, pt.project_id)
            guard = FailClosedStateGuard(_LivePolicyProvider(lambda _pid, p=pol: p))
            evaluate_passthrough(
                pt.host,
                pt.port,
                project_id=pt.project_id,
                rules=pol.snapshot.passthrough_rules,
                state_guard=guard,
                dns_resolver=self._dns,
                platform_config=self._platform_cfg,
            )
            if now_mono >= pt.pin_expires_at:
                res = self._dns.resolve_and_validate(
                    pt.host,
                    pt.port,
                    project_id=pt.project_id,
                    platform_config=self._platform_cfg,
                    lab_targets=(),
                    bypass_cache=True,
                )
                pt.pin_expires_at = res.expires_at
        except Exception as exc:
            logger.warning("PT_CLOSED source=cache_expiry reason=%s", type(exc).__name__)
            self._passthrough_conns.pop(pt.conn_id, None)
            force_close_conn_id(pt.conn_id)

    def _check_live_batch(self, ws_items: list[_WsConnState], pt_items: list[_PassthroughState]) -> None:
        now_mono = self._dns.monotonic()
        total = len(ws_items) + len(pt_items)
        if total <= 1:
            for ws in ws_items:
                self._check_one_ws(ws, now_mono)
            for pt in pt_items:
                self._check_one_pt(pt, now_mono)
            return
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, total)) as ex:
            futs = [ex.submit(self._check_one_ws, ws, now_mono) for ws in ws_items]
            futs.extend(ex.submit(self._check_one_pt, pt, now_mono) for pt in pt_items)
            for f in futs:
                try:
                    f.result()
                except Exception:
                    pass

    def _error_from_control(self, exc: ControlPlaneError) -> http.Response:
        if exc.status_code == 401:
            return make_proxy_auth_required()
        return make_json_error(
            exc.status_code if exc.status_code in (400, 403, 404, 413, 422, 429, 502, 503, 504) else 503,
            exc.error_code,
            exc.message,
            retryable=exc.retryable,
        )

    def _error_from_egress(self, exc: EgressGuardError) -> http.Response:
        return make_json_error(
            exc.http_status,
            exc.error_code,
            exc.message,
            retryable=exc.retryable,
            retry_after_seconds=exc.retry_after_seconds,
        )

    def next_layer(self, data: base_layer.NextLayer) -> None:
        """Route approved pass-through CONNECT tunnels through TCPLayer(ignore=True) (zero TLS MITM/history)."""
        cid = data.context.client.id
        if cid in self._passthrough_conns:
            data.layer = layers.TCPLayer(data.context, ignore=True)

    async def http_connect(self, flow: http.HTTPFlow) -> None:
        cid = flow.client_conn.id
        secret = _extract_proxy_secret(flow)
        if not secret:
            flow.response = make_proxy_auth_required()
            return

        loop = asyncio.get_running_loop()
        try:
            auth = self._state.try_authenticate_cached(secret)
            if auth is None:
                auth = await loop.run_in_executor(None, self._state.authenticate, secret)
            policy = self._state.try_get_policy_cached(auth.project_id)
            if policy is None:
                policy = await loop.run_in_executor(None, self._state.get_policy, secret, auth.project_id)
        except ControlPlaneError as exc:
            flow.response = self._error_from_control(exc)
            return
        except EgressGuardError as exc:
            flow.response = self._error_from_egress(exc)
            return
        except Exception:
            flow.response = make_json_error(503, "SERVICE_UNAVAILABLE", "Proxy policy service is unavailable.", retryable=True)
            return

        if "proxy-authorization" in flow.request.headers:
            del flow.request.headers["proxy-authorization"]
        if "proxy-connection" in flow.request.headers:
            del flow.request.headers["proxy-connection"]

        host = (flow.request.host or "").lower().rstrip(".")
        port = int(flow.request.port or 0)
        if not host or not (1 <= port <= 65535):
            flow.response = make_json_error(400, "INVALID_URL", "Invalid CONNECT target host or port.")
            return

        # Task 6 Part B: approved pass-through blind tunnel via egress_guard (lab_targets=() — ZERO bypass!).
        if _matches_passthrough_host_port(host, port, policy.snapshot.passthrough_rules):
            try:
                await loop.run_in_executor(None, self._state.assert_not_stopped_live, auth.project_id)
                guard = FailClosedStateGuard(_LivePolicyProvider(lambda _pid: policy))
                pt_dec = await loop.run_in_executor(
                    None,
                    lambda: evaluate_passthrough(
                        host,
                        port,
                        project_id=auth.project_id,
                        rules=policy.snapshot.passthrough_rules,
                        state_guard=guard,
                        dns_resolver=self._dns,
                        platform_config=self._platform_cfg,
                    ),
                )
                resolved_pt = await loop.run_in_executor(
                    None,
                    lambda: self._dns.resolve_and_validate(
                        pt_dec.host,
                        pt_dec.port,
                        project_id=auth.project_id,
                        platform_config=self._platform_cfg,
                        lab_targets=(),
                    ),
                )
            except EgressGuardError as exc:
                flow.response = self._error_from_egress(exc)
                return
            except Exception as exc:
                logger.warning("Proxy pass-through validation failed closed type=%s", type(exc).__name__)
                flow.response = make_json_error(503, "SERVICE_UNAVAILABLE", "Pass-through validation failed closed.", retryable=True)
                return

            self._conn_secret[cid] = secret
            self._conn_auth[cid] = auth
            self._conn_hp[cid] = (pt_dec.host, pt_dec.port)
            self._passthrough_conns[cid] = _PassthroughState(
                conn_id=cid,
                proxy_secret=secret,
                project_id=auth.project_id,
                host=pt_dec.host,
                port=pt_dec.port,
                pin_expires_at=resolved_pt.expires_at,
            )
            bind_client_project(cid, auth.project_id)
            issue_ticket(
                project_id=auth.project_id,
                host=host,
                port=port,
                pinned_ip=pt_dec.pinned_ip,
                mode="passthrough",
                allow_invalid_upstream_tls=False,
                lease=None,
            )
            return

        # Normal scoped MITM CONNECT: fail closed on Stop-All, history health/capacity, scope, or authz BEFORE 200.
        try:
            await loop.run_in_executor(None, self._state.assert_not_stopped_live, auth.project_id)
            self._state.check_can_forward(auth.project_id)
            guard = FailClosedStateGuard(_LivePolicyProvider(lambda _pid: policy))
            guard.assert_authorized(policy.snapshot, mode="proxy")
            canonicalize_url(f"https://{host}:{port}/")
            if not _connect_target_might_be_in_scope(host, port, policy.snapshot.scope_rules):
                flow.response = make_json_error(403, "SCOPE_VIOLATION", "Target is outside the authorized project scope.")
                return
            await loop.run_in_executor(None, self._state.ensure_project_ca_loaded, secret, auth.project_id)
        except ControlPlaneError as exc:
            flow.response = self._error_from_control(exc)
            return
        except EgressGuardError as exc:
            flow.response = self._error_from_egress(exc)
            return
        except Exception as exc:
            logger.warning("Proxy CONNECT validation failed closed type=%s", type(exc).__name__)
            flow.response = make_json_error(503, "SERVICE_UNAVAILABLE", "Proxy policy validation failed closed.", retryable=True)
            return

        self._conn_secret[cid] = secret
        self._conn_auth[cid] = auth
        self._conn_hp[cid] = (host, port)
        bind_client_project(cid, auth.project_id)

    def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        # Never sniff upstream cert before egress_guard policy checks.
        data.establish_server_tls_first = False

    def tls_start_client(self, tls_start: tls.TlsData) -> None:
        cid = tls_start.conn.id
        if cid in self._passthrough_conns:
            return
        auth = self._conn_auth.get(cid)
        if auth is None:
            tls_start.conn.error = "PROXY_AUTH_REQUIRED"
            return
        ok = build_client_tls_connection(
            ca_cache=self._ca_cache,
            project_id=auth.project_id,
            tls_start=tls_start,
            dhparams=self._dhparams,
        )
        if not ok:
            tls_start.conn.error = "CA_UNAVAILABLE"

    def tls_start_server(self, tls_start: tls.TlsData) -> None:
        cid = tls_start.context.client.id
        if cid in self._passthrough_conns:
            return
        auth = self._conn_auth.get(cid)
        allow_invalid = False
        if auth is not None:
            secret = self._conn_secret.get(cid)
            if secret:
                try:
                    pol = self._state.get_policy(secret, auth.project_id)
                    allow_invalid = pol.allow_invalid_upstream_tls
                except Exception:
                    allow_invalid = False
        extra_ca = str(self._settings.upstream_extra_ca_cert) if self._settings.upstream_extra_ca_cert else None
        build_server_tls_connection(
            tls_start=tls_start,
            allow_invalid_upstream_tls=allow_invalid,
            extra_ca_pemfile=extra_ca,
        )

    async def requestheaders(self, flow: http.HTTPFlow) -> None:
        cid = flow.client_conn.id
        if cid in self._passthrough_conns:
            return
        loop = asyncio.get_running_loop()

        secret = self._conn_secret.get(cid) or _extract_proxy_secret(flow)
        if not secret:
            flow.response = make_proxy_auth_required()
            return

        try:
            auth = self._state.try_authenticate_cached(secret)
            if auth is None:
                auth = await loop.run_in_executor(None, self._state.authenticate, secret)
            policy = self._state.try_get_policy_cached(auth.project_id)
            if policy is None:
                policy = await loop.run_in_executor(None, self._state.get_policy, secret, auth.project_id)
        except ControlPlaneError as exc:
            flow.response = self._error_from_control(exc)
            return
        except EgressGuardError as exc:
            flow.response = self._error_from_egress(exc)
            return
        except Exception:
            flow.response = make_json_error(503, "SERVICE_UNAVAILABLE", "Proxy authentication unavailable.", retryable=True)
            return

        self._conn_secret.setdefault(cid, secret)
        self._conn_auth.setdefault(cid, auth)
        bind_client_project(cid, auth.project_id)

        raw_hdrs = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in flow.request.headers.fields]
        is_ws = (
            flow.request.scheme in {"ws", "wss"}
            or any(k.lower() == "upgrade" and "websocket" in v.lower() for k, v in raw_hdrs)
        )
        # Decision D5: strip WebSocket compression offers unconditionally.
        if is_ws and "sec-websocket-extensions" in flow.request.headers:
            del flow.request.headers["sec-websocket-extensions"]
            raw_hdrs = [(k, v) for k, v in raw_hdrs if k.lower() != "sec-websocket-extensions"]

        if "proxy-authorization" in flow.request.headers:
            del flow.request.headers["proxy-authorization"]
        if "proxy-connection" in flow.request.headers:
            del flow.request.headers["proxy-connection"]
        raw_hdrs = [(k, v) for k, v in raw_hdrs if k.lower() not in {"proxy-authorization", "proxy-connection"}]

        host = (flow.request.host or "").lower().rstrip(".")
        port = int(flow.request.port or 0)
        is_tls = flow.request.scheme in {"https", "wss"}
        scheme = ("wss" if is_tls else "ws") if is_ws else ("https" if is_tls else "http")

        # Pass-through hosts cannot be tested via plain HTTP requests either.
        if _matches_passthrough_host_port(host, port, policy.snapshot.passthrough_rules):
            flow.response = make_json_error(
                403,
                "PASSTHROUGH_ONLY",
                "Host is on the pass-through list and cannot be intercepted or proxied as HTTP/WS.",
            )
            return

        # Spike Catch #3: mitmproxy moves HTTP/2 :authority into flow.request.authority (not headers.fields).
        conn_hp = self._conn_hp.get(cid)
        sni = flow.server_conn.sni or None
        if conn_hp is not None:
            expected_host, expected_port = conn_hp
            expected_hosts = {expected_host, f"{expected_host}:{expected_port}"}
            auth_attr = (flow.request.authority or "").strip().lower()
            host_hdr_attr = (flow.request.host_header or "").strip().lower()
            auth_vals = [v.strip().lower() for k, v in raw_hdrs if k.lower() == ":authority"]
            host_vals = [v.strip().lower() for k, v in raw_hdrs if k.lower() == "host"]
            if (
                host != expected_host
                or port != expected_port
                or (auth_attr and auth_attr not in expected_hosts)
                or (host_hdr_attr and host_hdr_attr not in expected_hosts)
                or (auth_vals and any(v not in expected_hosts for v in auth_vals))
                or (host_vals and any(v not in expected_hosts for v in host_vals))
                or (sni and sni.lower().rstrip(".") != expected_host)
            ):
                flow.response = make_json_error(
                    403,
                    "HEADER_INTEGRITY_ERROR",
                    "HTTP/2 :authority / Host / TLS SNI mismatch against CONNECT target.",
                )
                return

        framing_hdrs = [(k, v) for k, v in raw_hdrs if not k.startswith(":")]
        if is_ws:
            framing_kind, declared_len = "fixed", 0
        else:
            try:
                framing_kind, declared_len = validate_upload_framing(
                    framing_hdrs,
                    max_bytes=self._settings.max_upload_bytes,
                )
            except EgressGuardError as exc:
                flow.response = self._error_from_egress(exc)
                return

        hdrs_for_check = [(k, v) for k, v in framing_hdrs if k.lower() != "transfer-encoding"]
        check_len = None if framing_kind == "chunked" else declared_len
        raw_url = f"{scheme}://{host}:{port}{flow.request.path}"

        try:
            self._state.check_can_forward(auth.project_id)
            guard = FailClosedStateGuard(_LivePolicyProvider(lambda _pid: policy))
            authz = guard.assert_authorized(policy.snapshot, mode="proxy")
            authz_id = authz.authorization_id
            validate_http_method(flow.request.method)
            canon = canonicalize_url(raw_url, allow_encoded_traversal=self._settings.allow_encoded_traversal)
            validate_request_headers(
                canon,
                hdrs_for_check,
                body_length=check_len,
                tls_sni=sni,
                h2_authority=flow.request.authority or None,
                connect_host_port=conn_hp,
            )
            scope_dec = evaluate_scope(canon, policy.snapshot.scope_rules)
            resolved = await loop.run_in_executor(
                None,
                lambda: self._dns.resolve_and_validate(
                    canon.host,
                    canon.port,
                    project_id=auth.project_id,
                    platform_config=self._platform_cfg,
                    lab_targets=policy.snapshot.lab_targets,
                ),
            )
            await loop.run_in_executor(
                None,
                lambda: self._state.reserve_http_budget(
                    project_id=auth.project_id,
                    user_id=auth.user_id,
                    host=canon.host,
                    port=canon.port,
                    byte_count=declared_len or 0,
                ),
            )
        except ControlPlaneError as exc:
            flow.response = self._error_from_control(exc)
            return
        except (AuthorizationError, KillSwitchActiveError, BudgetExceededError, StateUnavailableError, EgressGuardError) as exc:
            flow.response = self._error_from_egress(exc)
            return
        except Exception as exc:
            logger.warning("Proxy request validation failed closed type=%s", type(exc).__name__)
            flow.response = make_json_error(503, "SERVICE_UNAVAILABLE", "Proxy request validation failed closed.", retryable=True)
            return

        policy_tag = (
            auth.project_id,
            canon.host,
            canon.port,
            resolved.primary_ip,
            policy.snapshot.current_scope_hash,
            authz_id,
            policy.allow_invalid_upstream_tls,
        )
        proto_raw = (flow.request.http_version or "HTTP/1.1").upper()
        proto = ("wss" if is_tls else "ws") if is_ws else ("h2" if "2" in proto_raw else "http/1.1")
        meta = _FlowMeta(
            history_id=str(uuid.uuid4()),
            proxy_secret=secret,
            auth=auth,
            policy=policy,
            protocol=proto,
            scheme=scheme,
            host=canon.host,
            port=canon.port,
            raw_url=raw_url,
            request_headers=framing_hdrs,
            started_mono=time.monotonic(),
            scope_rule_id=scope_dec.matched_rule_id,
            authz_id=authz_id,
            lab_override=resolved.lab_override,
            is_ws=is_ws,
            is_chunked=(framing_kind == "chunked"),
            policy_tag=policy_tag,
            resolved_ip=resolved.primary_ip,
            resolved_expires_at=resolved.expires_at,
            canon_url=canon,
            intercept_http_requests=policy.intercept.intercept_http_requests,
            intercept_http_responses=policy.intercept.intercept_http_responses,
        )

        # For WebSocket upgrades & non-intercepted chunked uploads, commit durable pre-forward `begin`
        # RIGHT NOW (before Upgrade or any chunk reaches upstream) and acquire lease + issue ticket!
        # When request intercept is enabled for chunked uploads, defer to request() so dropped edits never dial upstream.
        if is_ws or (meta.is_chunked and not meta.intercept_http_requests):
            if flow.server_conn.state == ConnectionState.OPEN:
                if self._srv_policy_tag.get(flow.server_conn.id) != policy_tag:
                    force_close_conn_id(cid)
                    flow.response = make_json_error(503, "POLICY_CHANGED", "Upstream policy changed; reconnect required.", retryable=True)
                    return

            lease: ConcurrencyLease | None = None
            try:
                begin_job = HistoryBeginJob(
                    history_id=meta.history_id,
                    proxy_secret=meta.proxy_secret,
                    project_id=meta.auth.project_id,
                    protocol=meta.protocol,
                    method=flow.request.method,
                    scheme=meta.scheme,
                    host=meta.host,
                    port=meta.port,
                    raw_url=meta.raw_url,
                    request_headers=meta.request_headers,
                    request_body=b"",
                    request_truncated=False,
                    tls_version=flow.server_conn.tls_version if flow.server_conn else None,
                    scope_rule_id=meta.scope_rule_id,
                    authz_id=meta.authz_id,
                    lab_override=meta.lab_override,
                )
                await self._state.submit_history_begin_async(loop, begin_job)
                meta.begun = True
                if flow.server_conn.state != ConnectionState.OPEN:
                    lease = await loop.run_in_executor(
                        None,
                        lambda: self._state.acquire_ws_lease(project_id=auth.project_id, host=canon.host, port=canon.port)
                        if is_ws
                        else self._state.acquire_http_lease(project_id=auth.project_id, host=canon.host, port=canon.port),
                    )
                    self._srv_policy_tag[flow.server_conn.id] = policy_tag
                    issue_ticket(
                        project_id=auth.project_id,
                        host=host,
                        port=port,
                        pinned_ip=resolved.primary_ip,
                        mode="ws" if is_ws else "http",
                        allow_invalid_upstream_tls=policy.allow_invalid_upstream_tls,
                        lease=lease,
                    )
                if is_ws:
                    meta.ws_lease = lease
                    self._pending_ws_meta[cid] = meta
            except ControlPlaneError as exc:
                self._state.release_lease(lease)
                flow.response = self._error_from_control(exc)
                return
            except EgressGuardError as exc:
                self._state.release_lease(lease)
                flow.response = self._error_from_egress(exc)
                return
            except Exception as exc:
                self._state.release_lease(lease)
                logger.warning("Proxy pre-forward begin failed closed type=%s", type(exc).__name__)
                flow.response = make_json_error(503, "HISTORY_UNAVAILABLE", "History persistence failed; request not forwarded.", retryable=True)
                return

            if meta.is_chunked:
                cap = self._settings.max_upload_bytes

                def _stream_req(chunk: bytes) -> bytes:
                    if chunk:
                        total = meta.req_bytes_seen + len(chunk)
                        if total > cap:
                            raise ValueError("UPLOAD_TOO_LARGE")
                        meta.req_bytes_seen = total
                        if len(chunk) <= (self._settings.max_capture_bytes - sum(len(x) for x in meta.req_chunks)):
                            meta.req_chunks.append(chunk)
                        else:
                            meta.req_truncated = True
                    return chunk

                flow.request.stream = _stream_req

        self._flow_meta[flow.id] = meta

    async def request(self, flow: http.HTTPFlow) -> None:
        """For non-chunked HTTP, durably persist full request BEFORE forwarding a single byte upstream."""
        meta = self._flow_meta.get(flow.id)
        if meta is None or meta.begun:
            return
        cid = flow.client_conn.id
        loop = asyncio.get_running_loop()

        req_body = flow.request.raw_content or b""
        req_trunc = False
        if len(req_body) > self._settings.max_capture_bytes:
            req_body = req_body[: self._settings.max_capture_bytes]
            req_trunc = True

        try:
            await loop.run_in_executor(None, self._state.assert_not_stopped_live, meta.auth.project_id)
            live_pol = self._state.try_get_policy_cached(meta.auth.project_id)
            if live_pol is None:
                live_pol = await loop.run_in_executor(None, self._state.get_policy, meta.proxy_secret, meta.auth.project_id)
            meta.policy = live_pol
            meta.intercept_http_requests = live_pol.intercept.intercept_http_requests
            meta.intercept_http_responses = live_pol.intercept.intercept_http_responses
            if meta.intercept_http_requests:
                req_env = {
                    "v": 1,
                    "kind": "http_request",
                    "method": flow.request.method,
                    "scheme": meta.scheme,
                    "host": meta.host,
                    "port": meta.port,
                    "path": flow.request.path,
                    "headers": [[k, v] for k, v in meta.request_headers],
                    "body_b64": base64.b64encode(req_body).decode("ascii") if req_body else "",
                    "truncated": req_trunc,
                }
                fwd_ok, fwd_env, ic_code, ic_status, ic_msg = await self._await_intercept_decision(
                    conn_id=cid,
                    proxy_secret=meta.proxy_secret,
                    project_id=meta.auth.project_id,
                    item_kind="http_request",
                    method=flow.request.method,
                    target_host=meta.host,
                    target_port=meta.port,
                    scheme=meta.scheme,
                    raw_url=meta.raw_url,
                    scope_hash=live_pol.snapshot.current_scope_hash,
                    authz_id=meta.authz_id,
                    lab_override=meta.lab_override,
                    envelope=req_env,
                    hold_timeout_s=live_pol.intercept.hold_timeout_seconds,
                )
                if not fwd_ok or fwd_env is None:
                    self._flow_meta.pop(flow.id, None)
                    flow.response = make_json_error(ic_status, ic_code, ic_msg)
                    return

                # Re-validate edited/forwarded HTTP request unconditionally through egress_guard + DNS pinning!
                new_method = str(fwd_env.get("method") or flow.request.method)
                new_scheme = str(fwd_env.get("scheme") or meta.scheme).lower()
                new_host = str(fwd_env.get("host") or meta.host).strip().lower().rstrip(".")
                new_port = int(fwd_env.get("port") or meta.port)
                new_path = str(fwd_env.get("path") or flow.request.path)
                new_hdrs = [(str(p[0]), str(p[1])) for p in (fwd_env.get("headers") or [])]
                new_body_b64 = str(fwd_env.get("body_b64") or "")
                new_body = base64.b64decode(new_body_b64, validate=True) if new_body_b64 else b""
                if len(new_body) > self._settings.max_upload_bytes:
                    self._flow_meta.pop(flow.id, None)
                    flow.response = make_json_error(413, "PAYLOAD_TOO_LARGE", "Edited request body exceeds upload limit.")
                    return
                new_raw_url = f"{new_scheme}://{new_host}:{new_port}{new_path}"
                try:
                    await loop.run_in_executor(None, self._state.assert_not_stopped_live, meta.auth.project_id)
                    await loop.run_in_executor(None, self._state.authenticate, meta.proxy_secret)
                    recheck_pol = await loop.run_in_executor(None, self._state.get_policy, meta.proxy_secret, meta.auth.project_id)
                    if _matches_passthrough_host_port(new_host, new_port, recheck_pol.snapshot.passthrough_rules):
                        raise ScopeViolationError("Edited target is on the pass-through list.")
                    recheck_guard = FailClosedStateGuard(_LivePolicyProvider(lambda _pid: recheck_pol))
                    recheck_authz = recheck_guard.assert_authorized(recheck_pol.snapshot, mode="proxy")
                    validate_http_method(new_method)
                    recheck_canon = canonicalize_url(new_raw_url, allow_encoded_traversal=self._settings.allow_encoded_traversal)
                    validate_request_headers(
                        recheck_canon,
                        new_hdrs,
                        body_length=len(new_body),
                        tls_sni=recheck_canon.host if recheck_canon.scheme == "https" else None,
                    )
                    recheck_scope = evaluate_scope(recheck_canon, recheck_pol.snapshot.scope_rules)
                    recheck_dns = await loop.run_in_executor(
                        None,
                        lambda: self._dns.resolve_and_validate(
                            recheck_canon.host,
                            recheck_canon.port,
                            project_id=meta.auth.project_id,
                            platform_config=self._platform_cfg,
                            lab_targets=recheck_pol.snapshot.lab_targets,
                            bypass_cache=True,
                        ),
                    )
                except EgressGuardError as exc:
                    await loop.run_in_executor(
                        None,
                        lambda: self._submit_egress_blocked_audit(
                            meta.proxy_secret,
                            host=new_host,
                            reason_code=exc.error_code,
                            lab_override=meta.lab_override,
                        ),
                    )
                    self._flow_meta.pop(flow.id, None)
                    flow.response = self._error_from_egress(exc)
                    return

                new_policy_tag = (
                    meta.auth.project_id,
                    recheck_canon.host,
                    recheck_canon.port,
                    recheck_dns.primary_ip,
                    recheck_pol.snapshot.current_scope_hash,
                    recheck_authz.authorization_id,
                    recheck_pol.allow_invalid_upstream_tls,
                )
                meta.policy = recheck_pol
                meta.scheme = recheck_canon.scheme
                meta.host = recheck_canon.host
                meta.port = recheck_canon.port
                meta.raw_url = new_raw_url
                meta.request_headers = new_hdrs
                meta.scope_rule_id = recheck_scope.matched_rule_id
                meta.authz_id = recheck_authz.authorization_id
                meta.lab_override = recheck_dns.lab_override
                meta.policy_tag = new_policy_tag
                meta.resolved_ip = recheck_dns.primary_ip
                meta.resolved_expires_at = recheck_dns.expires_at
                meta.canon_url = recheck_canon
                meta.intercept_http_responses = recheck_pol.intercept.intercept_http_responses
                req_body = new_body
                req_trunc = bool(fwd_env.get("truncated", False))

                flow.request.method = new_method
                flow.request.scheme = meta.scheme
                flow.request.host = meta.host
                flow.request.port = meta.port
                flow.request.path = new_path
                flow.request.headers = http.Headers([(k.encode("latin-1"), v.encode("latin-1")) for k, v in new_hdrs])
                flow.request.raw_content = new_body
                if new_body and "content-length" not in flow.request.headers:
                    flow.request.headers["content-length"] = str(len(new_body))

            begin_job = HistoryBeginJob(
                history_id=meta.history_id,
                proxy_secret=meta.proxy_secret,
                project_id=meta.auth.project_id,
                protocol=meta.protocol,
                method=flow.request.method,
                scheme=meta.scheme,
                host=meta.host,
                port=meta.port,
                raw_url=meta.raw_url,
                request_headers=meta.request_headers,
                request_body=req_body,
                request_truncated=req_trunc,
                tls_version=flow.server_conn.tls_version if flow.server_conn else None,
                scope_rule_id=meta.scope_rule_id,
                authz_id=meta.authz_id,
                lab_override=meta.lab_override,
            )
            await self._state.submit_history_begin_async(loop, begin_job)
            meta.begun = True
        except ControlPlaneError as exc:
            self._flow_meta.pop(flow.id, None)
            flow.response = self._error_from_control(exc)
            return
        except EgressGuardError as exc:
            self._flow_meta.pop(flow.id, None)
            flow.response = self._error_from_egress(exc)
            return
        except Exception as exc:
            self._flow_meta.pop(flow.id, None)
            logger.warning("Proxy pre-forward begin failed closed type=%s", type(exc).__name__)
            flow.response = make_json_error(503, "HISTORY_UNAVAILABLE", "History persistence failed; request not forwarded.", retryable=True)
            return

        if flow.server_conn.state == ConnectionState.OPEN:
            if self._srv_policy_tag.get(flow.server_conn.id) != meta.policy_tag:
                force_close_conn_id(cid)
                flow.response = make_json_error(503, "POLICY_CHANGED", "Upstream policy changed; reconnect required.", retryable=True)
                return
            return

        try:
            lease = await loop.run_in_executor(
                None,
                lambda: self._state.acquire_http_lease(project_id=meta.auth.project_id, host=meta.host, port=meta.port),
            )
        except EgressGuardError as exc:
            self._flow_meta.pop(flow.id, None)
            flow.response = self._error_from_egress(exc)
            return
        self._srv_policy_tag[flow.server_conn.id] = meta.policy_tag
        issue_ticket(
            project_id=meta.auth.project_id,
            host=meta.host,
            port=meta.port,
            pinned_ip=meta.resolved_ip,
            mode="http",
            allow_invalid_upstream_tls=meta.policy.allow_invalid_upstream_tls,
            lease=lease,
        )

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        if flow.response is None:
            return
        _strip_mitmproxy_headers(flow.response.headers)
        meta = self._flow_meta.get(flow.id)
        if meta is None:
            return
        # Decision D5: kill WS upgrade if upstream negotiates compression anyway.
        if meta.is_ws and flow.response.status_code == 101:
            ext = flow.response.headers.get("sec-websocket-extensions", "").strip()
            if ext:
                logger.warning("Upstream negotiated forbidden WS extensions; terminating conn=%s", flow.client_conn.id[:8])
                self._pending_ws_meta.pop(flow.client_conn.id, None)
                self._state.release_lease(meta.ws_lease)
                flow.kill()
                force_close_conn_id(flow.client_conn.id)
            return

        # When HTTP response intercept is enabled, buffer the full response before sending to client.
        live_pol = None
        try:
            live_pol = self._state.try_get_policy_cached(meta.auth.project_id)
        except Exception:
            pass
        if live_pol is not None:
            meta.intercept_http_responses = live_pol.intercept.intercept_http_responses
        if meta.intercept_http_responses:
            return

        cap = self._settings.max_capture_bytes

        def _tap_resp(chunk: bytes) -> bytes:
            if chunk:
                remaining = cap - meta.resp_bytes_seen
                if remaining > 0:
                    take = chunk[:remaining]
                    meta.resp_chunks.append(take)
                    meta.resp_bytes_seen += len(take)
                    if len(take) < len(chunk):
                        meta.resp_truncated = True
                else:
                    meta.resp_truncated = True
            return chunk

        flow.response.stream = _tap_resp

    async def response(self, flow: http.HTTPFlow) -> None:
        meta = self._flow_meta.pop(flow.id, None)
        if meta is None or flow.response is None or not meta.begun:
            return
        _strip_mitmproxy_headers(flow.response.headers)

        req_body_opt: bytes | None = None
        req_trunc = meta.req_truncated
        if meta.is_chunked and meta.req_chunks:
            req_body_opt = b"".join(meta.req_chunks)

        resp_body = b"".join(meta.resp_chunks)
        resp_trunc = meta.resp_truncated
        if not resp_body and flow.response.raw_content:
            raw_r = flow.response.raw_content
            if len(raw_r) > self._settings.max_capture_bytes:
                resp_body = raw_r[: self._settings.max_capture_bytes]
                resp_trunc = True
            else:
                resp_body = raw_r

        resp_hdrs = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in flow.response.headers.fields]
        if meta.intercept_http_responses and not (meta.is_ws and flow.response.status_code == 101):
            loop = asyncio.get_running_loop()
            live_pol = self._state.try_get_policy_cached(meta.auth.project_id)
            if live_pol is None:
                try:
                    live_pol = await loop.run_in_executor(None, self._state.get_policy, meta.proxy_secret, meta.auth.project_id)
                except Exception:
                    live_pol = meta.policy
            resp_env = {
                "v": 1,
                "kind": "http_response",
                "status_code": int(flow.response.status_code),
                "reason": str(flow.response.reason or ""),
                "headers": [[k, v] for k, v in resp_hdrs],
                "body_b64": base64.b64encode(resp_body).decode("ascii") if resp_body else "",
                "truncated": resp_trunc,
            }
            fwd_ok, fwd_env, ic_code, ic_status, ic_msg = await self._await_intercept_decision(
                conn_id=flow.client_conn.id,
                proxy_secret=meta.proxy_secret,
                project_id=meta.auth.project_id,
                item_kind="http_response",
                method=flow.request.method,
                target_host=meta.host,
                target_port=meta.port,
                scheme=meta.scheme,
                raw_url=meta.raw_url,
                scope_hash=live_pol.snapshot.current_scope_hash,
                authz_id=meta.authz_id,
                lab_override=meta.lab_override,
                envelope=resp_env,
                hold_timeout_s=live_pol.intercept.hold_timeout_seconds,
            )
            if not fwd_ok or fwd_env is None:
                flow.response = make_json_error(ic_status, ic_code, ic_msg)
                resp_hdrs = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in flow.response.headers.fields]
                resp_body = flow.response.raw_content or b""
                resp_trunc = False
            else:
                new_status = int(fwd_env.get("status_code") or flow.response.status_code)
                new_reason = str(fwd_env.get("reason") or "")[:128]
                new_hdrs = [(str(p[0]), str(p[1])) for p in (fwd_env.get("headers") or [])]
                new_b64 = str(fwd_env.get("body_b64") or "")
                new_body = base64.b64decode(new_b64, validate=True) if new_b64 else b""
                bad_resp = (
                    not (100 <= new_status <= 599)
                    or len(new_body) > self._settings.max_capture_bytes
                    or any(ord(c) < 0x20 or ord(c) == 0x7F for c in new_reason)
                    or any(
                        not k
                        or not all(ch in _RESP_TOKEN_CHARS for ch in k)
                        or k.lower() == "transfer-encoding"
                        or any((ord(ch) < 0x20 and ch != "\t") or ord(ch) == 0x7F for ch in v)
                        for k, v in new_hdrs
                    )
                )
                if bad_resp:
                    flow.response = make_json_error(503, "INTERCEPT_INVALID", "Edited response failed validation and was dropped.")
                    resp_hdrs = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in flow.response.headers.fields]
                    resp_body = flow.response.raw_content or b""
                    resp_trunc = False
                else:
                    filtered = [(k, v) for k, v in new_hdrs if k.lower() != "content-length"]
                    filtered.append(("content-length", str(len(new_body))))
                    flow.response.status_code = new_status
                    flow.response.reason = new_reason
                    flow.response.headers = http.Headers([(k.encode("latin-1"), v.encode("latin-1")) for k, v in filtered])
                    flow.response.raw_content = new_body
                    _strip_mitmproxy_headers(flow.response.headers)
                    resp_hdrs = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in flow.response.headers.fields]
                    resp_body = new_body
                    resp_trunc = bool(fwd_env.get("truncated", False))

        mime = flow.response.headers.get("content-type", "")
        mime_base = mime.split(";", 1)[0].strip().lower() if mime else None
        tls_ver = flow.server_conn.tls_version if flow.server_conn else None
        dur_ms = max(0, int((time.monotonic() - meta.started_mono) * 1000.0))

        self._state.enqueue_history_complete(
            HistoryCompleteJob(
                history_id=meta.history_id,
                proxy_secret=meta.proxy_secret,
                project_id=meta.auth.project_id,
                raw_url=meta.raw_url,
                request_body=req_body_opt,
                request_truncated=req_trunc,
                status_code=flow.response.status_code,
                mime_type=mime_base,
                response_headers=resp_hdrs,
                response_body=resp_body,
                response_truncated=resp_trunc,
                duration_ms=dur_ms,
                tls_version=tls_ver,
            )
        )

    def websocket_start(self, flow: http.HTTPFlow) -> None:
        cid = flow.client_conn.id
        meta = self._pending_ws_meta.pop(cid, None)
        if meta is None:
            force_close_conn_id(cid)
            return
        self._active_ws[cid] = _WsConnState(
            conn_id=cid,
            history_id=meta.history_id,
            proxy_secret=meta.proxy_secret,
            project_id=meta.auth.project_id,
            user_id=meta.auth.user_id,
            host=meta.host,
            port=meta.port,
            canon_url=meta.canon_url,
            pin_expires_at=meta.resolved_expires_at,
            lease=meta.ws_lease,
            last_renew_mono=time.monotonic(),
        )

    async def websocket_message(self, flow: http.HTTPFlow) -> None:
        if flow.websocket is None or not flow.websocket.messages:
            return
        cid = flow.client_conn.id
        ws_state = self._active_ws.get(cid)
        msg: websocket.WebSocketMessage = flow.websocket.messages[-1]
        if ws_state is None:
            msg.drop()
            msg.kill()
            force_close_conn_id(cid)
            return

        payload = msg.content or b""
        if len(payload) > self._settings.max_ws_frame_bytes:
            msg.drop()
            msg.kill()
            self._active_ws.pop(cid, None)
            self._state.release_lease(ws_state.lease)
            force_close_conn_id(cid)
            return

        loop = asyncio.get_running_loop()
        try:
            await loop.run_in_executor(None, self._state.assert_not_stopped_live, ws_state.project_id)
            await loop.run_in_executor(None, self._state.authenticate, ws_state.proxy_secret)
            pol = await loop.run_in_executor(None, self._state.get_policy, ws_state.proxy_secret, ws_state.project_id)
            if _matches_passthrough_host_port(ws_state.host, ws_state.port, pol.snapshot.passthrough_rules):
                raise ScopeViolationError("Target moved to pass-through list.")
            guard = FailClosedStateGuard(_LivePolicyProvider(lambda _pid: pol))
            guard.assert_authorized(pol.snapshot, mode="proxy")
            evaluate_scope(ws_state.canon_url, pol.snapshot.scope_rules)
            if msg.from_client:
                await loop.run_in_executor(
                    None,
                    lambda: self._state.reserve_ws_frame_budget(
                        project_id=ws_state.project_id,
                        conn_id=ws_state.conn_id,
                        byte_count=len(payload),
                    ),
                )
            if pol.intercept.intercept_ws_messages:
                ws_kind = "ws_client_to_server" if msg.from_client else "ws_server_to_client"
                ws_op = "text" if msg.is_text else "binary"
                ws_env = {
                    "v": 1,
                    "kind": ws_kind,
                    "opcode": ws_op,
                    "payload_b64": base64.b64encode(payload).decode("ascii") if payload else "",
                }
                fwd_ok, fwd_env, ic_code, _ic_status, _ic_msg = await self._await_intercept_decision(
                    conn_id=cid,
                    proxy_secret=ws_state.proxy_secret,
                    project_id=ws_state.project_id,
                    item_kind=ws_kind,
                    method=None,
                    target_host=ws_state.host,
                    target_port=ws_state.port,
                    scheme=ws_state.canon_url.scheme,
                    raw_url=f"{ws_state.canon_url.scheme}://{ws_state.host}:{ws_state.port}{ws_state.canon_url.raw_path or ws_state.canon_url.path}",
                    scope_hash=pol.snapshot.current_scope_hash,
                    authz_id=pol.snapshot.authorizations[0].authorization_id if pol.snapshot.authorizations else None,
                    lab_override=False,
                    envelope=ws_env,
                    hold_timeout_s=pol.intercept.hold_timeout_seconds,
                )
                if not fwd_ok or fwd_env is None:
                    msg.drop()
                    if ic_code in {"KILL_SWITCH_ACTIVE", "INTERCEPT_EXPIRED", "DROPPED", "INTERCEPT_UNAVAILABLE", "PROXY_CREDENTIAL_INVALID"}:
                        msg.kill()
                        self._active_ws.pop(cid, None)
                        self._state.release_lease(ws_state.lease)
                        force_close_conn_id(cid)
                    return
                new_b64 = str(fwd_env.get("payload_b64") or "")
                new_payload = base64.b64decode(new_b64, validate=True) if new_b64 else b""
                if len(new_payload) > self._settings.max_ws_frame_bytes:
                    msg.drop()
                    return
                # Re-check live policy & budget before releasing edited/held WS frame.
                await loop.run_in_executor(None, self._state.assert_not_stopped_live, ws_state.project_id)
                await loop.run_in_executor(None, self._state.authenticate, ws_state.proxy_secret)
                re_pol = await loop.run_in_executor(None, self._state.get_policy, ws_state.proxy_secret, ws_state.project_id)
                if _matches_passthrough_host_port(ws_state.host, ws_state.port, re_pol.snapshot.passthrough_rules):
                    raise ScopeViolationError("Target moved to pass-through list.")
                re_guard = FailClosedStateGuard(_LivePolicyProvider(lambda _pid: re_pol))
                re_guard.assert_authorized(re_pol.snapshot, mode="proxy")
                evaluate_scope(ws_state.canon_url, re_pol.snapshot.scope_rules)
                if msg.from_client and len(new_payload) > len(payload):
                    await loop.run_in_executor(
                        None,
                        lambda: self._state.reserve_ws_frame_budget(
                            project_id=ws_state.project_id,
                            conn_id=ws_state.conn_id,
                            byte_count=len(new_payload) - len(payload),
                        ),
                    )
                payload = new_payload
                msg.content = new_payload
            ws_state.seq_no += 1
            self._state.enqueue_ws_message(
                WsMessageJob(
                    proxy_secret=ws_state.proxy_secret,
                    project_id=ws_state.project_id,
                    history_id=ws_state.history_id,
                    seq_no=ws_state.seq_no,
                    direction="client_to_server" if msg.from_client else "server_to_client",
                    opcode="text" if msg.is_text else "binary",
                    compressed=False,
                    payload=payload,
                )
            )
        except Exception as exc:
            logger.info("Terminating WebSocket frame conn=%s reason=%s", cid[:8], type(exc).__name__)
            msg.drop()
            msg.kill()
            self._active_ws.pop(cid, None)
            self._state.release_lease(ws_state.lease)
            force_close_conn_id(cid)

    def websocket_end(self, flow: http.HTTPFlow) -> None:
        cid = flow.client_conn.id
        ws_state = self._active_ws.pop(cid, None)
        if ws_state is not None:
            self._state.release_lease(ws_state.lease)
        pending = self._pending_ws_meta.pop(cid, None)
        if pending is not None:
            self._state.release_lease(pending.ws_lease)

    def error(self, flow: http.HTTPFlow) -> None:
        meta = self._flow_meta.pop(flow.id, None)
        if meta is not None and meta.ws_lease is not None:
            self._state.release_lease(meta.ws_lease)
        pending = self._pending_ws_meta.pop(flow.client_conn.id, None)
        if pending is not None:
            self._state.release_lease(pending.ws_lease)
        err_msg = str(flow.error.msg if flow.error else "").lower()
        if "certificate" in err_msg or "tls" in err_msg or "ssl" in err_msg or "handshake" in err_msg:
            flow.response = make_json_error(
                502,
                "UPSTREAM_TLS_ERROR",
                "Upstream TLS verification or handshake failed.",
            )
        elif "native_dial_blocked" in err_msg or "udp_dial_blocked" in err_msg:
            flow.response = make_json_error(403, "EGRESS_BLOCKED", "Direct upstream dial blocked.")
        else:
            flow.response = make_json_error(502, "BAD_GATEWAY", "Upstream request failed.")

    def client_disconnected(self, client: Any) -> None:
        cid = client.id
        self._cancel_conn_intercepts(cid)
        self._conn_secret.pop(cid, None)
        self._conn_auth.pop(cid, None)
        self._conn_hp.pop(cid, None)
        self._passthrough_conns.pop(cid, None)
        ws_state = self._active_ws.pop(cid, None)
        if ws_state is not None:
            self._state.release_lease(ws_state.lease)
        pending = self._pending_ws_meta.pop(cid, None)
        if pending is not None:
            self._state.release_lease(pending.ws_lease)
        unbind_client_conn(cid)

    def server_disconnected(self, data: Any) -> None:
        try:
            self._srv_policy_tag.pop(data.server.id, None)
        except Exception:
            pass
