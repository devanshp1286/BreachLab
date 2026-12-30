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
import logging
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
            on_abort_project=lambda pid, reason: force_close_project(pid),
            on_abort_all=lambda reason: force_close_all(),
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
        self._watcher_task: asyncio.Task[None] | None = None
        self._executor: concurrent.futures.ThreadPoolExecutor | None = None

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
        force_close_all()
        self._state.stop()
        self._control.close()
        self._ca_cache.evict_all()
        if self._executor is not None:
            self._executor.shutdown(wait=False)
            self._executor = None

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

    def _check_live_batch(self, ws_items: list[_WsConnState], pt_items: list[_PassthroughState]) -> None:
        now_mono = self._dns.monotonic()
        for ws in ws_items:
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

        for pt in pt_items:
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
                logger.info("Closing pass-through tunnel conn=%s reason=%s", pt.conn_id[:8], type(exc).__name__)
                self._passthrough_conns.pop(pt.conn_id, None)
                force_close_conn_id(pt.conn_id)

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
        )

        # For WebSocket upgrades & chunked uploads, commit durable pre-forward `begin` RIGHT NOW
        # (before Upgrade or any chunk reaches upstream) and acquire lease + issue ticket!
        if is_ws or meta.is_chunked:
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

    def response(self, flow: http.HTTPFlow) -> None:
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
