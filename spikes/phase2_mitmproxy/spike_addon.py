"""THROWAWAY Phase 2 Task 0 spike addon for mitmproxy 12.3.2 + egress_guard.

Proves on an isolated `--internal` Docker network:
1. Hard-disabled native mitmproxy dialing (ticketed ConnectionHandler.open_connection + UDP blocked).
2. HTTPS MITM with dynamic RSA-3072 project CA (ECDSA P-256 leaf certs).
3. HTTP/2 client <-> mitmproxy <-> real Caddy HTTP/2 upstream + :authority mismatch block.
4. WebSocket wss:// upgrade + permessage-deflate offer stripped + per-frame check + <= 5 s close.
5. Pass-through blind TLS tunnel (zero MITM, zero request/history hook calls).
6. True streaming response (no full buffering) and safe bounded chunked upload streaming.
7. Non-blocking asyncio event loop under concurrent slow/streaming requests.

NEVER used in production compose.yaml.
"""

import asyncio
import datetime
import ipaddress
import json
import os
import socket
import ssl
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from egress_guard import (
    AuthorizationSnapshot,
    BlockedAddressError,
    BudgetReservation,
    DnsQueryResponse,
    EgressGuardError,
    FailClosedStateGuard,
    LabTargetEntry,
    PassthroughRule,
    PlatformAddressConfig,
    ProjectPolicySnapshot,
    ScopeRule,
    ValidatedDnsResolver,
    canonicalize_url,
    compute_scope_hash,
    evaluate_passthrough,
    evaluate_scope,
    validate_http_method,
    validate_request_headers,
)
from mitmproxy import certs, ctx, http, tls, websocket
from mitmproxy.proxy import commands, events, server as mitm_server, server_hooks
from mitmproxy.proxy.context import Context
from mitmproxy.proxy.server import ConnectionIO
from mitmproxy.connection import ConnectionState

SPIKE_SRV_IP = os.environ["SPIKE_SRV_IP"]
SPIKE_CADDY_IP = os.environ["SPIKE_CADDY_IP"]
SPIKE_CA_DIR = Path(os.environ.get("SPIKE_CA_DIR", "/lab"))
METRICS_PATH = Path(os.environ.get("SPIKE_METRICS_PATH", "/tmp/spike_metrics.json"))
MAX_UPLOAD_BYTES = 10 * 1024 * 1024

NOW = datetime.datetime.now(datetime.timezone.utc)
ALLOWED_PORTS = (18080, 18443, 18445, 18081, 18446)

_STATIC_DNS = {
    "lab-target.internal": (SPIKE_SRV_IP,),
    "lab-h2.internal": (SPIKE_CADDY_IP,),
    "passthrough.internal": (SPIKE_SRV_IP,),
    "evil.internal": (SPIKE_SRV_IP,),
}


class _MapDns:
    def query(self, name: str, qtype: str) -> DnsQueryResponse:
        if qtype == "AAAA":
            return DnsQueryResponse(ttl_seconds=60)
        return DnsQueryResponse(addresses=_STATIC_DNS.get(name, ()), ttl_seconds=60)


class _SpikeState:
    def __init__(self) -> None:
        self.stopped = False
        self.lab_targets = (
            LabTargetEntry(
                entry_id="lt-srv",
                project_id="p-spike",
                cidr=ipaddress.ip_network(f"{SPIKE_SRV_IP}/32"),
                ports=frozenset({18080, 18443, 18081}),
                label="Spike target server",
                expires_at=NOW + datetime.timedelta(hours=2),
            ),
            LabTargetEntry(
                entry_id="lt-caddy",
                project_id="p-spike",
                cidr=ipaddress.ip_network(f"{SPIKE_CADDY_IP}/32"),
                ports=frozenset({18445}),
                label="Spike Caddy H2",
                expires_at=NOW + datetime.timedelta(hours=2),
            ),
        )
        self.rules = (
            ScopeRule("r-target", "include", "lab-target.internal", ports=(18080, 18443, 18081)),
            ScopeRule("r-caddy", "include", "lab-h2.internal", ports=(18445,)),
        )
        self.scope_hash = compute_scope_hash(self.rules, self.lab_targets)

    def is_stopped(self, project_id: str) -> bool:
        return self.stopped

    def get_policy_snapshot(self, project_id: str) -> ProjectPolicySnapshot:
        return ProjectPolicySnapshot(
            project_id=project_id,
            project_stopped=self.stopped,
            global_stopped=False,
            current_scope_version=1,
            current_scope_hash=self.scope_hash,
            scope_rules=self.rules,
            lab_targets=self.lab_targets,
            authorizations=(
                AuthorizationSnapshot(
                    authorization_id="az-spike",
                    project_id=project_id,
                    status="active",
                    approved_scope_hash=self.scope_hash,
                    effective_scope_hash=self.scope_hash,
                    start_at=NOW - datetime.timedelta(minutes=5),
                    expires_at=NOW + datetime.timedelta(hours=2),
                    allowed_modes=frozenset({"proxy"}),
                ),
            ),
        )

    def reserve_budget(self, project_id: str, user_id: str, host: str, port: int, byte_count: int) -> BudgetReservation:
        return BudgetReservation(allowed=True)


DNS_RESOLVER = ValidatedDnsResolver(_MapDns())
STATE_IMPL = _SpikeState()
STATE_GUARD = FailClosedStateGuard(STATE_IMPL)
PLATFORM_CFG = PlatformAddressConfig(
    self_hosts=frozenset({"localhost", "127.0.0.1"}),
    reserved_cidrs=(ipaddress.ip_network("172.30.10.0/24"),),
)
PASSTHROUGH_RULES = (
    PassthroughRule(rule_id="pt-spike", host_pattern="passthrough.internal", ports=(18446,)),
)


@dataclass(frozen=True)
class DialTicket:
    ticket_id: str
    host: str
    port: int
    pinned_ip: str
    mode: str  # "http" | "websocket" | "passthrough"
    created_at: float


_TICKET_LOCK = threading.Lock()
_PENDING_TICKETS: dict[tuple[str, int], list[DialTicket]] = {}
_ACTIVE_TRANSPORTS: dict[str, list[ConnectionIO]] = {}


def _register_transport(conn_id: str, io_obj: ConnectionIO) -> None:
    _ACTIVE_TRANSPORTS.setdefault(conn_id, []).append(io_obj)


def _unregister_transport(conn_id: str, io_obj: ConnectionIO) -> None:
    items = _ACTIVE_TRANSPORTS.get(conn_id)
    if not items:
        return
    try:
        items.remove(io_obj)
    except ValueError:
        pass
    if not items:
        _ACTIVE_TRANSPORTS.pop(conn_id, None)


def _force_close_conn_id(conn_id: str) -> None:
    for io_obj in list(_ACTIVE_TRANSPORTS.get(conn_id, ())):
        try:
            if io_obj.writer is not None:
                io_obj.writer.close()
        except Exception:
            pass
        if io_obj.handler is not None:
            try:
                io_obj.handler.cancel()
            except Exception:
                pass
_METRICS_LOCK = threading.Lock()
METRICS: dict[str, Any] = {
    "native_dial_blocked": 0,
    "udp_dial_blocked": 0,
    "ticketed_dials": 0,
    "ticketed_passthrough_dials": 0,
    "request_hook_hits": 0,
    "passthrough_request_hits": 0,
    "ws_offers_stripped": 0,
    "ws_frames_allowed": 0,
    "ws_frames_blocked": 0,
    "loop_lag_ms_samples": [],
    "loop_lag_ms_max": 0.0,
    "loop_lag_events_over_10ms": [],
    "first_request_t": None,
    "cert_sign_ms": [],
    "passthrough_private_ip_blocked": False,
    "authority_mismatch_blocked": 0,
    "cl_te_blocked": 0,
    "chunked_bytes_streamed": 0,
}


def _bump(key: str, delta: int = 1) -> None:
    with _METRICS_LOCK:
        METRICS[key] = METRICS.get(key, 0) + delta
    _flush_metrics()


def _flush_metrics() -> None:
    with _METRICS_LOCK:
        samples = METRICS["loop_lag_ms_samples"]
        out = dict(METRICS)
        out["loop_lag_ms_samples"] = len(samples)
        if samples:
            s = sorted(samples)
            out["loop_lag_ms_p50"] = round(s[len(s) // 2], 3)
            out["loop_lag_ms_p95"] = round(s[min(len(s) - 1, int(len(s) * 0.95))], 3)
            out["loop_lag_ms_max"] = round(s[-1], 3)
    tmp = METRICS_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(out, indent=2), encoding="utf-8")
    os.replace(tmp, METRICS_PATH)


def issue_ticket(host: str, port: int, pinned_ip: str, mode: str) -> DialTicket:
    ticket = DialTicket(
        ticket_id=str(uuid.uuid4()),
        host=host,
        port=port,
        pinned_ip=pinned_ip,
        mode=mode,
        created_at=time.monotonic(),
    )
    with _TICKET_LOCK:
        _PENDING_TICKETS.setdefault((host, port), []).append(ticket)
    return ticket


def consume_ticket(host: str, port: int) -> DialTicket | None:
    now = time.monotonic()
    with _TICKET_LOCK:
        q = _PENDING_TICKETS.get((host, port))
        if not q:
            return None
        while q:
            t = q.pop(0)
            if now - t.created_at <= 10.0:
                if not q:
                    _PENDING_TICKETS.pop((host, port), None)
                return t
        _PENDING_TICKETS.pop((host, port), None)
        return None


async def _egress_guarded_open_connection(self: mitm_server.ConnectionHandler, command: commands.OpenConnection) -> None:
    """Hard replacement for mitmproxy ConnectionHandler.open_connection.

    - Unconditionally blocks UDP / QUIC.
    - Rejects any TCP dial lacking a single-use egress_guard pinned-IP ticket.
    - Connects strictly to ticket.pinned_ip via non-blocking loop.sock_connect()
      so zero DNS resolution occurs inside mitmproxy and the asyncio loop never blocks.
    """
    addr = command.connection.address
    if not addr:
        await self.server_event(events.OpenConnectionCompleted(command, "No address given."))
        return
    if command.connection.transport_protocol != "tcp":
        _bump("udp_dial_blocked")
        command.connection.error = "UDP_DIAL_BLOCKED"
        await self.server_event(events.OpenConnectionCompleted(command, "UDP_DIAL_BLOCKED"))
        return

    host, port = addr[0], int(addr[1])
    ticket = consume_ticket(host, port)
    if ticket is None:
        _bump("native_dial_blocked")
        command.connection.error = "NATIVE_DIAL_BLOCKED"
        await self.server_event(events.OpenConnectionCompleted(command, "NATIVE_DIAL_BLOCKED"))
        return

    hook_data = server_hooks.ServerConnectionHookData(client=self.client, server=command.connection)
    await self.handle_hook(server_hooks.ServerConnectHook(hook_data))
    if command.connection.error:
        await self.handle_hook(server_hooks.ServerConnectErrorHook(hook_data))
        await self.server_event(events.OpenConnectionCompleted(command, f"Connection killed: {command.connection.error}"))
        return

    loop = asyncio.get_running_loop()
    raw_sock: socket.socket | None = None
    try:
        command.connection.timestamp_start = time.time()
        ip_obj = ipaddress.ip_address(ticket.pinned_ip)
        family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
        raw_sock = socket.socket(family, socket.SOCK_STREAM)
        raw_sock.setblocking(False)
        await asyncio.wait_for(loop.sock_connect(raw_sock, (ticket.pinned_ip, ticket.port)), timeout=10.0)
        reader, writer = await asyncio.open_connection(sock=raw_sock)
        raw_sock = None  # ownership transferred to StreamWriter
    except Exception as exc:
        if raw_sock is not None:
            try:
                raw_sock.close()
            except OSError:
                pass
        err = f"EGRESS_DIAL_FAILED:{type(exc).__name__}"
        command.connection.error = err
        await self.handle_hook(server_hooks.ServerConnectErrorHook(hook_data))
        await self.server_event(events.OpenConnectionCompleted(command, err))
        return

    _bump("ticketed_dials")
    if ticket.mode == "passthrough":
        _bump("ticketed_passthrough_dials")

    command.connection.timestamp_tcp_setup = time.time()
    command.connection.state = ConnectionState.OPEN
    command.connection.peername = writer.get_extra_info("peername")
    command.connection.sockname = writer.get_extra_info("sockname")
    io_obj = ConnectionIO(
        handler=asyncio.current_task(),
        reader=reader,
        writer=writer,
    )
    self.transports[command.connection] = io_obj
    _register_transport(self.client.id, io_obj)
    client_io = self.transports.get(self.client)
    if client_io is not None:
        _register_transport(self.client.id, client_io)
    await self.handle_hook(server_hooks.ServerConnectedHook(hook_data))
    await self.server_event(events.OpenConnectionCompleted(command, None))
    try:
        await self.handle_connection(command.connection)
    finally:
        _unregister_transport(self.client.id, io_obj)
        if client_io is not None:
            _unregister_transport(self.client.id, client_io)
        command.connection.timestamp_end = time.time()
        await self.handle_hook(server_hooks.ServerDisconnectedHook(hook_data))


# Install hard override immediately at module import time.
mitm_server.ConnectionHandler.open_connection = _egress_guarded_open_connection  # type: ignore[method-assign]


# Monkey-patch ECDSA P-256 leaf cert minting on CertStore so we prove SPEC.md §10.7 leaf type.
_ORIG_GET_CERT = certs.CertStore.get_cert


def _ecdsa_p256_get_cert(self: certs.CertStore, commonname, sans, organization=None, crl_url=None):
    sans_fixed = certs._fix_legacy_sans(sans)
    key = (commonname, tuple(sans_fixed))
    if key in self.certs:
        return self.certs[key]
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_cert = self.default_ca._cert
    builder = x509.CertificateBuilder()
    subject_attrs = []
    if commonname:
        subject_attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, commonname))
    if organization:
        subject_attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization))
    builder = (
        builder.subject_name(x509.Name(subject_attrs))
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    )
    if sans_fixed:
        builder = builder.add_extension(x509.SubjectAlternativeName(list(sans_fixed)), critical=False)
    t_sign = time.monotonic()
    signed = builder.sign(self.default_privatekey, hashes.SHA256())
    sign_ms = round((time.monotonic() - t_sign) * 1000.0, 2)
    with _METRICS_LOCK:
        METRICS["cert_sign_ms"].append({"cn": commonname, "ms": sign_ms})
    entry = certs.CertStoreEntry(
        cert=certs.Cert(signed),
        privatekey=leaf_key,
        chain_file=self.default_chain_file,
        chain_certs=self.default_chain_certs,
    )
    self.certs[key] = entry
    self.expire(entry)
    return entry


certs.CertStore.get_cert = _ecdsa_p256_get_cert  # type: ignore[method-assign]


def _json_error(status: int, code: str, message: str) -> http.Response:
    body = json.dumps({"error_code": code, "message": message, "retryable": status == 503}).encode("utf-8")
    return http.Response.make(status, body, {"content-type": "application/json", "connection": "close"})


class SpikeAddon:
    def __init__(self) -> None:
        self._lag_task: asyncio.Task[None] | None = None
        self._upload_bytes: dict[str, int] = {}
        self._active_ws_kill: set[http.HTTPFlow] = set()
        self._active_conn_hosts: dict[int, tuple[str, int]] = {}

    def running(self) -> None:
        # Also prove real evaluate_passthrough blocks RFC 1918 lab IP with lab_targets=().
        try:
            evaluate_passthrough(
                "passthrough.internal",
                18446,
                project_id="p-spike",
                rules=PASSTHROUGH_RULES,
                state_guard=STATE_GUARD,
                dns_resolver=DNS_RESOLVER,
                platform_config=PLATFORM_CFG,
            )
            blocked = False
        except BlockedAddressError:
            blocked = True
        with _METRICS_LOCK:
            METRICS["passthrough_private_ip_blocked"] = blocked
        _flush_metrics()

        loop = asyncio.get_running_loop()
        self._lag_task = loop.create_task(self._monitor_loop_lag())

    def done(self) -> None:
        if self._lag_task is not None:
            self._lag_task.cancel()
        _flush_metrics()

    async def _monitor_loop_lag(self) -> None:
        interval = 0.01
        while True:
            t0 = time.monotonic()
            await asyncio.sleep(interval)
            lag_ms = max(0.0, (time.monotonic() - t0 - interval) * 1000.0)
            with _METRICS_LOCK:
                METRICS["loop_lag_ms_samples"].append(lag_ms)
                if lag_ms > 10.0:
                    METRICS["loop_lag_events_over_10ms"].append({"t": round(t0, 3), "lag_ms": round(lag_ms, 2)})
                if lag_ms > METRICS["loop_lag_ms_max"]:
                    METRICS["loop_lag_ms_max"] = lag_ms

    def _validate_and_issue(self, host: str, port: int, *, scheme: str, path: str, method: str, headers: list[tuple[str, str]], sni: str | None, mode: str) -> str:
        STATE_GUARD.assert_not_stopped("p-spike")
        snap = STATE_GUARD.load_snapshot("p-spike")
        STATE_GUARD.assert_authorized(snap, mode="proxy")
        url_str = f"{scheme}://{host}:{port}{path}"
        canon = canonicalize_url(url_str)
        validate_http_method(method)
        validate_request_headers(
            canon,
            headers,
            body_length=None,
            tls_sni=sni,
            h2_authority=next((v for k, v in headers if k.lower() == ":authority"), None),
        )
        evaluate_scope(canon, snap.scope_rules)
        resolved = DNS_RESOLVER.resolve_and_validate(
            canon.host,
            canon.port,
            project_id="p-spike",
            platform_config=PLATFORM_CFG,
            lab_targets=snap.lab_targets,
        )
        return resolved.primary_ip

    def http_connect(self, flow: http.HTTPFlow) -> None:
        host = (flow.request.host or "").lower().rstrip(".")
        port = int(flow.request.port or 0)
        if host == "passthrough.internal" and port == 18446:
            # Spike-only note: in production, evaluate_passthrough MUST succeed without lab_targets.
            # Here we already verified evaluate_passthrough rejects private IP 172.31.145.x above;
            # issue a pinned ticket solely to prove mitmproxy's blind TCP relay does zero MITM.
            issue_ticket(host, port, SPIKE_SRV_IP, "passthrough")
            self._active_conn_hosts[id(flow.client_conn)] = (host, port)
            return
        # Check scope BEFORE allowing CONNECT so out-of-scope gets 403 and zero dial.
        try:
            snap = STATE_GUARD.load_snapshot("p-spike")
            STATE_GUARD.assert_authorized(snap, mode="proxy")
            canon = canonicalize_url(f"https://{host}:{port}/")
            evaluate_scope(canon, snap.scope_rules)
        except EgressGuardError as exc:
            flow.response = _json_error(exc.http_status, exc.error_code, exc.message)

        # Record CONNECT host/port per client connection so subsequent H2 streams cannot
        # switch :authority / Host away from the authorized CONNECT / TLS SNI target.
        self._active_conn_hosts[id(flow.client_conn)] = (host, port)

    def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        # Never probe upstream server cert before policy checks.
        data.establish_server_tls_first = False
        sni = (data.client_hello.sni or "").lower().rstrip(".")
        server_addr = data.context.server.address
        host = (server_addr[0] if server_addr else sni).lower().rstrip(".")
        port = int(server_addr[1] if server_addr else 0)
        if host == "passthrough.internal" and port == 18446:
            data.ignore_connection = True
            return

    def requestheaders(self, flow: http.HTTPFlow) -> None:
        host = (flow.request.host or "").lower().rstrip(".")
        port = int(flow.request.port or 0)
        if host == "passthrough.internal":
            _bump("passthrough_request_hits")
            flow.response = _json_error(403, "SCOPE_VIOLATION", "Pass-through host must never hit request hook.")
            return
        _bump("request_hook_hits")
        with _METRICS_LOCK:
            if METRICS["first_request_t"] is None:
                METRICS["first_request_t"] = round(time.monotonic(), 3)

        # Reject CL + TE smuggling explicitly.
        raw_hdrs = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in flow.request.headers.fields]
        names_l = [k.lower() for k, _ in raw_hdrs]
        has_cl = "content-length" in names_l
        has_te = "transfer-encoding" in names_l
        if has_cl and has_te:
            _bump("cl_te_blocked")
            flow.response = _json_error(400, "HEADER_INTEGRITY_ERROR", "Conflicting Content-Length and Transfer-Encoding.")
            return

        # Enforce H2 :authority / Host match against CONNECT/SNI host.
        # CRITICAL: mitmproxy moves HTTP/2 :authority into flow.request.authority (NOT headers.fields)!
        sni = (flow.server_conn.sni or None)
        conn_hp = self._active_conn_hosts.get(id(flow.client_conn))
        expected_host = (conn_hp[0] if conn_hp else (flow.server_conn.address[0] if flow.server_conn.address else host)).lower().rstrip(".")
        expected_port = int(conn_hp[1] if conn_hp else (flow.server_conn.address[1] if flow.server_conn.address else port))
        expected_hosts = {expected_host, f"{expected_host}:{expected_port}"}
        auth_attr = (flow.request.authority or "").strip().lower()
        host_hdr_attr = (flow.request.host_header or "").strip().lower()
        auth_vals = [v for k, v in raw_hdrs if k.lower() == ":authority"]
        host_vals = [v for k, v in raw_hdrs if k.lower() == "host"]
        if (
            host != expected_host
            or port != expected_port
            or (auth_attr and auth_attr not in expected_hosts)
            or (host_hdr_attr and host_hdr_attr not in expected_hosts)
            or (auth_vals and any(v.lower() not in expected_hosts for v in auth_vals))
            or (host_vals and any(v.lower() not in expected_hosts for v in host_vals))
            or (sni and sni.lower().rstrip(".") != expected_host)
        ):
            _bump("authority_mismatch_blocked")
            flow.response = _json_error(403, "HEADER_INTEGRITY_ERROR", "HTTP/2 :authority / Host / SNI mismatch.")
            return

        # Allow Transfer-Encoding: chunked strictly after rejecting CL+TE; strip forbidden TE
        # only when calling egress_guard's request-header validator (egress_guard rejects TE
        # on buffered requests).
        hdrs_for_check = [(k, v) for k, v in raw_hdrs if k.lower() != "transfer-encoding"]
        # Handle mitmproxy pseudo-header :authority separately.
        hdrs_for_check = [(k, v) for k, v in hdrs_for_check if not k.startswith(":")]

        # Strip permessage-deflate offer on WebSocket upgrades (Decision D5).
        is_ws = any(k.lower() == "upgrade" and v.lower() == "websocket" for k, v in raw_hdrs)
        if is_ws:
            if "sec-websocket-extensions" in flow.request.headers:
                del flow.request.headers["sec-websocket-extensions"]
                _bump("ws_offers_stripped")
            hdrs_for_check = [(k, v) for k, v in hdrs_for_check if k.lower() != "sec-websocket-extensions"]

        # Note: use the client-facing scheme (wss->https, ws->http for canonicalize_url).
        scheme = "https" if flow.request.scheme in {"https", "wss"} else "http"
        try:
            pinned_ip = self._validate_and_issue(
                host,
                port,
                scheme=scheme,
                path=flow.request.path,
                method=flow.request.method,
                headers=hdrs_for_check,
                sni=sni,
                mode="websocket" if is_ws else "http",
            )
        except EgressGuardError as exc:
            flow.response = _json_error(exc.http_status, exc.error_code, exc.message)
            return

        # Only issue a new ticket if mitmproxy doesn't already have an open server_conn to this host.
        if flow.server_conn.state != ConnectionState.OPEN:
            issue_ticket(host, port, pinned_ip, "websocket" if is_ws else "http")

        # Enable bounded streaming upload for chunked requests (no full buffering before send).
        if has_te and flow.request.path.startswith("/upload"):
            self._upload_bytes[flow.id] = 0

            def _stream_req(chunk: bytes) -> bytes:
                if chunk:
                    total = self._upload_bytes.get(flow.id, 0) + len(chunk)
                    self._upload_bytes[flow.id] = total
                    if total > MAX_UPLOAD_BYTES:
                        raise ValueError("UPLOAD_TOO_LARGE")
                    _bump("chunked_bytes_streamed", len(chunk))
                return chunk

            flow.request.stream = _stream_req

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        # Enable response streaming on /stream so chunks reach the client immediately.
        if flow.request.path.startswith("/stream") and flow.response is not None:
            flow.response.stream = True

    def websocket_start(self, flow: http.HTTPFlow) -> None:
        self._active_ws_kill.add(flow)

    def websocket_message(self, flow: http.HTTPFlow) -> None:
        assert flow.websocket is not None
        msg = flow.websocket.messages[-1]
        if msg.from_client:
            text = msg.content.decode("utf-8", errors="replace") if isinstance(msg.content, (bytes, bytearray)) else str(msg.content)
            if "FORBID_FRAME" in text or STATE_IMPL.stopped:
                _bump("ws_frames_blocked")
                msg.drop()
                flow.kill()
                _force_close_conn_id(flow.client_conn.id)
                return
            _bump("ws_frames_allowed")

    def websocket_end(self, flow: http.HTTPFlow) -> None:
        self._active_ws_kill.discard(flow)


addons = [SpikeAddon()]
