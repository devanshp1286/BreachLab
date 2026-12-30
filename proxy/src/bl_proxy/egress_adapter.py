"""Single audited adapter enforcing egress_guard ownership of ALL mitmproxy sockets & TLS.

Only this module (and control_client.py strictly for internal_api mTLS) is allowlisted
by test_import_guard.py to import socket/ssl under proxy/.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Callable

from OpenSSL import SSL
from egress_guard import ConcurrencyLease, DnsQueryResponse
from mitmproxy import certs, connection, ctx, tls
from mitmproxy.addons import tlsconfig
from mitmproxy.connection import ConnectionState
from mitmproxy.net import tls as net_tls
from mitmproxy.proxy import commands, events, server as mitm_server, server_hooks
from mitmproxy.proxy.layers.http import _base as http_base, _http1, _http2

from bl_proxy.ca_store import ProjectCACache, create_ephemeral_placeholder_certstore, load_dhparams_readonly
from bl_proxy.errors import format_error_bytes


@dataclass(frozen=True, slots=True)
class DialTicket:
    ticket_id: str
    project_id: str
    host: str
    port: int
    pinned_ip: str
    mode: str  # "http"
    allow_invalid_upstream_tls: bool
    lease: ConcurrencyLease | None
    created_at: float


class _AdapterState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.pending_tickets: dict[tuple[str, int], list[DialTicket]] = {}
        self.active_by_conn: dict[str, list[mitm_server.ConnectionIO]] = {}
        self.active_by_project: dict[str, set[str]] = {}
        self.conn_project: dict[str, str] = {}
        self.release_lease_cb: Callable[[ConcurrencyLease | None], None] | None = None
        self.counters: dict[str, int] = {
            "native_dial_blocked": 0,
            "udp_dial_blocked": 0,
            "ticketed_dials": 0,
        }


ADAPTER_STATE = _AdapterState()
_INSTALLED = False


def set_lease_release_callback(cb: Callable[[ConcurrencyLease | None], None]) -> None:
    ADAPTER_STATE.release_lease_cb = cb


def issue_ticket(
    *,
    project_id: str,
    host: str,
    port: int,
    pinned_ip: str,
    mode: str = "http",
    allow_invalid_upstream_tls: bool = False,
    lease: ConcurrencyLease | None = None,
) -> DialTicket:
    ticket = DialTicket(
        ticket_id=str(uuid.uuid4()),
        project_id=project_id,
        host=host.lower().rstrip("."),
        port=int(port),
        pinned_ip=pinned_ip,
        mode=mode,
        allow_invalid_upstream_tls=bool(allow_invalid_upstream_tls),
        lease=lease,
        created_at=time.monotonic(),
    )
    with ADAPTER_STATE.lock:
        ADAPTER_STATE.pending_tickets.setdefault((ticket.host, ticket.port), []).append(ticket)
    return ticket


def consume_ticket(host: str, port: int) -> DialTicket | None:
    key = (host.lower().rstrip("."), int(port))
    now = time.monotonic()
    with ADAPTER_STATE.lock:
        q = ADAPTER_STATE.pending_tickets.get(key)
        if not q:
            return None
        while q:
            t = q.pop(0)
            if now - t.created_at <= 10.0:
                if not q:
                    ADAPTER_STATE.pending_tickets.pop(key, None)
                return t
            if ADAPTER_STATE.release_lease_cb is not None and t.lease is not None:
                ADAPTER_STATE.release_lease_cb(t.lease)
        ADAPTER_STATE.pending_tickets.pop(key, None)
        return None


def bind_client_project(conn_id: str, project_id: str) -> None:
    with ADAPTER_STATE.lock:
        ADAPTER_STATE.conn_project[conn_id] = project_id
        ADAPTER_STATE.active_by_project.setdefault(project_id, set()).add(conn_id)


def unbind_client_conn(conn_id: str) -> None:
    with ADAPTER_STATE.lock:
        pid = ADAPTER_STATE.conn_project.pop(conn_id, None)
        if pid is not None:
            s = ADAPTER_STATE.active_by_project.get(pid)
            if s is not None:
                s.discard(conn_id)
                if not s:
                    ADAPTER_STATE.active_by_project.pop(pid, None)
        ADAPTER_STATE.active_by_conn.pop(conn_id, None)


def _register_transport(conn_id: str, io_obj: mitm_server.ConnectionIO, project_id: str | None = None) -> None:
    with ADAPTER_STATE.lock:
        items = ADAPTER_STATE.active_by_conn.setdefault(conn_id, [])
        if io_obj not in items:
            items.append(io_obj)
        if project_id:
            ADAPTER_STATE.conn_project[conn_id] = project_id
            ADAPTER_STATE.active_by_project.setdefault(project_id, set()).add(conn_id)


def _unregister_transport(conn_id: str, io_obj: mitm_server.ConnectionIO) -> None:
    with ADAPTER_STATE.lock:
        items = ADAPTER_STATE.active_by_conn.get(conn_id)
        if not items:
            return
        try:
            items.remove(io_obj)
        except ValueError:
            pass
        if not items:
            ADAPTER_STATE.active_by_conn.pop(conn_id, None)


def _close_io_obj(io_obj: mitm_server.ConnectionIO) -> None:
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


def force_close_conn_id(conn_id: str) -> int:
    """Close BOTH client and upstream transports immediately (thread-safe; Spike Catch #4)."""
    with ADAPTER_STATE.lock:
        targets = list(ADAPTER_STATE.active_by_conn.get(conn_id, ()))
    try:
        cur_loop = asyncio.get_running_loop()
    except RuntimeError:
        cur_loop = None
    closed = 0
    for io_obj in targets:
        loop = None
        if io_obj.handler is not None:
            get_loop = getattr(io_obj.handler, "get_loop", None)
            if callable(get_loop):
                try:
                    cand = get_loop()
                    if isinstance(cand, asyncio.AbstractEventLoop) and cand.is_running():
                        loop = cand
                except Exception:
                    loop = None
        if io_obj.writer is not None:
            closed += 1
        if loop is not None and loop is not cur_loop:
            try:
                loop.call_soon_threadsafe(_close_io_obj, io_obj)
                continue
            except Exception:
                pass
        _close_io_obj(io_obj)
    return closed


def force_close_project(project_id: str) -> int:
    """Hard-close every tracked client and upstream socket for project_id."""
    with ADAPTER_STATE.lock:
        conn_ids = list(ADAPTER_STATE.active_by_project.get(project_id, ()))
    total = 0
    for cid in conn_ids:
        total += force_close_conn_id(cid)
    return total


def force_close_all() -> int:
    """Hard-close every tracked connection across all projects."""
    with ADAPTER_STATE.lock:
        conn_ids = list(ADAPTER_STATE.active_by_conn.keys())
    total = 0
    for cid in conn_ids:
        total += force_close_conn_id(cid)
    return total


def _bump(key: str) -> None:
    with ADAPTER_STATE.lock:
        ADAPTER_STATE.counters[key] = ADAPTER_STATE.counters.get(key, 0) + 1


async def _egress_guarded_open_connection(
    self: mitm_server.ConnectionHandler,
    command: commands.OpenConnection,
) -> None:
    """Hard replacement for ConnectionHandler.open_connection: zero native or UDP dialing."""
    addr = command.connection.address
    if not addr:
        await self.server_event(events.OpenConnectionCompleted(command, "No address given."))
        return
    if command.connection.transport_protocol != "tcp":
        _bump("udp_dial_blocked")
        command.connection.error = "UDP_DIAL_BLOCKED"
        await self.server_event(events.OpenConnectionCompleted(command, "UDP_DIAL_BLOCKED"))
        return

    host, port = str(addr[0]), int(addr[1])
    ticket = consume_ticket(host, port)
    if ticket is None:
        _bump("native_dial_blocked")
        command.connection.error = "NATIVE_DIAL_BLOCKED"
        await self.server_event(events.OpenConnectionCompleted(command, "NATIVE_DIAL_BLOCKED"))
        return

    hook_data = server_hooks.ServerConnectionHookData(client=self.client, server=command.connection)
    await self.handle_hook(server_hooks.ServerConnectHook(hook_data))
    if command.connection.error:
        if ADAPTER_STATE.release_lease_cb is not None and ticket.lease is not None:
            ADAPTER_STATE.release_lease_cb(ticket.lease)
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
        raw_sock = None
    except Exception as exc:
        if raw_sock is not None:
            try:
                raw_sock.close()
            except OSError:
                pass
        if ADAPTER_STATE.release_lease_cb is not None and ticket.lease is not None:
            ADAPTER_STATE.release_lease_cb(ticket.lease)
        err = f"EGRESS_DIAL_FAILED:{type(exc).__name__}"
        command.connection.error = err
        await self.handle_hook(server_hooks.ServerConnectErrorHook(hook_data))
        await self.server_event(events.OpenConnectionCompleted(command, err))
        return

    _bump("ticketed_dials")
    command.connection.timestamp_tcp_setup = time.time()
    command.connection.state = ConnectionState.OPEN
    command.connection.peername = writer.get_extra_info("peername")
    command.connection.sockname = writer.get_extra_info("sockname")
    io_obj = mitm_server.ConnectionIO(handler=asyncio.current_task(), reader=reader, writer=writer)
    self.transports[command.connection] = io_obj
    _register_transport(self.client.id, io_obj, project_id=ticket.project_id)
    client_io = self.transports.get(self.client)
    if client_io is not None:
        _register_transport(self.client.id, client_io, project_id=ticket.project_id)
    await self.handle_hook(server_hooks.ServerConnectedHook(hook_data))
    await self.server_event(events.OpenConnectionCompleted(command, None))
    try:
        await self.handle_connection(command.connection)
    finally:
        _unregister_transport(self.client.id, io_obj)
        if client_io is not None:
            _unregister_transport(self.client.id, client_io)
        if ADAPTER_STATE.release_lease_cb is not None and ticket.lease is not None:
            ADAPTER_STATE.release_lease_cb(ticket.lease)
        command.connection.timestamp_end = time.time()
        await self.handle_hook(server_hooks.ServerDisconnectedHook(hook_data))


def _readonly_mem_certstore_from_store(path: str, basename: str, key_size: int, passphrase: bytes | None = None) -> certs.CertStore:
    """Never generate or write CA private keys on disk; load DH params only (Spike Catch #2)."""
    from pathlib import Path

    dh_file = Path(path) / f"{basename}-dhparam.pem"
    dhparams = load_dhparams_readonly(dh_file)
    return create_ephemeral_placeholder_certstore(dhparams)


def _breachlab_json_format_error(status_code: int, message: str) -> bytes:
    if status_code == 502:
        low = (message or "").lower()
        if any(tok in low for tok in ("certificate", "tls", "ssl", "handshake", "verify failed")):
            code = "UPSTREAM_TLS_ERROR"
            safe_msg = "Upstream TLS verification or handshake failed."
        else:
            code = "BAD_GATEWAY"
            safe_msg = "Upstream connection or TLS verification failed."
    elif status_code == 400:
        code = "BAD_REQUEST"
        safe_msg = "Malformed proxy request."
    else:
        code = "PROXY_ERROR"
        safe_msg = "Proxy request failed."
    return format_error_bytes(error_code=code, message=safe_msg, retryable=False)


def _breachlab_h1_make_error_response(status_code: int, message: str = "") -> bytes:
    from mitmproxy import http as mhttp
    from mitmproxy.net.http import http1

    body = _breachlab_json_format_error(status_code, message)
    resp = mhttp.Response.make(
        status_code,
        body,
        mhttp.Headers(
            Connection="close",
            Content_Type="application/json",
            X_Content_Type_Options="nosniff",
            Cache_Control="no-store",
        ),
    )
    return http1.assemble_response(resp)


def install_adapter_hooks() -> None:
    """Install egress_guard socket, read-only CertStore, and JSON error overrides once."""
    global _INSTALLED
    if _INSTALLED:
        return
    mitm_server.ConnectionHandler.open_connection = _egress_guarded_open_connection  # type: ignore[method-assign]
    certs.CertStore.from_store = staticmethod(_readonly_mem_certstore_from_store)  # type: ignore[method-assign]
    http_base.format_error = _breachlab_json_format_error  # type: ignore[assignment]
    _http1.format_error = _breachlab_json_format_error  # type: ignore[assignment]
    _http2.format_error = _breachlab_json_format_error  # type: ignore[assignment]
    _http1.make_error_response = _breachlab_h1_make_error_response  # type: ignore[assignment]
    _INSTALLED = True


def build_client_tls_connection(
    *,
    ca_cache: ProjectCACache,
    project_id: str,
    tls_start: tls.TlsData,
    dhparams: object,
) -> bool:
    """Sign a distinct ECDSA P-256 90-day leaf cert from the project's RAM-only CA (Spike Catch #5)."""
    client: connection.Client = tls_start.conn  # type: ignore[assignment]
    server: connection.Server = tls_start.context.server
    altnames = []
    if client.sni:
        altnames.append(tlsconfig._ip_or_dns_name(client.sni))
    elif server.address:
        altnames.append(tlsconfig._ip_or_dns_name(server.address[0]))
    cn = str(altnames[0].value) if altnames else (client.sni or "breachlab-leaf")
    leaf = ca_cache.get_or_issue_leaf(project_id=project_id, common_name=cn, sans=altnames)
    if leaf is None:
        return False

    cipher_list = client.cipher_list or tlsconfig._default_ciphers(net_tls.Version[ctx.options.tls_version_client_min])
    ssl_ctx = net_tls.create_client_proxy_context(
        method=net_tls.Method.TLS_SERVER_METHOD,
        min_version=net_tls.Version.TLS1_2,
        max_version=net_tls.Version.UNBOUNDED,
        cipher_list=tuple(cipher_list),
        ecdh_curve=net_tls.get_curve(ctx.options.tls_ecdh_curve_client),
        chain_file=None,
        request_client_cert=False,
        alpn_select_callback=tlsconfig.alpn_select_callback,
        extra_chain_certs=(),
        dhparams=dhparams,
    )
    ssl_conn = SSL.Connection(ssl_ctx)
    ssl_conn.use_certificate(leaf.cert.to_cryptography())
    ssl_conn.use_privatekey(leaf.privatekey)
    ssl_conn.set_app_data(
        tlsconfig.AppData(
            client_alpn=client.alpn,
            server_alpn=server.alpn,
            http2=ctx.options.http2,
        )
    )
    ssl_conn.set_accept_state()
    tls_start.ssl_conn = ssl_conn
    return True


def build_server_tls_connection(
    *,
    tls_start: tls.TlsData,
    allow_invalid_upstream_tls: bool,
    extra_ca_pemfile: str | None = None,
) -> None:
    """Enforce strict TLS 1.2+ hostname verification unless project explicitly allows invalid TLS."""
    client: connection.Client = tls_start.context.client
    server: connection.Server = tls_start.conn  # type: ignore[assignment]
    assert server.address
    verify = net_tls.Verify.VERIFY_NONE if allow_invalid_upstream_tls else net_tls.Verify.VERIFY_PEER
    if server.sni is None:
        server.sni = client.sni or server.address[0]
    if not server.alpn_offers and client.alpn_offers:
        server.alpn_offers = tuple(client.alpn_offers) if ctx.options.http2 else tuple(x for x in client.alpn_offers if x != b"h2")
    cipher_list = server.cipher_list or tlsconfig._default_ciphers(net_tls.Version.TLS1_2)
    ssl_ctx = net_tls.create_proxy_server_context(
        method=net_tls.Method.TLS_CLIENT_METHOD,
        min_version=net_tls.Version.TLS1_2,
        max_version=net_tls.Version.UNBOUNDED,
        cipher_list=tuple(cipher_list),
        ecdh_curve=net_tls.get_curve(ctx.options.tls_ecdh_curve_server),
        verify=verify,
        ca_path=None,
        ca_pemfile=extra_ca_pemfile,
        client_cert=None,
        legacy_server_connect=allow_invalid_upstream_tls,
    )
    ssl_conn = SSL.Connection(ssl_ctx)
    if server.sni:
        param = SSL._lib.SSL_get0_param(ssl_conn._ssl)
        SSL._lib.X509_VERIFY_PARAM_set_hostflags(param, tlsconfig.DEFAULT_HOSTFLAGS)
        try:
            ip_bytes = ipaddress.ip_address(server.sni).packed
        except ValueError:
            host_name = server.sni.encode("idna")
            ssl_conn.set_tlsext_host_name(host_name)
            ok = SSL._lib.X509_VERIFY_PARAM_set1_host(param, host_name, len(host_name))
            SSL._openssl_assert(ok == 1)
        else:
            ok = SSL._lib.X509_VERIFY_PARAM_set1_ip(param, ip_bytes, len(ip_bytes))
            SSL._openssl_assert(ok == 1)
    elif verify is not net_tls.Verify.VERIFY_NONE:
        raise ValueError("Cannot validate upstream certificate hostname without SNI.")
    if server.alpn_offers:
        ssl_conn.set_alpn_protos(list(server.alpn_offers))
    ssl_conn.set_connect_state()
    tls_start.ssl_conn = ssl_conn


class ProxyDnsBackend:
    """egress_guard DnsLookupBackend with explicit lab-override map and system fallback."""

    def __init__(self, lab_overrides: tuple[tuple[str, str], ...] = ()) -> None:
        self._overrides: dict[str, list[str]] = {}
        for host, ip_s in lab_overrides:
            self._overrides.setdefault(host.lower().rstrip("."), []).append(ip_s)

    def query(self, name: str, qtype: str) -> DnsQueryResponse:
        clean = name.lower().rstrip(".")
        if clean in self._overrides:
            addrs = []
            for ip_s in self._overrides[clean]:
                ver = ipaddress.ip_address(ip_s).version
                if (qtype == "A" and ver == 4) or (qtype == "AAAA" and ver == 6):
                    addrs.append(ip_s)
            return DnsQueryResponse(addresses=tuple(addrs), ttl_seconds=30)

        family = socket.AF_INET if qtype == "A" else socket.AF_INET6
        try:
            infos = socket.getaddrinfo(clean, None, family=family, type=socket.SOCK_STREAM)
        except socket.gaierror:
            return DnsQueryResponse(addresses=(), ttl_seconds=10)
        seen: list[str] = []
        for info in infos:
            ip_s = str(info[4][0]).split("%", 1)[0]
            if ip_s not in seen:
                seen.append(ip_s)
        return DnsQueryResponse(addresses=tuple(seen), ttl_seconds=30)
