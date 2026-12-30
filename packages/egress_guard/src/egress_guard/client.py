"""Single shared IP-pinned HTTP/1.1, HTTP/2, and WebSocket egress client.

Enforces all 11 fail-closed pipeline steps (SPEC.md §5.2):
1. Kill-switch check (Global & Project Stop-All)
2. Strict URL/scheme/host/path canonicalization
3. Host / :authority / TLS SNI / CONNECT / framing header integrity
4. Authorization validity & mode check
5. Scope evaluation (excludes always override includes)
6. Literal IP / DNS validation (CNAME loop/depth, mixed A/AAAA, TTL pin, rebind block)
7. Budget reservation
8. Direct IP-pinned TCP/TLS socket dial (HTTP_PROXY/HTTPS_PROXY/ALL_PROXY strictly ignored;
   TLS SNI & certificate hostname verification always run against original canonical host)
9. Scope/pin-keyed connection pooling (never reuses sockets across scope/authz/pin changes)
10. Manual hop-by-hop redirects (default OFF; strips Authorization/Cookie/Proxy-Authorization
    cross-origin; blocks https->http downgrade; caps hops)
11. WebSockets: handshake runs steps 1-10; per-frame re-check of kill-switch, authz, scope_hash,
    scope, and budget; background watcher terminates socket <= 5 s on revocation/scope-change/Stop-All.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from collections.abc import Callable, Iterable, Sequence
from urllib.parse import urljoin

import h11
import wsproto.connection
import wsproto.events
import wsproto.frame_protocol
import wsproto.handshake
import wsproto.utilities
from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import (
    ConnectionTerminated,
    DataReceived,
    InformationalResponseReceived,
    PingReceived,
    ResponseReceived,
    StreamEnded,
    StreamReset,
    TrailersReceived,
    WindowUpdated,
)
from h2.exceptions import DenialOfServiceError, H2Error, ProtocolError
from h2.settings import SettingCodes
from hpack import HPACKError

from egress_guard.canonicalize import (
    CanonicalUrl,
    canonicalize_url,
    validate_http_method,
    validate_request_headers,
)
from egress_guard.dns_resolver import ResolvedTarget, ValidatedDnsResolver
from egress_guard.errors import (
    AuthorizationError,
    EgressGuardError,
    HeaderIntegrityError,
    InvalidUrlError,
    ScopeViolationError,
    StateUnavailableError,
)
from egress_guard.ip_policy import PlatformAddressConfig, evaluate_ip
from egress_guard.passthrough import _matches_passthrough
from egress_guard.scope_eval import evaluate_scope, exact_punycode_hosts
from egress_guard.state_provider import (
    ConcurrencyHook,
    ConcurrencyLease,
    FailClosedStateGuard,
    PassthroughRule,
    ProjectPolicySnapshot,
)

DEFAULT_CONNECT_TIMEOUT_S = 10.0
DEFAULT_READ_TIMEOUT_S = 30.0
DEFAULT_MAX_REDIRECTS = 10
HARD_MAX_REDIRECTS = 20
DEFAULT_MAX_REQUEST_BYTES = 10 * 1024 * 1024  # 10 MB
HARD_MAX_REQUEST_BYTES = 25 * 1024 * 1024  # 25 MB
DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MB
DEFAULT_MAX_HEADERS = 256
DEFAULT_MAX_HEADER_BYTES = 65536
DEFAULT_H2_MAX_HEADER_LIST_SIZE = 65536
DEFAULT_H2_MAX_HEADER_COUNT = 256
DEFAULT_H2_MAX_PRE_RESPONSE_BYTES = 512 * 1024
DEFAULT_H2_MAX_CONTROL_FRAMES = 512
DEFAULT_H2_MAX_EMPTY_DATA_FRAMES = 64
DEFAULT_H2_MAX_NON_BODY_BYTES = 512 * 1024
WS_MAX_FRAME_BYTES = 1 * 1024 * 1024  # 1 MB
DEFAULT_WATCH_INTERVAL_S = 0.2
MAX_WATCH_INTERVAL_S = 1.0
MAX_POOL_GLOBAL = 200
MAX_POOL_PROJECT = 50
MAX_POOL_TARGET = 10
MAX_WS_GLOBAL = 50
MAX_WS_PROJECT = 20
MAX_WS_TARGET = 5
_STRICT_DIGITS_RE = re.compile(r"\A[0-9]+\Z")
_STATUS_CODE_RE = re.compile(r"\A[1-5][0-9]{2}\Z")

_SENSITIVE_CROSS_ORIGIN_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization"})
_STRIP_REQUEST_HEADERS = frozenset({"proxy-connection", "proxy-authorization"})
_H2_FORBIDDEN_HEADERS = frozenset({"connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade", "host"})


@dataclass(frozen=True, slots=True)
class GuardedResponse:
    status_code: int
    headers: tuple[tuple[str, str], ...]
    body: bytes
    protocol: str
    final_url: str
    pinned_ip: str
    lab_override: bool
    redirect_chain: tuple[str, ...] = ()
    reused_connection: bool = False

    def get_header(self, name: str, default: str | None = None) -> str | None:
        target = name.lower()
        for k, v in self.headers:
            if k.lower() == target:
                return v
        return default


@dataclass
class _PooledSocket:
    sock: socket.socket
    project_id: str
    origin: tuple[str, str, int]
    pinned_ip: str
    protocol: str
    scope_hash: str
    authz_id: str
    pin_expires_at: float
    allow_invalid_tls: bool = False
    ca_file: str = ""


@dataclass
class _PooledH2Connection:
    sock: socket.socket
    conn: H2Connection
    project_id: str
    origin: tuple[str, str, int]
    pinned_ip: str
    scope_hash: str
    authz_id: str
    pin_expires_at: float
    allow_invalid_tls: bool = False
    ca_file: str = ""
    broken: bool = False


def _build_ssl_context(*, ca_file: str | None, allow_invalid_tls: bool, alpn: Sequence[str] = ()) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if allow_invalid_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        if ca_file:
            ctx.load_verify_locations(cafile=ca_file)
        else:
            ctx.load_default_certs()
    if alpn:
        ctx.set_alpn_protocols(list(alpn))
    return ctx


def _dial_pinned_socket(
    pinned_ip: str,
    url: CanonicalUrl,
    *,
    connect_timeout: float,
    read_timeout: float,
    ca_file: str | None,
    allow_invalid_tls: bool,
    alpn: Sequence[str] = (),
) -> socket.socket:
    """Connect directly to pinned_ip (NEVER performs DNS and NEVER honors proxy env vars)."""
    ip_obj = ipaddress.ip_address(pinned_ip)
    family = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
    raw_sock = socket.socket(family, socket.SOCK_STREAM)
    raw_sock.settimeout(connect_timeout)
    try:
        raw_sock.connect((pinned_ip, url.port))
        if url.scheme in {"https", "wss"}:
            ctx = _build_ssl_context(ca_file=ca_file, allow_invalid_tls=allow_invalid_tls, alpn=alpn)
            try:
                tls_sock = ctx.wrap_socket(raw_sock, server_hostname=url.host)
            except ssl.SSLError as exc:
                raw_sock.close()
                raise EgressGuardError(
                    "UPSTREAM_TLS_ERROR",
                    "Upstream TLS certificate or hostname verification failed.",
                    http_status=502,
                ) from exc
            tls_sock.settimeout(read_timeout)
            return tls_sock
        raw_sock.settimeout(read_timeout)
        return raw_sock
    except EgressGuardError:
        raise
    except socket.timeout as exc:
        raw_sock.close()
        raise EgressGuardError("UPSTREAM_TIMEOUT", "Upstream TCP connect timed out.", http_status=504, retryable=True) from exc
    except OSError as exc:
        raw_sock.close()
        raise EgressGuardError("UPSTREAM_CONNECT_FAILED", "Failed to connect to upstream target.", http_status=502) from exc


def _force_close_socket(sock: socket.socket | None) -> None:
    if sock is None:
        return
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


@dataclass(eq=False)
class _ActiveSlot:
    project_id: str
    target_hp: tuple[str, int]
    sock: socket.socket | None = None
    aborted: bool = False


def _read_chunked(sock: socket.socket, *, max_bytes: int) -> bytes:
    """Decode an HTTP/1.1 chunked body stream using pinned h11."""
    conn = h11.Connection(h11.CLIENT, max_incomplete_event_size=DEFAULT_MAX_HEADER_BYTES)
    conn.send(
        h11.Request(
            method=b"GET",
            target=b"/",
            headers=[(b"host", b"chunked.local")],
        )
    )
    conn.send(h11.EndOfMessage())
    conn.receive_data(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
    out = bytearray()
    trailer_count = 0
    trailer_bytes = 0
    while True:
        try:
            event = conn.next_event()
        except (h11.RemoteProtocolError, h11.LocalProtocolError) as exc:
            raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", "Malformed HTTP chunked stream.", http_status=502) from exc
        if event is h11.NEED_DATA:
            chunk = sock.recv(65536)
            if not chunk:
                raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", "Truncated HTTP chunked body.", http_status=502)
            try:
                conn.receive_data(chunk)
            except (h11.RemoteProtocolError, h11.LocalProtocolError) as exc:
                raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", "Malformed HTTP chunked stream.", http_status=502) from exc
            continue
        if isinstance(event, h11.Response):
            continue
        if isinstance(event, h11.Data):
            if len(out) + len(event.data) > max_bytes:
                raise EgressGuardError("RESPONSE_TOO_LARGE", "Upstream chunked response exceeds maximum allowed size.", http_status=502)
            out.extend(event.data)
            continue
        if isinstance(event, h11.EndOfMessage):
            for k, v in event.headers:
                trailer_count += 1
                trailer_bytes += len(k) + len(v) + 4
                if trailer_count > DEFAULT_MAX_HEADERS or trailer_bytes > DEFAULT_MAX_HEADER_BYTES:
                    raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", "HTTP chunked trailers exceed limit.", http_status=502)
            return bytes(out)
        raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", "Unexpected event in HTTP chunked stream.", http_status=502)


def _send_and_recv_http1(
    sock: socket.socket,
    *,
    method: str,
    url: CanonicalUrl,
    headers: Sequence[tuple[str, str]],
    body: bytes,
    keep_alive: bool,
    max_response_bytes: int,
) -> tuple[int, tuple[tuple[str, str], ...], bytes, bool]:
    norm_method = validate_http_method(method)
    validate_request_headers(url, headers, body_length=len(body))
    if len(headers) > DEFAULT_MAX_HEADERS:
        raise HeaderIntegrityError("HEADER_MISMATCH", "Outbound header count exceeds limit.")
    outbound_header_bytes = sum(len(k) + len(v) + 4 for k, v in headers)
    if outbound_header_bytes > DEFAULT_MAX_HEADER_BYTES:
        raise HeaderIntegrityError("HEADER_MISMATCH", "Outbound headers exceed maximum allowed size.")

    target = url.wire_path + (f"?{url.query}" if url.query else "")
    has_host = any(k.lower() == "host" for k, _ in headers)
    has_cl = any(k.lower() == "content-length" for k, _ in headers)
    has_conn = any(k.lower() == "connection" for k, _ in headers)

    default_port = 443 if url.scheme == "https" else 80
    host_hdr = url.formatted_authority if url.port != default_port else (f"[{url.host}]" if url.ip_version == 6 else url.host)

    req_hdrs: list[tuple[bytes, bytes]] = []
    try:
        if not has_host:
            req_hdrs.append((b"Host", host_hdr.encode("latin-1")))
        for k, v in headers:
            if k.lower() in _STRIP_REQUEST_HEADERS:
                continue
            req_hdrs.append((k.encode("latin-1"), v.encode("latin-1")))
        if body and not has_cl:
            req_hdrs.append((b"Content-Length", str(len(body)).encode("ascii")))
        if not has_conn:
            req_hdrs.append((b"Connection", b"keep-alive" if keep_alive else b"close"))
        target_bytes = target.encode("ascii")
        method_bytes = norm_method.encode("ascii")
    except UnicodeEncodeError as exc:
        raise HeaderIntegrityError("HEADER_MISMATCH", "Request contains invalid non-latin-1/non-ASCII characters.") from exc

    conn = h11.Connection(h11.CLIENT, max_incomplete_event_size=DEFAULT_MAX_HEADER_BYTES)
    try:
        wire_out = bytearray(conn.send(h11.Request(method=method_bytes, target=target_bytes, headers=req_hdrs)))
        if body:
            wire_out.extend(conn.send(h11.Data(data=body)))
        wire_out.extend(conn.send(h11.EndOfMessage()))
    except h11.LocalProtocolError as exc:
        raise HeaderIntegrityError("HEADER_MISMATCH", f"Invalid outbound HTTP/1.1 request: {exc}") from exc
    sock.sendall(bytes(wire_out))

    resp_headers: list[tuple[str, str]] = []
    cl_values: list[str] = []
    te_values: list[str] = []
    status_code: int | None = None
    event_http_version = b"1.1"
    conn_close = False
    eof_seen = False
    is_chunked = False
    has_forbidden_body_hdr = False
    resp_body_buf = bytearray()
    total_header_bytes = 0
    raw_head_bytes = 0
    max_head_bytes = DEFAULT_MAX_HEADER_BYTES + 16384

    while True:
        try:
            event = conn.next_event()
        except (h11.RemoteProtocolError, h11.LocalProtocolError) as exc:
            raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", f"Malformed HTTP/1.x response: {exc}", http_status=502) from exc

        if event is h11.NEED_DATA:
            chunk = sock.recv(65536)
            if not chunk:
                eof_seen = True
                conn_close = True
                try:
                    conn.receive_data(b"")
                except (h11.RemoteProtocolError, h11.LocalProtocolError) as exc:
                    raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", "Truncated HTTP/1.x response.", http_status=502) from exc
                continue
            if status_code is None:
                raw_head_bytes += len(chunk)
                if raw_head_bytes > max_head_bytes:
                    raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", "Upstream HTTP/1.x headers exceed limit.", http_status=502)
            try:
                conn.receive_data(chunk)
            except (h11.RemoteProtocolError, h11.LocalProtocolError) as exc:
                raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", f"Malformed HTTP/1.x response: {exc}", http_status=502) from exc
            continue

        if isinstance(event, h11.InformationalResponse):
            raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", "Unexpected HTTP/1.x informational response.", http_status=502)

        if isinstance(event, h11.Response):
            if not (200 <= event.status_code <= 599):
                raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", "Invalid HTTP/1.x status code.", http_status=502)
            status_code = event.status_code
            event_http_version = event.http_version
            if event_http_version not in (b"1.0", b"1.1"):
                raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", "Unsupported HTTP/1.x version.", http_status=502)
            if event_http_version == b"1.0":
                conn_close = True
            for raw_k, raw_v in event.headers:
                k = raw_k.decode("latin-1")
                v = raw_v.decode("latin-1").strip()
                total_header_bytes += len(raw_k) + len(raw_v) + 4
                if len(resp_headers) >= DEFAULT_MAX_HEADERS or total_header_bytes > DEFAULT_MAX_HEADER_BYTES:
                    raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", "Upstream HTTP/1.x headers exceed limit.", http_status=502)
                resp_headers.append((k, v))
                kl = k.lower()
                if kl == "content-length":
                    if not _STRICT_DIGITS_RE.fullmatch(v):
                        raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", "Invalid Content-Length in upstream response.", http_status=502)
                    cl_values.append(v)
                elif kl == "transfer-encoding":
                    te_values.append(v.lower())
                    if v.lower() != "chunked":
                        raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", "Unsupported Transfer-Encoding in upstream response.", http_status=502)
                elif kl == "connection":
                    if "close" in {tok.strip().lower() for tok in v.split(",")}:
                        conn_close = True

            if len(te_values) > 1:
                raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", "Multiple Transfer-Encoding headers in upstream response.", http_status=502)
            is_chunked = len(te_values) == 1
            if is_chunked and cl_values:
                raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", "Conflicting Content-Length and Transfer-Encoding in upstream response.", http_status=502)
            if len(set(cl_values)) > 1:
                raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", "Conflicting duplicate Content-Length headers in upstream response.", http_status=502)
            content_length = int(cl_values[0], 10) if cl_values else None
            if content_length is not None and content_length > max_response_bytes:
                raise EgressGuardError("RESPONSE_TOO_LARGE", "Upstream response exceeds maximum allowed size.", http_status=502)
            if status_code in (204, 304) and (is_chunked or any(int(v, 10) != 0 for v in cl_values)):
                has_forbidden_body_hdr = True
            if norm_method != "HEAD" and status_code not in (204, 304) and not is_chunked and not cl_values:
                conn_close = True
            continue

        if isinstance(event, h11.Data):
            if len(resp_body_buf) + len(event.data) > max_response_bytes:
                raise EgressGuardError("RESPONSE_TOO_LARGE", "Upstream response exceeds maximum allowed size.", http_status=502)
            resp_body_buf.extend(event.data)
            continue

        if isinstance(event, h11.EndOfMessage):
            trailer_count = 0
            trailer_bytes = 0
            for raw_k, raw_v in event.headers:
                trailer_count += 1
                trailer_bytes += len(raw_k) + len(raw_v) + 4
                if trailer_count > DEFAULT_MAX_HEADERS or trailer_bytes > DEFAULT_MAX_HEADER_BYTES:
                    raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", "HTTP chunked trailers exceed limit.", http_status=502)
            break

        if isinstance(event, h11.ConnectionClosed):
            if status_code is not None and not is_chunked and not cl_values:
                conn_close = True
                break
            raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", "Truncated HTTP/1.x response.", http_status=502)

    if status_code is None:
        raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", "Malformed or truncated HTTP/1.x status line.", http_status=502)

    has_clear_framing = (
        norm_method == "HEAD"
        or status_code in (204, 304)
        or is_chunked
        or bool(cl_values)
    )
    can_reuse = (
        keep_alive
        and not conn_close
        and not eof_seen
        and has_clear_framing
        and not has_forbidden_body_hdr
        and event_http_version == b"1.1"
        and conn.our_state is h11.DONE
        and conn.their_state is h11.DONE
        and not conn.trailing_data[0]
    )
    return status_code, tuple(resp_headers), bytes(resp_body_buf), can_reuse


def _flush_h2(sock: socket.socket, conn: H2Connection, *, ignore_close_err: bool = False) -> None:
    pending = conn.data_to_send()
    if not pending:
        return
    try:
        sock.sendall(pending)
    except OSError:
        if not ignore_close_err:
            raise


def _abort_h2(sock: socket.socket, conn: H2Connection, message: str, *, error_code: int = 1) -> None:
    try:
        conn.close_connection(error_code=error_code)
        _flush_h2(sock, conn, ignore_close_err=True)
    except Exception:
        pass
    raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", message, http_status=502)


def _header_octets_len(val: str | bytes) -> int:
    return len(val.encode("latin-1")) if isinstance(val, str) else len(val)


def _send_and_recv_http2(
    sock: socket.socket,
    *,
    method: str,
    url: CanonicalUrl,
    headers: Sequence[tuple[str, str]],
    body: bytes,
    max_response_bytes: int,
    h2_conn: H2Connection | None = None,
) -> tuple[int, tuple[tuple[str, str], ...], bytes, H2Connection, bool]:
    norm_method = validate_http_method(method)
    validate_request_headers(url, headers, body_length=len(body))
    if len(headers) > DEFAULT_MAX_HEADERS:
        raise HeaderIntegrityError("HEADER_MISMATCH", "Outbound header count exceeds limit.")
    if url.scheme == "https" and isinstance(sock, ssl.SSLSocket):
        proto = sock.selected_alpn_protocol()
        if proto != "h2":
            raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", "Upstream did not negotiate HTTP/2 (ALPN h2).", http_status=502)

    target = url.wire_path + (f"?{url.query}" if url.query else "")
    default_port = 443 if url.scheme == "https" else 80
    authority = url.formatted_authority if url.port != default_port else (f"[{url.host}]" if url.ip_version == 6 else url.host)

    h2_headers: list[tuple[str, str]] = [
        (":method", norm_method),
        (":scheme", url.scheme),
        (":authority", authority),
        (":path", target),
    ]
    for k, v in headers:
        kl = k.lower()
        if kl in _H2_FORBIDDEN_HEADERS or kl.startswith(":"):
            continue
        h2_headers.append((kl, v))

    if h2_conn is None:
        config = H2Configuration(
            client_side=True,
            header_encoding="latin-1",
            validate_outbound_headers=True,
            normalize_outbound_headers=True,
            validate_inbound_headers=True,
            normalize_inbound_headers=True,
        )
        conn = H2Connection(config=config)
        conn.initiate_connection()
        conn.update_settings(
            {
                SettingCodes.ENABLE_PUSH: 0,
                SettingCodes.MAX_CONCURRENT_STREAMS: 1,
                SettingCodes.MAX_HEADER_LIST_SIZE: DEFAULT_H2_MAX_HEADER_LIST_SIZE,
            }
        )
        # Apply strict inbound HPACK header list cap immediately (before server SETTINGS ACK).
        conn.decoder.max_header_list_size = DEFAULT_H2_MAX_HEADER_LIST_SIZE
    else:
        conn = h2_conn

    stream_id = conn.get_next_available_stream_id()
    body_offset = 0
    body_done = len(body) == 0

    try:
        conn.send_headers(stream_id, h2_headers, end_stream=body_done)
    except H2Error as exc:
        raise HeaderIntegrityError("INVALID_HEADER", f"Invalid outbound HTTP/2 headers: {exc}") from exc

    _flush_h2(sock, conn)

    def _drain_outbound_body() -> None:
        nonlocal body_offset, body_done
        while not body_done:
            win = conn.local_flow_control_window(stream_id)
            max_chunk = min(len(body) - body_offset, conn.max_outbound_frame_size, win)
            if max_chunk <= 0:
                break
            chunk_end = body_offset + max_chunk
            end_now = chunk_end >= len(body)
            conn.send_data(stream_id, body[body_offset:chunk_end], end_stream=end_now)
            body_offset = chunk_end
            body_done = end_now
            _flush_h2(sock, conn)

    _drain_outbound_body()

    resp_headers: list[tuple[str, str]] = []
    status_code: int | None = None
    body_buf = bytearray()
    stream_ended = False
    saw_goaway = False
    header_count = 0
    header_list_bytes = 0
    pre_response_bytes = 0
    non_body_bytes = 0
    empty_data_frames = 0
    control_frames = 0

    def _account_headers(raw_hdrs: Sequence[tuple[str | bytes, str | bytes]]) -> None:
        nonlocal header_count, header_list_bytes
        for name, val in raw_hdrs:
            header_count += 1
            if header_count > DEFAULT_H2_MAX_HEADER_COUNT:
                _abort_h2(sock, conn, "Upstream exceeded maximum HTTP/2 header count.")
            header_list_bytes += _header_octets_len(name) + _header_octets_len(val) + 32
            if header_list_bytes > DEFAULT_H2_MAX_HEADER_LIST_SIZE:
                _abort_h2(sock, conn, "Upstream exceeded maximum HTTP/2 header list size.")

    while not (stream_ended and status_code is not None):
        chunk = sock.recv(65536)
        if not chunk:
            if stream_ended and status_code is not None:
                saw_goaway = True
                break
            raise EgressGuardError(
                "UPSTREAM_PROTOCOL_ERROR",
                "Upstream closed HTTP/2 connection before response completed.",
                http_status=502,
            )

        if status_code is None:
            pre_response_bytes += len(chunk)
            if pre_response_bytes > DEFAULT_H2_MAX_PRE_RESPONSE_BYTES:
                _abort_h2(sock, conn, "Upstream exceeded HTTP/2 pre-response frame limit.")

        prev_body_len = len(body_buf)
        try:
            events = conn.receive_data(chunk)
        except (DenialOfServiceError, ProtocolError, H2Error, HPACKError) as exc:
            _flush_h2(sock, conn, ignore_close_err=True)
            raise EgressGuardError(
                "UPSTREAM_PROTOCOL_ERROR",
                f"Upstream HTTP/2 protocol error: {exc}",
                http_status=502,
            ) from exc

        for event in events:
            if isinstance(event, InformationalResponseReceived):
                control_frames += 1
                if event.stream_id == stream_id:
                    _account_headers(event.headers)
            elif isinstance(event, ResponseReceived):
                if event.stream_id != stream_id:
                    continue
                _account_headers(event.headers)
                for raw_name, raw_val in event.headers:
                    k = raw_name.decode("latin-1") if isinstance(raw_name, bytes) else raw_name
                    v = raw_val.decode("latin-1") if isinstance(raw_val, bytes) else raw_val
                    if k == ":status":
                        if not _STATUS_CODE_RE.fullmatch(v):
                            _abort_h2(sock, conn, "Upstream returned invalid HTTP/2 :status header.")
                        status_code = int(v, 10)
                    elif not k.startswith(":"):
                        resp_headers.append((k, v))
            elif isinstance(event, TrailersReceived):
                if event.stream_id == stream_id:
                    _account_headers(event.headers)
            elif isinstance(event, DataReceived):
                if event.stream_id != stream_id:
                    continue
                if not event.data:
                    empty_data_frames += 1
                    if empty_data_frames > DEFAULT_H2_MAX_EMPTY_DATA_FRAMES:
                        _abort_h2(sock, conn, "Upstream exceeded empty HTTP/2 DATA frame limit.")
                if len(body_buf) + len(event.data) > max_response_bytes:
                    try:
                        conn.reset_stream(stream_id)
                        _flush_h2(sock, conn, ignore_close_err=True)
                    except Exception:
                        pass
                    raise EgressGuardError(
                        "RESPONSE_TOO_LARGE",
                        "Upstream HTTP/2 response exceeds maximum allowed size.",
                        http_status=502,
                    )
                body_buf.extend(event.data)
                conn.acknowledge_received_data(event.flow_controlled_length, stream_id)
            elif isinstance(event, StreamEnded):
                if event.stream_id == stream_id:
                    stream_ended = True
            elif isinstance(event, StreamReset):
                if event.stream_id == stream_id:
                    raise EgressGuardError(
                        "UPSTREAM_PROTOCOL_ERROR",
                        f"Upstream reset HTTP/2 stream (error_code={int(event.error_code)}).",
                        http_status=502,
                    )
            elif isinstance(event, ConnectionTerminated):
                saw_goaway = True
                if not (stream_ended and status_code is not None):
                    raise EgressGuardError(
                        "UPSTREAM_PROTOCOL_ERROR",
                        f"Upstream sent HTTP/2 GOAWAY before response (error_code={int(event.error_code)}).",
                        http_status=502,
                    )
            elif isinstance(event, (PingReceived, WindowUpdated)):
                control_frames += 1

        if control_frames > DEFAULT_H2_MAX_CONTROL_FRAMES:
            _abort_h2(sock, conn, "Upstream exceeded HTTP/2 control frame limit.")
        body_delta = len(body_buf) - prev_body_len
        if len(chunk) > body_delta:
            non_body_bytes += len(chunk) - body_delta
            if non_body_bytes > DEFAULT_H2_MAX_NON_BODY_BYTES:
                _abort_h2(sock, conn, "Upstream exceeded HTTP/2 framing overhead limit.")

        _flush_h2(sock, conn, ignore_close_err=(stream_ended or body_done))
        if not body_done and not stream_ended:
            _drain_outbound_body()

    if status_code is None:
        raise EgressGuardError("UPSTREAM_PROTOCOL_ERROR", "Missing :status in HTTP/2 response.", http_status=502)
    can_reuse = (not saw_goaway) and (conn.highest_outbound_stream_id < 0x7FFFFFF0)
    return status_code, tuple(resp_headers), bytes(body_buf), conn, can_reuse


class _StrictWsHandshake(wsproto.handshake.H11Handshake):
    """wsproto H11Handshake enforcing 64 KB header budget and strict duplicate-header checks."""

    def __init__(self) -> None:
        super().__init__(wsproto.connection.ConnectionType.CLIENT)
        self._h11_connection = h11.Connection(h11.CLIENT, max_incomplete_event_size=DEFAULT_MAX_HEADER_BYTES)

    def _establish_client_connection(self, event: h11.InformationalResponse) -> wsproto.events.AcceptConnection:
        if len(event.headers) > DEFAULT_MAX_HEADERS:
            raise wsproto.utilities.RemoteProtocolError(
                "WebSocket upgrade response headers exceed limit.",
                event_hint=wsproto.events.RejectConnection(),
            )
        hdr_bytes = sum(len(k) + len(v) + 4 for k, v in event.headers)
        if hdr_bytes > DEFAULT_MAX_HEADER_BYTES:
            raise wsproto.utilities.RemoteProtocolError(
                "WebSocket upgrade response headers exceed limit.",
                event_hint=wsproto.events.RejectConnection(),
            )

        accept_count = 0
        upgrade_count = 0
        conn_count = 0
        proto_count = 0
        ext_count = 0
        cl_values: list[str] = []
        conn_tokens: list[str] = []

        for raw_k, raw_v in event.headers:
            kl = raw_k.lower()
            v_str = raw_v.decode("latin-1").strip()
            if kl == b"sec-websocket-accept":
                accept_count += 1
            elif kl == b"upgrade":
                upgrade_count += 1
                if v_str.lower() != "websocket":
                    raise wsproto.utilities.RemoteProtocolError(
                        "Invalid Upgrade header in WebSocket 101 response.",
                        event_hint=wsproto.events.RejectConnection(),
                    )
            elif kl == b"connection":
                conn_count += 1
                toks = [tok.strip().lower() for tok in v_str.split(",") if tok.strip()]
                conn_tokens.extend(toks)
            elif kl == b"sec-websocket-protocol":
                proto_count += 1
            elif kl == b"sec-websocket-extensions":
                ext_count += 1
            elif kl == b"transfer-encoding":
                raise wsproto.utilities.RemoteProtocolError(
                    "Transfer-Encoding is forbidden on WebSocket 101 response.",
                    event_hint=wsproto.events.RejectConnection(),
                )
            elif kl == b"content-length":
                cl_values.append(v_str)

        if accept_count != 1:
            raise wsproto.utilities.RemoteProtocolError(
                "Duplicate or missing Sec-WebSocket-Accept header.",
                event_hint=wsproto.events.RejectConnection(),
            )
        if upgrade_count != 1:
            raise wsproto.utilities.RemoteProtocolError(
                "Duplicate or missing Upgrade header.",
                event_hint=wsproto.events.RejectConnection(),
            )
        if conn_count == 0 or "upgrade" not in conn_tokens or "close" in conn_tokens:
            raise wsproto.utilities.RemoteProtocolError(
                "Missing or conflicting Connection header in WebSocket 101 response.",
                event_hint=wsproto.events.RejectConnection(),
            )
        if proto_count > 1:
            raise wsproto.utilities.RemoteProtocolError(
                "Duplicate Sec-WebSocket-Protocol header.",
                event_hint=wsproto.events.RejectConnection(),
            )
        if ext_count > 0:
            raise wsproto.utilities.RemoteProtocolError(
                "WebSocket extensions are not supported.",
                event_hint=wsproto.events.RejectConnection(),
            )
        if len(cl_values) > 1 or any(not _STRICT_DIGITS_RE.fullmatch(cv) or int(cv, 10) != 0 for cv in cl_values):
            raise wsproto.utilities.RemoteProtocolError(
                "Invalid or conflicting Content-Length on WebSocket 101 response.",
                event_hint=wsproto.events.RejectConnection(),
            )
        return super()._establish_client_connection(event)


def _ws_recv_frame(sock: socket.socket, *, max_bytes: int = WS_MAX_FRAME_BYTES) -> tuple[int, bytes]:
    """Decode one RFC 6455 frame using pinned wsproto.frame_protocol.FrameDecoder."""
    decoder = wsproto.frame_protocol.FrameDecoder(client=True, extensions=[])
    payload_parts: list[bytes] = []
    payload_len = 0
    while True:
        chunk = sock.recv(1)
        if not chunk:
            raise ConnectionError("Unexpected EOF reading WebSocket frame.")
        try:
            decoder.receive_bytes(chunk)
            if decoder.header is not None and decoder.header.payload_len > max_bytes:
                raise EgressGuardError("WS_FRAME_TOO_LARGE", "Inbound WebSocket frame exceeds 1 MB limit.", http_status=502)
            frame = decoder.process_buffer()
        except wsproto.frame_protocol.ParseFailed as exc:
            raise EgressGuardError("WS_PROTOCOL_ERROR", f"Invalid WebSocket frame: {exc}", http_status=502) from exc
        if frame is not None:
            payload_len += len(frame.payload)
            if payload_len > max_bytes:
                raise EgressGuardError("WS_FRAME_TOO_LARGE", "Inbound WebSocket frame exceeds 1 MB limit.", http_status=502)
            payload_parts.append(bytes(frame.payload))
            if frame.frame_finished:
                return int(frame.opcode), b"".join(payload_parts)


def _matches_passthrough_rules(host: str, port: int, passthrough_rules: Sequence[PassthroughRule]) -> bool:
    if not passthrough_rules:
        return False
    return _matches_passthrough(host, port, passthrough_rules) is not None


class GuardedWebSocket:
    """IP-pinned RFC 6455 WebSocket backed by wsproto with per-frame checks and <= 5 s termination."""

    def __init__(
        self,
        *,
        sock: socket.socket,
        ws_conn: wsproto.connection.Connection,
        project_id: str,
        user_id: str,
        url: CanonicalUrl,
        pinned_ip: str,
        initial_scope_hash: str,
        initial_authz_id: str,
        mode: str,
        state_guard: FailClosedStateGuard,
        now_fn: Callable[[], datetime],
        dns_resolver: ValidatedDnsResolver | None = None,
        platform_config: PlatformAddressConfig | None = None,
        pin_expires_at: float | None = None,
        watch_interval_s: float = DEFAULT_WATCH_INTERVAL_S,
        on_close: Callable[[], None] | None = None,
        start_watcher: bool = True,
    ) -> None:
        if not (0.0 < watch_interval_s <= MAX_WATCH_INTERVAL_S):
            raise ValueError(f"watch_interval_s must be in (0, {MAX_WATCH_INTERVAL_S}] to satisfy <= 5 s termination SLA.")
        self._sock = sock
        self._ws_conn = ws_conn
        self._project_id = project_id
        self._user_id = user_id
        self._url = url
        self._pinned_ip = pinned_ip
        self._initial_scope_hash = initial_scope_hash
        self._initial_authz_id = initial_authz_id
        self._mode = mode
        self._state_guard = state_guard
        self._now_fn = now_fn
        self._dns_resolver = dns_resolver
        self._platform_config = platform_config or PlatformAddressConfig()
        self._pin_expires_at = pin_expires_at
        self._watch_interval_s = watch_interval_s
        self._on_close = on_close
        self._lock = threading.Lock()
        self._closed = False
        self._close_reason: str | None = None
        self._stop_event = threading.Event()
        self._watcher = threading.Thread(target=self._watch_loop, daemon=True)
        if start_watcher:
            self._watcher.start()

    def _start_watcher(self) -> None:
        if not self._closed and not self._watcher.is_alive():
            self._watcher.start()

    @property
    def pinned_ip(self) -> str:
        return self._pinned_ip

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def close_reason(self) -> str | None:
        return self._close_reason

    def _validate_live_policy(self) -> None:
        now_utc = self._now_fn()
        self._state_guard.assert_not_stopped(self._project_id)
        snap = self._state_guard.load_snapshot(self._project_id)
        authz = self._state_guard.assert_authorized(snap, mode=self._mode, now_utc=now_utc)
        if snap.current_scope_hash != self._initial_scope_hash:
            raise AuthorizationError("AUTHZ_SCOPE_MISMATCH", "Project scope changed; WebSocket terminated.")
        if authz.authorization_id != self._initial_authz_id:
            raise AuthorizationError("AUTHZ_REVOKED", "Authorization changed or revoked; WebSocket terminated.")
        if snap.passthrough_rules and _matches_passthrough_rules(self._url.host, self._url.port, snap.passthrough_rules):
            raise ScopeViolationError("Pass-through host cannot remain open as a WebSocket.")
        evaluate_ip(
            self._pinned_ip,
            self._url.port,
            project_id=self._project_id,
            platform_config=self._platform_config,
            lab_targets=snap.lab_targets,
            now=now_utc,
        )
        evaluate_scope(self._url, snap.scope_rules, resolved_ips=(self._pinned_ip,))
        if (
            self._dns_resolver is not None
            and not self._url.is_ip_literal
            and self._pin_expires_at is not None
            and self._dns_resolver.monotonic() >= self._pin_expires_at
        ):
            resolved = self._dns_resolver.resolve_and_validate(
                self._url.host,
                self._url.port,
                project_id=self._project_id,
                platform_config=self._platform_config,
                lab_targets=snap.lab_targets,
                now_utc=now_utc,
                bypass_cache=True,
                ip_allow_check=lambda ips: evaluate_scope(self._url, snap.scope_rules, resolved_ips=ips),
                allowed_punycode_hosts=exact_punycode_hosts(snap.scope_rules),
            )
            self._pin_expires_at = resolved.expires_at

    def _validate_live_policy_or_close(self) -> None:
        if self._closed:
            raise EgressGuardError("WS_CLOSED", self._close_reason or "WebSocket is closed.", http_status=503)
        try:
            self._validate_live_policy()
        except EgressGuardError as exc:
            self.close(reason=exc.error_code)
            raise
        except Exception as exc:
            self.close(reason="STATE_UNAVAILABLE")
            raise StateUnavailableError("Live WebSocket policy verification failed; closed fail-closed.") from exc

    def _watch_loop(self) -> None:
        while not self._stop_event.wait(self._watch_interval_s):
            if self._closed:
                return
            try:
                self._validate_live_policy()
            except EgressGuardError as exc:
                self.close(reason=exc.error_code)
                return
            except Exception:
                self.close(reason="STATE_UNAVAILABLE")
                return

    def send_text(self, text: str) -> None:
        data = text.encode("utf-8")
        if len(data) > WS_MAX_FRAME_BYTES:
            raise EgressGuardError("WS_FRAME_TOO_LARGE", "Outbound WebSocket frame exceeds 1 MB limit.", http_status=413)
        self._validate_live_policy_or_close()
        self._state_guard.reserve_budget(self._project_id, self._user_id, self._url.host, self._url.port, len(data))
        with self._lock:
            if self._closed:
                raise EgressGuardError("WS_CLOSED", self._close_reason or "WebSocket is closed.", http_status=503)
            try:
                wire = self._ws_conn.send(wsproto.events.TextMessage(data=text))
            except wsproto.utilities.LocalProtocolError as exc:
                raise EgressGuardError("WS_CLOSED", "WebSocket connection is closing or closed.", http_status=503) from exc
            self._sock.sendall(wire)

    def send_bytes(self, data: bytes) -> None:
        if len(data) > WS_MAX_FRAME_BYTES:
            raise EgressGuardError("WS_FRAME_TOO_LARGE", "Outbound WebSocket frame exceeds 1 MB limit.", http_status=413)
        self._validate_live_policy_or_close()
        self._state_guard.reserve_budget(self._project_id, self._user_id, self._url.host, self._url.port, len(data))
        with self._lock:
            if self._closed:
                raise EgressGuardError("WS_CLOSED", self._close_reason or "WebSocket is closed.", http_status=503)
            try:
                wire = self._ws_conn.send(wsproto.events.BytesMessage(data=data))
            except wsproto.utilities.LocalProtocolError as exc:
                raise EgressGuardError("WS_CLOSED", "WebSocket connection is closing or closed.", http_status=503) from exc
            self._sock.sendall(wire)

    def recv_text(self, timeout: float = 5.0) -> str:
        self._sock.settimeout(timeout)
        text_parts: list[str] = []
        total_bytes = 0
        while True:
            self._validate_live_policy_or_close()
            with self._lock:
                if self._closed:
                    raise EgressGuardError("WS_CLOSED", self._close_reason or "WebSocket is closed.", http_status=503)
                try:
                    events = list(self._ws_conn.events())
                except wsproto.utilities.RemoteProtocolError as exc:
                    raise EgressGuardError("WS_PROTOCOL_ERROR", f"Invalid WebSocket frame: {exc}", http_status=502) from exc
            for event in events:
                if isinstance(event, wsproto.events.TextMessage):
                    total_bytes += len(event.data.encode("utf-8"))
                    if total_bytes > WS_MAX_FRAME_BYTES:
                        self.close(reason="WS_FRAME_TOO_LARGE")
                        raise EgressGuardError("WS_FRAME_TOO_LARGE", "Inbound WebSocket frame exceeds 1 MB limit.", http_status=502)
                    text_parts.append(event.data)
                    if event.message_finished:
                        self._validate_live_policy_or_close()
                        return "".join(text_parts)
                elif isinstance(event, wsproto.events.Ping):
                    self._validate_live_policy_or_close()
                    with self._lock:
                        if self._closed:
                            raise EgressGuardError("WS_CLOSED", self._close_reason or "WebSocket is closed.", http_status=503)
                        self._sock.sendall(self._ws_conn.send(event.response()))
                elif isinstance(event, wsproto.events.Pong):
                    continue
                elif isinstance(event, wsproto.events.CloseConnection):
                    if event.code == 1009:
                        self.close(reason="WS_FRAME_TOO_LARGE")
                        raise EgressGuardError("WS_FRAME_TOO_LARGE", event.reason or "Inbound WebSocket frame exceeds limit.", http_status=502)
                    if event.code in (1002, 1007):
                        self.close(reason="WS_PROTOCOL_ERROR")
                        raise EgressGuardError("WS_PROTOCOL_ERROR", event.reason or "WebSocket protocol violation.", http_status=502)
                    self.close(reason="REMOTE_CLOSED")
                    raise ConnectionError("WebSocket closed by remote peer.")
                elif isinstance(event, wsproto.events.BytesMessage):
                    raise EgressGuardError("WS_PROTOCOL_ERROR", "Unexpected binary WebSocket frame.", http_status=502)
            self._validate_live_policy_or_close()
            chunk = self._sock.recv(65536)
            if not chunk:
                self.close(reason="REMOTE_CLOSED")
                raise ConnectionError("WebSocket closed by remote peer.")
            self._validate_live_policy_or_close()
            with self._lock:
                if self._closed:
                    raise EgressGuardError("WS_CLOSED", self._close_reason or "WebSocket is closed.", http_status=503)
                try:
                    self._ws_conn.receive_data(chunk)
                except wsproto.utilities.RemoteProtocolError as exc:
                    raise EgressGuardError("WS_PROTOCOL_ERROR", f"Invalid WebSocket frame: {exc}", http_status=502) from exc

    def close(self, *, code: int = 1001, reason: str = "POLICY_TERMINATED") -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._close_reason = reason
            self._stop_event.set()
            try:
                self._sock.settimeout(0.5)
                wire = self._ws_conn.send(wsproto.events.CloseConnection(code=code, reason=reason[:100]))
                if wire:
                    self._sock.sendall(wire)
            except (OSError, wsproto.utilities.LocalProtocolError):
                pass
            _force_close_socket(self._sock)
        if self._on_close is not None:
            self._on_close()


class EgressGuardClient:
    """Shared fail-closed IP-pinned client for HTTP/1.1, HTTP/2, and WebSocket egress."""

    def __init__(
        self,
        *,
        state_guard: FailClosedStateGuard,
        dns_resolver: ValidatedDnsResolver,
        platform_config: PlatformAddressConfig | None = None,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_S,
        read_timeout: float = DEFAULT_READ_TIMEOUT_S,
        max_request_bytes: int = DEFAULT_MAX_REQUEST_BYTES,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        ca_file: str | None = None,
        allow_invalid_upstream_tls: bool = False,
        now_fn: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        on_before_connect: Callable[[str, CanonicalUrl], None] | None = None,
        concurrency_hook: ConcurrencyHook | None = None,
    ) -> None:
        if max_request_bytes < 0 or max_request_bytes > HARD_MAX_REQUEST_BYTES:
            raise ValueError(f"max_request_bytes must be between 0 and {HARD_MAX_REQUEST_BYTES}.")
        self._state_guard = state_guard
        self._dns_resolver = dns_resolver
        self._platform_config = platform_config or PlatformAddressConfig()
        self._connect_timeout = connect_timeout
        self._read_timeout = read_timeout
        self._max_request_bytes = max_request_bytes
        self._max_response_bytes = max_response_bytes
        self._ca_file = ca_file
        self._allow_invalid_upstream_tls = allow_invalid_upstream_tls
        self._now_fn = now_fn
        self._on_before_connect = on_before_connect
        self._concurrency_hook = concurrency_hook

        self._pool_lock = threading.Lock()
        self._pool: dict[tuple[str, tuple[str, str, int], str], _PooledSocket] = {}
        self._h2_pool: dict[tuple[str, tuple[str, str, int]], _PooledH2Connection] = {}
        self._active_http: dict[str, set[_ActiveSlot]] = {}
        self._active_ws_slots: dict[str, set[_ActiveSlot]] = {}
        self._abort_gen: dict[str, int] = {}
        self._active_ws: dict[str, set[GuardedWebSocket]] = {}

    def _run_preflight(
        self,
        *,
        project_id: str,
        user_id: str,
        raw_url: str,
        headers: Sequence[tuple[str, str]],
        byte_count: int,
        mode: str,
        h2_authority: str | None,
        tls_sni: str | None,
        connect_host_port: tuple[str, int] | None,
        bypass_dns_cache: bool,
        allow_encoded_traversal: bool = False,
    ) -> tuple[CanonicalUrl, ProjectPolicySnapshot, str, ResolvedTarget]:
        if byte_count > self._max_request_bytes:
            raise EgressGuardError("REQUEST_TOO_LARGE", "Outbound request body exceeds maximum allowed size.", http_status=413)
        if len(headers) > DEFAULT_MAX_HEADERS:
            raise HeaderIntegrityError("HEADER_MISMATCH", "Outbound header count exceeds limit.")
        header_bytes = sum(len(k) + len(v) + 4 for k, v in headers if isinstance(k, str) and isinstance(v, str))
        if header_bytes > DEFAULT_MAX_HEADER_BYTES:
            raise HeaderIntegrityError("HEADER_MISMATCH", "Outbound headers exceed maximum allowed size.")
        # 1. Kill-switch check.
        self._state_guard.assert_not_stopped(project_id)
        # Allow exact punycode hostnames only when explicitly listed in an include rule.
        snap: ProjectPolicySnapshot | None = None
        exact_puny: frozenset[str] = frozenset()
        if isinstance(raw_url, str) and "xn--" in raw_url.lower():
            snap = self._state_guard.load_snapshot(project_id)
            exact_puny = exact_punycode_hosts(snap.scope_rules)
        # 2. Strict URL canonicalization.
        url = canonicalize_url(
            raw_url,
            allowed_punycode_hosts=exact_puny,
            allow_encoded_traversal=allow_encoded_traversal,
        )
        # 3. Header / :authority / TLS SNI / CONNECT integrity.
        validate_request_headers(
            url,
            headers,
            h2_authority=h2_authority,
            tls_sni=tls_sni,
            connect_host_port=connect_host_port,
            body_length=byte_count,
        )
        # 4. Authoritative snapshot + authorization + mode check.
        if snap is None:
            snap = self._state_guard.load_snapshot(project_id)
        authz = self._state_guard.assert_authorized(snap, mode=mode, now_utc=self._now_fn())
        # Pass-through host+port targets are never testable via Repeater/EgressGuardClient (SPEC §5.2 #10).
        if snap.passthrough_rules and _matches_passthrough_rules(url.host, url.port, snap.passthrough_rules):
            raise ScopeViolationError("Pass-through host cannot be tested or replayed by client.")
        # 5. Hostname/path/port/scheme scope check BEFORE DNS resolution.
        evaluate_scope(url, snap.scope_rules)
        # 6. DNS resolution + IP policy + IP-level scope check.
        resolved = self._dns_resolver.resolve_and_validate(
            url.host,
            url.port,
            project_id=project_id,
            platform_config=self._platform_config,
            lab_targets=snap.lab_targets,
            now_utc=self._now_fn(),
            bypass_cache=bypass_dns_cache,
            ip_allow_check=lambda ips: evaluate_scope(url, snap.scope_rules, resolved_ips=ips),
            allowed_punycode_hosts=exact_puny,
        )
        # 7. Budget reservation.
        self._state_guard.reserve_budget(project_id, user_id, url.host, url.port, byte_count)
        return url, snap, authz.authorization_id, resolved

    def _checkout_pooled_locked(
        self,
        *,
        project_id: str,
        origin: tuple[str, str, int],
        protocol: str,
        pinned_ip: str,
        scope_hash: str,
        authz_id: str,
        now_mono: float,
    ) -> socket.socket | None:
        key = (project_id, origin, protocol)
        entry = self._pool.pop(key, None)
        if entry is None:
            return None
        if (
            entry.pinned_ip != pinned_ip
            or entry.scope_hash != scope_hash
            or entry.authz_id != authz_id
            or entry.allow_invalid_tls != bool(self._allow_invalid_upstream_tls)
            or entry.ca_file != (self._ca_file or "")
            or now_mono >= entry.pin_expires_at
        ):
            _force_close_socket(entry.sock)
            return None
        return entry.sock

    def _checkout_h2_pooled_locked(
        self,
        *,
        project_id: str,
        origin: tuple[str, str, int],
        pinned_ip: str,
        scope_hash: str,
        authz_id: str,
        now_mono: float,
    ) -> _PooledH2Connection | None:
        key = (project_id, origin)
        entry = self._h2_pool.pop(key, None)
        if entry is None:
            return None
        if (
            entry.broken
            or entry.pinned_ip != pinned_ip
            or entry.scope_hash != scope_hash
            or entry.authz_id != authz_id
            or entry.allow_invalid_tls != bool(self._allow_invalid_upstream_tls)
            or entry.ca_file != (self._ca_file or "")
            or now_mono >= entry.pin_expires_at
        ):
            _force_close_socket(entry.sock)
            return None
        return entry

    def _return_h2_pooled(self, entry: _PooledH2Connection, *, start_gen: int) -> None:
        key = (entry.project_id, entry.origin)
        with self._pool_lock:
            if entry.broken or self._abort_gen.get(entry.project_id, 0) != start_gen:
                _force_close_socket(entry.sock)
                return
            if len(self._h2_pool) >= MAX_POOL_GLOBAL:
                _force_close_socket(entry.sock)
                return
            proj_count = sum(1 for k in self._h2_pool if k[0] == entry.project_id)
            if proj_count >= MAX_POOL_PROJECT:
                _force_close_socket(entry.sock)
                return
            old = self._h2_pool.get(key)
            if old is not None:
                _force_close_socket(old.sock)
            self._h2_pool[key] = entry

    def _acquire_external_slot(
        self,
        *,
        project_id: str,
        user_id: str,
        target_hp: tuple[str, int],
        kind: str,
    ) -> ConcurrencyLease | None:
        if self._concurrency_hook is None:
            return None
        try:
            lease = self._concurrency_hook.acquire_slot(
                project_id=project_id,
                user_id=user_id,
                target_hp=target_hp,
                kind=kind,
            )
        except EgressGuardError:
            raise
        except Exception as exc:
            raise StateUnavailableError("Unable to acquire concurrency slot; blocking request.") from exc
        if not isinstance(lease, ConcurrencyLease):
            raise StateUnavailableError("Malformed concurrency lease; blocking request.")
        return lease

    def _release_external_slot(self, lease: ConcurrencyLease | None) -> None:
        if lease is None or self._concurrency_hook is None:
            return
        try:
            self._concurrency_hook.release_slot(lease)
        except Exception:
            pass

    def _checkout_pooled(
        self,
        *,
        project_id: str,
        origin: tuple[str, str, int],
        protocol: str,
        pinned_ip: str,
        scope_hash: str,
        authz_id: str,
        now_mono: float,
    ) -> socket.socket | None:
        with self._pool_lock:
            return self._checkout_pooled_locked(
                project_id=project_id,
                origin=origin,
                protocol=protocol,
                pinned_ip=pinned_ip,
                scope_hash=scope_hash,
                authz_id=authz_id,
                now_mono=now_mono,
            )

    def _return_pooled(self, entry: _PooledSocket, *, start_gen: int) -> None:
        key = (entry.project_id, entry.origin, entry.protocol)
        with self._pool_lock:
            if self._abort_gen.get(entry.project_id, 0) != start_gen:
                _force_close_socket(entry.sock)
                return
            if len(self._pool) >= MAX_POOL_GLOBAL:
                _force_close_socket(entry.sock)
                return
            proj_count = sum(1 for k in self._pool if k[0] == entry.project_id)
            if proj_count >= MAX_POOL_PROJECT:
                _force_close_socket(entry.sock)
                return
            old = self._pool.get(key)
            if old is not None:
                _force_close_socket(old.sock)
            self._pool[key] = entry

    def abort_project(self, project_id: str, *, reason: str = "PROJECT_ABORTED") -> int:
        closed = 0
        sockets_to_close: list[socket.socket] = []
        with self._pool_lock:
            self._abort_gen[project_id] = self._abort_gen.get(project_id, 0) + 1
            for key in [k for k in self._pool if k[0] == project_id]:
                sockets_to_close.append(self._pool.pop(key).sock)
                closed += 1
            for key in [k for k in self._h2_pool if k[0] == project_id]:
                h2_entry = self._h2_pool.pop(key)
                h2_entry.broken = True
                sockets_to_close.append(h2_entry.sock)
                closed += 1
            active_http = list(self._active_http.pop(project_id, ()))
            for slot in active_http:
                slot.aborted = True
                if slot.sock is not None:
                    sockets_to_close.append(slot.sock)
                closed += 1
            ws_slots = list(self._active_ws_slots.pop(project_id, ()))
            ws_list = list(self._active_ws.pop(project_id, ()))
            ws_sock_ids: set[int] = set()
            for ws in ws_list:
                ws_sock_ids.add(id(ws._sock))
            for slot in ws_slots:
                slot.aborted = True
                if slot.sock is not None and id(slot.sock) not in ws_sock_ids:
                    sockets_to_close.append(slot.sock)
                if slot.sock is None or id(slot.sock) not in ws_sock_ids:
                    closed += 1
        for sock in sockets_to_close:
            _force_close_socket(sock)
        for ws in ws_list:
            ws.close(reason=reason)
            closed += 1
        return closed

    def close(self) -> None:
        sockets_to_close: list[socket.socket] = []
        with self._pool_lock:
            for entry in self._pool.values():
                sockets_to_close.append(entry.sock)
            self._pool.clear()
            for h2_entry in self._h2_pool.values():
                h2_entry.broken = True
                sockets_to_close.append(h2_entry.sock)
            self._h2_pool.clear()
            for group in self._active_http.values():
                for slot in group:
                    slot.aborted = True
                    if slot.sock is not None:
                        sockets_to_close.append(slot.sock)
            self._active_http.clear()
            for group in self._active_ws_slots.values():
                for slot in group:
                    slot.aborted = True
                    if slot.sock is not None:
                        sockets_to_close.append(slot.sock)
            self._active_ws_slots.clear()
            all_ws = [ws for group in self._active_ws.values() for ws in group]
            self._active_ws.clear()
        for sock in sockets_to_close:
            _force_close_socket(sock)
        for ws in all_ws:
            ws.close(reason="CLIENT_CLOSED")

    def request(
        self,
        *,
        project_id: str,
        user_id: str,
        method: str,
        url: str,
        headers: Sequence[tuple[str, str]] = (),
        body: bytes = b"",
        protocol: str = "http/1.1",
        mode: str = "repeater_manual",
        follow_redirects: bool = False,
        max_redirects: int = DEFAULT_MAX_REDIRECTS,
        allow_scheme_downgrade: bool = False,
        h2_authority: str | None = None,
        tls_sni: str | None = None,
        connect_host_port: tuple[str, int] | None = None,
        keep_alive: bool = True,
        bypass_dns_cache: bool = False,
        allow_encoded_traversal: bool = False,
    ) -> GuardedResponse:
        if protocol not in {"http/1.1", "h2"}:
            raise EgressGuardError("UNSUPPORTED_PROTOCOL", "Protocol must be 'http/1.1' or 'h2'.", http_status=400)
        cur_method = validate_http_method(method)
        if max_redirects < 0 or max_redirects > HARD_MAX_REDIRECTS:
            raise EgressGuardError("VALIDATION_ERROR", f"max_redirects must be between 0 and {HARD_MAX_REDIRECTS}.", http_status=400)

        cur_url_str = url
        cur_headers = list(headers)
        cur_body = body
        redirect_chain: list[str] = []
        used_lab = False
        prev_url: CanonicalUrl | None = None

        for hop in range(max_redirects + 1):
            canon_url, snap, authz_id, resolved = self._run_preflight(
                project_id=project_id,
                user_id=user_id,
                raw_url=cur_url_str,
                headers=cur_headers,
                byte_count=len(cur_body),
                mode=mode,
                h2_authority=h2_authority if hop == 0 else None,
                tls_sni=tls_sni if hop == 0 else None,
                connect_host_port=connect_host_port if hop == 0 else None,
                bypass_dns_cache=bypass_dns_cache,
                allow_encoded_traversal=allow_encoded_traversal if hop == 0 else False,
            )
            if canon_url.scheme not in {"http", "https"}:
                raise InvalidUrlError("SCHEME_NOT_ALLOWED", "HTTP request requires http:// or https:// scheme.")
            if prev_url is not None and prev_url.scheme == "https" and canon_url.scheme == "http" and not allow_scheme_downgrade:
                raise InvalidUrlError("SCHEME_DOWNGRADE_BLOCKED", "HTTPS to HTTP redirect downgrade is blocked.")

            used_lab = used_lab or resolved.lab_override
            now_mono = self._dns_resolver.monotonic()
            reused = False
            sock: socket.socket | None = None
            h2_entry: _PooledH2Connection | None = None
            target_hp = (canon_url.host, canon_url.port)
            ext_lease = self._acquire_external_slot(
                project_id=project_id,
                user_id=user_id,
                target_hp=target_hp,
                kind="http",
            )
            slot = _ActiveSlot(project_id=project_id, target_hp=target_hp, sock=None)
            try:
                with self._pool_lock:
                    start_gen = self._abort_gen.get(project_id, 0)
                    global_http = sum(len(g) for g in self._active_http.values())
                    proj_http = len(self._active_http.get(project_id, ()))
                    tgt_http = sum(1 for s in self._active_http.get(project_id, ()) if s.target_hp == target_hp)
                    if global_http >= MAX_POOL_GLOBAL or proj_http >= MAX_POOL_PROJECT or tgt_http >= MAX_POOL_TARGET:
                        raise EgressGuardError("CONCURRENCY_LIMIT_EXCEEDED", "Outbound HTTP concurrency limit exceeded.", http_status=429, retryable=True)
                    if protocol == "http/1.1" and keep_alive:
                        sock = self._checkout_pooled_locked(
                            project_id=project_id,
                            origin=canon_url.origin,
                            protocol=protocol,
                            pinned_ip=resolved.primary_ip,
                            scope_hash=snap.current_scope_hash,
                            authz_id=authz_id,
                            now_mono=now_mono,
                        )
                        reused = sock is not None
                        slot.sock = sock
                    elif protocol == "h2" and keep_alive:
                        h2_entry = self._checkout_h2_pooled_locked(
                            project_id=project_id,
                            origin=canon_url.origin,
                            pinned_ip=resolved.primary_ip,
                            scope_hash=snap.current_scope_hash,
                            authz_id=authz_id,
                            now_mono=now_mono,
                        )
                        if h2_entry is not None:
                            sock = h2_entry.sock
                            reused = True
                            slot.sock = sock
                    self._active_http.setdefault(project_id, set()).add(slot)
            except Exception:
                self._release_external_slot(ext_lease)
                raise

            returned_to_pool = False
            try:
                if sock is None:
                    if self._on_before_connect is not None:
                        self._on_before_connect(resolved.primary_ip, canon_url)
                    alpn = ("h2",) if (protocol == "h2" and canon_url.scheme == "https") else ()
                    sock = _dial_pinned_socket(
                        resolved.primary_ip,
                        canon_url,
                        connect_timeout=self._connect_timeout,
                        read_timeout=self._read_timeout,
                        ca_file=self._ca_file,
                        allow_invalid_tls=self._allow_invalid_upstream_tls,
                        alpn=alpn,
                    )
                    with self._pool_lock:
                        if slot.aborted or self._abort_gen.get(project_id, 0) != start_gen:
                            _force_close_socket(sock)
                            sock = None
                            raise EgressGuardError("KILL_SWITCH_ACTIVE", "Request aborted before sending.", http_status=503)
                        slot.sock = sock

                if protocol == "http/1.1":
                    status, resp_hdrs, resp_body, can_reuse = _send_and_recv_http1(
                        sock,
                        method=cur_method,
                        url=canon_url,
                        headers=cur_headers,
                        body=cur_body,
                        keep_alive=keep_alive,
                        max_response_bytes=self._max_response_bytes,
                    )
                    with self._pool_lock:
                        aborted = slot.aborted or self._abort_gen.get(project_id, 0) != start_gen
                    if aborted:
                        raise EgressGuardError("KILL_SWITCH_ACTIVE", "In-flight request aborted.", http_status=503)
                    if can_reuse and resolved.ttl_seconds > 0:
                        self._return_pooled(
                            _PooledSocket(
                                sock=sock,
                                project_id=project_id,
                                origin=canon_url.origin,
                                pinned_ip=resolved.primary_ip,
                                protocol=protocol,
                                scope_hash=snap.current_scope_hash,
                                authz_id=authz_id,
                                pin_expires_at=resolved.expires_at,
                                allow_invalid_tls=bool(self._allow_invalid_upstream_tls),
                                ca_file=self._ca_file or "",
                            ),
                            start_gen=start_gen,
                        )
                        returned_to_pool = True
                else:
                    status, resp_hdrs, resp_body, used_h2_conn, h2_can_reuse = _send_and_recv_http2(
                        sock,
                        method=cur_method,
                        url=canon_url,
                        headers=cur_headers,
                        body=cur_body,
                        max_response_bytes=self._max_response_bytes,
                        h2_conn=h2_entry.conn if h2_entry is not None else None,
                    )
                    with self._pool_lock:
                        aborted = slot.aborted or self._abort_gen.get(project_id, 0) != start_gen
                    if aborted:
                        raise EgressGuardError("KILL_SWITCH_ACTIVE", "In-flight HTTP/2 request aborted.", http_status=503)
                    if keep_alive and h2_can_reuse and resolved.ttl_seconds > 0:
                        self._return_h2_pooled(
                            _PooledH2Connection(
                                sock=sock,
                                conn=used_h2_conn,
                                project_id=project_id,
                                origin=canon_url.origin,
                                pinned_ip=resolved.primary_ip,
                                scope_hash=snap.current_scope_hash,
                                authz_id=authz_id,
                                pin_expires_at=resolved.expires_at,
                                allow_invalid_tls=bool(self._allow_invalid_upstream_tls),
                                ca_file=self._ca_file or "",
                            ),
                            start_gen=start_gen,
                        )
                        returned_to_pool = True
            except EgressGuardError:
                raise
            except Exception as exc:
                with self._pool_lock:
                    aborted = slot.aborted or self._abort_gen.get(project_id, 0) != start_gen
                if aborted:
                    raise EgressGuardError("KILL_SWITCH_ACTIVE", "In-flight request aborted.", http_status=503) from exc
                raise
            finally:
                if not returned_to_pool and sock is not None:
                    _force_close_socket(sock)
                with self._pool_lock:
                    active_set = self._active_http.get(project_id)
                    if active_set is not None:
                        active_set.discard(slot)
                        if not active_set:
                            self._active_http.pop(project_id, None)
                self._release_external_slot(ext_lease)

            loc_values: list[str] = []
            if status in (301, 302, 303, 307, 308):
                for k, v in resp_hdrs:
                    if k.lower() == "location":
                        loc_values.append(v)
            if len(loc_values) > 1:
                raise EgressGuardError(
                    "UPSTREAM_PROTOCOL_ERROR",
                    "Multiple Location headers in redirect response are ambiguous.",
                    http_status=502,
                )
            loc = loc_values[0] if loc_values else None

            if not follow_redirects or loc is None:
                return GuardedResponse(
                    status_code=status,
                    headers=resp_hdrs,
                    body=resp_body,
                    protocol=protocol,
                    final_url=canon_url.to_url_string(),
                    pinned_ip=resolved.primary_ip,
                    lab_override=used_lab,
                    redirect_chain=tuple(redirect_chain),
                    reused_connection=reused,
                )

            if hop >= max_redirects:
                raise EgressGuardError("REDIRECT_LIMIT_EXCEEDED", f"Redirect chain exceeded maximum of {max_redirects} hops.", http_status=403)
            if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in loc) or "\\" in loc:
                raise InvalidUrlError("URL_AMBIGUOUS", "Malformed Location header in redirect response.")

            next_url_raw = urljoin(canon_url.to_url_string(), loc)
            next_url_canon = canonicalize_url(
                next_url_raw,
                allowed_punycode_hosts=exact_punycode_hosts(snap.scope_rules),
            )
            redirect_chain.append(canon_url.to_url_string())

            # Strip sensitive credentials on cross-origin redirects.
            if next_url_canon.origin != canon_url.origin:
                cur_headers = [(k, v) for k, v in cur_headers if k.lower() not in _SENSITIVE_CROSS_ORIGIN_HEADERS]
            # Always drop Host header across redirects so target Host matches next hop.
            cur_headers = [(k, v) for k, v in cur_headers if k.lower() != "host"]

            if status == 303 or (status in (301, 302) and cur_method == "POST"):
                cur_method = "GET"
                cur_body = b""
                cur_headers = [
                    (k, v)
                    for k, v in cur_headers
                    if k.lower() not in {"content-length", "transfer-encoding"}
                ]

            prev_url = canon_url
            cur_url_str = next_url_raw

        raise EgressGuardError("REDIRECT_LIMIT_EXCEEDED", "Redirect chain exceeded maximum hops.", http_status=403)

    def connect_websocket(
        self,
        *,
        project_id: str,
        user_id: str,
        url: str,
        headers: Sequence[tuple[str, str]] = (),
        mode: str = "repeater_manual",
        tls_sni: str | None = None,
        watch_interval_s: float = DEFAULT_WATCH_INTERVAL_S,
        bypass_dns_cache: bool = False,
    ) -> GuardedWebSocket:
        if not (0.0 < watch_interval_s <= MAX_WATCH_INTERVAL_S):
            raise ValueError(f"watch_interval_s must be in (0, {MAX_WATCH_INTERVAL_S}] to satisfy <= 5 s termination SLA.")
        for k, v in headers:
            if k.lower() == "sec-websocket-extensions" and "permessage-deflate" in v.lower():
                raise HeaderIntegrityError("WS_EXTENSION_UNSUPPORTED", "permessage-deflate extension is not enabled.")
        canon_url, snap, authz_id, resolved = self._run_preflight(
            project_id=project_id,
            user_id=user_id,
            raw_url=url,
            headers=headers,
            byte_count=0,
            mode=mode,
            h2_authority=None,
            tls_sni=tls_sni,
            connect_host_port=None,
            bypass_dns_cache=bypass_dns_cache,
        )
        if canon_url.scheme not in {"ws", "wss"}:
            raise InvalidUrlError("SCHEME_NOT_ALLOWED", "WebSocket connection requires ws:// or wss:// scheme.")

        ws_target_hp = (canon_url.host, canon_url.port)
        ext_ws_lease = self._acquire_external_slot(
            project_id=project_id,
            user_id=user_id,
            target_hp=ws_target_hp,
            kind="ws",
        )
        slot = _ActiveSlot(project_id=project_id, target_hp=ws_target_hp)
        try:
            with self._pool_lock:
                start_gen = self._abort_gen.get(project_id, 0)
                global_ws = sum(len(g) for g in self._active_ws_slots.values())
                proj_ws = len(self._active_ws_slots.get(project_id, ()))
                tgt_ws = sum(1 for s in self._active_ws_slots.get(project_id, ()) if s.target_hp == ws_target_hp)
                if global_ws >= MAX_WS_GLOBAL or proj_ws >= MAX_WS_PROJECT or tgt_ws >= MAX_WS_TARGET:
                    raise EgressGuardError("CONCURRENCY_LIMIT_EXCEEDED", "Outbound WebSocket concurrency limit exceeded.", http_status=429, retryable=True)
                self._active_ws_slots.setdefault(project_id, set()).add(slot)
        except Exception:
            self._release_external_slot(ext_ws_lease)
            raise

        sock: socket.socket | None = None
        ws_obj: GuardedWebSocket | None = None
        ownership_transferred = False
        try:
            if self._on_before_connect is not None:
                self._on_before_connect(resolved.primary_ip, canon_url)

            sock = _dial_pinned_socket(
                resolved.primary_ip,
                canon_url,
                connect_timeout=self._connect_timeout,
                read_timeout=self._read_timeout,
                ca_file=self._ca_file,
                allow_invalid_tls=self._allow_invalid_upstream_tls,
            )
            with self._pool_lock:
                if slot.aborted or self._abort_gen.get(project_id, 0) != start_gen:
                    raise EgressGuardError("KILL_SWITCH_ACTIVE", "WebSocket aborted during dial.", http_status=503)
                slot.sock = sock

            target = canon_url.path + (f"?{canon_url.query}" if canon_url.query else "")
            default_port = 443 if canon_url.scheme == "wss" else 80
            host_hdr = canon_url.formatted_authority if canon_url.port != default_port else (
                f"[{canon_url.host}]" if canon_url.ip_version == 6 else canon_url.host
            )
            ws_strip = {
                "host",
                "upgrade",
                "connection",
                "sec-websocket-key",
                "sec-websocket-version",
                "sec-websocket-extensions",
                "transfer-encoding",
                "content-length",
                *_STRIP_REQUEST_HEADERS,
            }
            extra_headers: list[tuple[bytes, bytes]] = []
            try:
                for k, v in headers:
                    if k.lower() in ws_strip:
                        continue
                    extra_headers.append((k.encode("latin-1"), v.encode("latin-1")))
            except UnicodeEncodeError as exc:
                raise HeaderIntegrityError("HEADER_MISMATCH", "WebSocket upgrade headers contain non-latin-1 characters.") from exc

            ws_hs = _StrictWsHandshake()
            req_bytes = ws_hs.send(
                wsproto.events.Request(
                    host=host_hdr,
                    target=target,
                    extensions=[],
                    extra_headers=extra_headers,
                )
            )
            sock.sendall(req_bytes)

            accepted: wsproto.events.AcceptConnection | None = None
            hs_bytes_read = 0
            max_hs_bytes = DEFAULT_MAX_HEADER_BYTES + 16384
            while accepted is None:
                chunk = sock.recv(65536)
                with self._pool_lock:
                    if slot.aborted or self._abort_gen.get(project_id, 0) != start_gen:
                        raise EgressGuardError("KILL_SWITCH_ACTIVE", "WebSocket aborted during handshake.", http_status=503)
                if not chunk:
                    raise EgressGuardError("WS_UPGRADE_FAILED", "Upstream closed connection during WebSocket upgrade.", http_status=502)
                hs_bytes_read += len(chunk)
                if hs_bytes_read > max_hs_bytes:
                    raise EgressGuardError("WS_UPGRADE_FAILED", "WebSocket upgrade response headers exceed limit.", http_status=502)
                try:
                    ws_hs.receive_data(chunk)
                    events = list(ws_hs.events())
                except wsproto.utilities.RemoteProtocolError as exc:
                    raise EgressGuardError("WS_UPGRADE_FAILED", f"WebSocket upgrade rejected: {exc}", http_status=502) from exc
                for event in events:
                    if isinstance(event, wsproto.events.AcceptConnection):
                        accepted = event
                        break
                    if isinstance(event, wsproto.events.RejectConnection):
                        raise EgressGuardError("WS_UPGRADE_FAILED", f"WebSocket upgrade rejected (status={event.status_code}).", http_status=502)

            ws_conn = ws_hs.connection
            if ws_conn is None:
                raise EgressGuardError("WS_UPGRADE_FAILED", "WebSocket handshake did not establish a connection.", http_status=502)

            def _unregister() -> None:
                with self._pool_lock:
                    if ws_obj is not None:
                        s = self._active_ws.get(project_id)
                        if s is not None:
                            s.discard(ws_obj)
                            if not s:
                                self._active_ws.pop(project_id, None)
                    sl = self._active_ws_slots.get(project_id)
                    if sl is not None:
                        sl.discard(slot)
                        if not sl:
                            self._active_ws_slots.pop(project_id, None)
                self._release_external_slot(ext_ws_lease)

            ws_obj = GuardedWebSocket(
                sock=sock,
                ws_conn=ws_conn,
                project_id=project_id,
                user_id=user_id,
                url=canon_url,
                pinned_ip=resolved.primary_ip,
                initial_scope_hash=snap.current_scope_hash,
                initial_authz_id=authz_id,
                mode=mode,
                state_guard=self._state_guard,
                now_fn=self._now_fn,
                dns_resolver=self._dns_resolver,
                platform_config=self._platform_config,
                pin_expires_at=resolved.expires_at,
                watch_interval_s=watch_interval_s,
                on_close=_unregister,
                start_watcher=False,
            )
            with self._pool_lock:
                if slot.aborted or self._abort_gen.get(project_id, 0) != start_gen:
                    raise EgressGuardError("KILL_SWITCH_ACTIVE", "WebSocket aborted before activation.", http_status=503)
                self._active_ws.setdefault(project_id, set()).add(ws_obj)
                ownership_transferred = True
            ws_obj._start_watcher()
            return ws_obj
        except EgressGuardError:
            raise
        except Exception as exc:
            with self._pool_lock:
                aborted = slot.aborted or self._abort_gen.get(project_id, 0) != start_gen
            if aborted:
                raise EgressGuardError("KILL_SWITCH_ACTIVE", "WebSocket aborted during handshake.", http_status=503) from exc
            raise
        finally:
            if not ownership_transferred:
                if sock is not None:
                    _force_close_socket(sock)
                with self._pool_lock:
                    sl = self._active_ws_slots.get(project_id)
                    if sl is not None:
                        sl.discard(slot)
                        if not sl:
                            self._active_ws_slots.pop(project_id, None)
                self._release_external_slot(ext_ws_lease)
