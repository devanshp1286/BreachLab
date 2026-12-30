from __future__ import annotations

import socket
import struct
import threading
import unittest

import h2.config
import h2.connection
import hpack

from egress_guard.canonicalize import canonicalize_url
from egress_guard.client import _send_and_recv_http2
from egress_guard.errors import EgressGuardError


H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
FRAME_DATA = 0x0
FRAME_HEADERS = 0x1
FRAME_RST_STREAM = 0x3
FRAME_SETTINGS = 0x4
FRAME_CONTINUATION = 0x9
FLAG_ACK = 0x1
FLAG_END_STREAM = 0x1
FLAG_END_HEADERS = 0x4

# Valid RFC 7541 Huffman-encoded HPACK response header block for:
#   :status = 200
#   server = caddy
#   x-huffman = ok-value
HUFFMAN_RESPONSE_HEADERS_BLOCK = bytes.fromhex("88768420e493d74087f2b4f6cb2d23ab863f55bb8e8b4b")


def _encode_frame(frame_type: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    length = len(payload)
    return (
        bytes([(length >> 16) & 0xFF, (length >> 8) & 0xFF, length & 0xFF, frame_type, flags])
        + struct.pack("!I", stream_id & 0x7FFFFFFF)
        + payload
    )


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF")
        buf.extend(chunk)
    return bytes(buf)


def _read_raw_frame(sock: socket.socket) -> tuple[int, int, int, bytes]:
    hdr = _recv_exact(sock, 9)
    length = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
    ftype = hdr[3]
    flags = hdr[4]
    sid = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
    payload = _recv_exact(sock, length) if length else b""
    return ftype, flags, sid, payload


def _run_h2_pair(server_fn, *, url_str: str = "https://example.test/h2", method: str = "GET", headers=(), body: bytes = b"", max_response_bytes: int = 1024 * 1024):
    client_sock, server_sock = socket.socketpair()
    client_sock.settimeout(4.0)
    server_sock.settimeout(4.0)
    server_errors: list[BaseException] = []

    def _runner() -> None:
        try:
            server_fn(server_sock)
        except BaseException as exc:  # pragma: no cover - surfaced in caller assertions
            server_errors.append(exc)
        finally:
            try:
                server_sock.close()
            except OSError:
                pass

    t = threading.Thread(target=_runner, daemon=True)
    t.start()
    try:
        url = canonicalize_url(url_str)
        status, resp_hdrs, resp_body, _, _ = _send_and_recv_http2(
            client_sock,
            method=method,
            url=url,
            headers=headers,
            body=body,
            max_response_bytes=max_response_bytes,
        )
        return (status, resp_hdrs, resp_body), server_errors
    finally:
        try:
            client_sock.close()
        except OSError:
            pass
        t.join(timeout=4.0)


def _h2_handshake_and_read_headers(server_sock: socket.socket, *, header_encoding: str | None = "latin-1"):
    sconn = h2.connection.H2Connection(
        config=h2.config.H2Configuration(client_side=False, header_encoding=header_encoding)
    )
    sconn.initiate_connection()
    server_sock.sendall(sconn.data_to_send())
    req_headers = None
    req_body = bytearray()
    req_ended = False
    while not req_ended:
        data = server_sock.recv(65536)
        if not data:
            break
        events = sconn.receive_data(data)
        pending = sconn.data_to_send()
        if pending:
            server_sock.sendall(pending)
        for ev in events:
            if isinstance(ev, h2.events.RequestReceived):
                req_headers = ev.headers
            elif isinstance(ev, h2.events.DataReceived):
                req_body.extend(ev.data)
                sconn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
                pending = sconn.data_to_send()
                if pending:
                    server_sock.sendall(pending)
            elif isinstance(ev, h2.events.StreamEnded):
                req_ended = True
    return sconn, req_headers, bytes(req_body)


class H2ProtocolTests(unittest.TestCase):
    def test_huffman_encoded_response_headers_decoded(self) -> None:
        # 1. Exact RFC 7541 Huffman wire bytes
        def raw_huffman_server(srv: socket.socket) -> None:
            preface = _recv_exact(srv, len(H2_PREFACE))
            self.assertEqual(preface, H2_PREFACE)
            srv.sendall(_encode_frame(FRAME_SETTINGS, 0, 0, b""))
            while True:
                ftype, flags, sid, _payload = _read_raw_frame(srv)
                if ftype == FRAME_SETTINGS and not (flags & FLAG_ACK):
                    srv.sendall(_encode_frame(FRAME_SETTINGS, FLAG_ACK, 0, b""))
                elif ftype == FRAME_HEADERS and sid == 1:
                    srv.sendall(_encode_frame(FRAME_HEADERS, FLAG_END_HEADERS, 1, HUFFMAN_RESPONSE_HEADERS_BLOCK))
                    srv.sendall(_encode_frame(FRAME_DATA, FLAG_END_STREAM, 1, b"huffman-ok"))
                    return

        (status, headers, body), errors = _run_h2_pair(raw_huffman_server, url_str="https://example.test/huffman")
        self.assertEqual(errors, [])
        self.assertEqual(status, 200)
        self.assertEqual(dict(headers).get("server"), "caddy")
        self.assertEqual(dict(headers).get("x-huffman"), "ok-value")
        self.assertEqual(body, b"huffman-ok")

        # 2. Explicit hpack.Encoder(huffman=True) response via raw frame
        enc = hpack.Encoder()
        huff_block = enc.encode(
            [(":status", "201"), ("x-codec", "hpack-4.2.0-huffman"), ("content-type", "text/plain")],
            huffman=True,
        )

        def hpack_huffman_server(srv: socket.socket) -> None:
            _recv_exact(srv, len(H2_PREFACE))
            srv.sendall(_encode_frame(FRAME_SETTINGS, 0, 0, b""))
            while True:
                ftype, flags, sid, _ = _read_raw_frame(srv)
                if ftype == FRAME_SETTINGS and not (flags & FLAG_ACK):
                    srv.sendall(_encode_frame(FRAME_SETTINGS, FLAG_ACK, 0, b""))
                elif ftype == FRAME_HEADERS and sid == 1:
                    srv.sendall(_encode_frame(FRAME_HEADERS, FLAG_END_HEADERS, 1, huff_block))
                    srv.sendall(_encode_frame(FRAME_DATA, FLAG_END_STREAM, 1, b"created"))
                    return

        (status2, headers2, body2), errors2 = _run_h2_pair(hpack_huffman_server, url_str="https://example.test/huffman-2")
        self.assertEqual(errors2, [])
        self.assertEqual(status2, 201)
        self.assertEqual(dict(headers2).get("x-codec"), "hpack-4.2.0-huffman")
        self.assertEqual(body2, b"created")

    def test_h2_oversized_response_headers_rejected(self) -> None:
        # Exceeds DEFAULT_H2_MAX_HEADER_LIST_SIZE (65536 bytes).
        oversized_block = hpack.Encoder().encode(
            [(":status", "200"), ("x-giant", "A" * 72000)],
            huffman=False,
        )

        def oversized_server(srv: socket.socket) -> None:
            _recv_exact(srv, len(H2_PREFACE))
            srv.sendall(_encode_frame(FRAME_SETTINGS, 0, 0, b""))
            while True:
                ftype, flags, sid, _ = _read_raw_frame(srv)
                if ftype == FRAME_SETTINGS and not (flags & FLAG_ACK):
                    srv.sendall(_encode_frame(FRAME_SETTINGS, FLAG_ACK, 0, b""))
                elif ftype == FRAME_HEADERS and sid == 1:
                    offset = 0
                    first = True
                    while offset < len(oversized_block):
                        chunk = oversized_block[offset : offset + 16384]
                        offset += len(chunk)
                        end_h = FLAG_END_HEADERS if offset >= len(oversized_block) else 0
                        srv.sendall(_encode_frame(FRAME_HEADERS if first else FRAME_CONTINUATION, end_h, 1, chunk))
                        first = False
                    return

        with self.assertRaises(EgressGuardError) as ctx:
            _run_h2_pair(oversized_server, url_str="https://example.test/oversized")
        self.assertEqual(ctx.exception.error_code, "UPSTREAM_PROTOCOL_ERROR")
        self.assertEqual(ctx.exception.http_status, 502)

    def test_h2_header_flood_count_rejected(self) -> None:
        # Compresses < 64 KB via HPACK but emits > 256 headers.
        flood_headers = [(":status", "200")] + [(f"x-f-{i:03d}", "1") for i in range(300)]

        def flood_server(srv: socket.socket) -> None:
            sconn, _req_hdrs, _req_body = _h2_handshake_and_read_headers(srv)
            sconn.send_headers(1, flood_headers, end_stream=True)
            srv.sendall(sconn.data_to_send())

        with self.assertRaises(EgressGuardError) as ctx:
            _run_h2_pair(flood_server, url_str="https://example.test/header-flood")
        self.assertEqual(ctx.exception.error_code, "UPSTREAM_PROTOCOL_ERROR")
        self.assertEqual(ctx.exception.http_status, 502)

    def test_h2_continuation_frame_flood_rejected(self) -> None:
        # Sends HEADERS without END_HEADERS followed by > 64 CONTINUATION frames.
        part0 = hpack.Encoder().encode([(":status", "200")], huffman=True)
        extra = hpack.Encoder().encode([("x-c", "v")], huffman=True)

        def continuation_flood_server(srv: socket.socket) -> None:
            _recv_exact(srv, len(H2_PREFACE))
            srv.sendall(_encode_frame(FRAME_SETTINGS, 0, 0, b""))
            while True:
                ftype, flags, sid, _ = _read_raw_frame(srv)
                if ftype == FRAME_SETTINGS and not (flags & FLAG_ACK):
                    srv.sendall(_encode_frame(FRAME_SETTINGS, FLAG_ACK, 0, b""))
                elif ftype == FRAME_HEADERS and sid == 1:
                    srv.sendall(_encode_frame(FRAME_HEADERS, 0, 1, part0))
                    try:
                        for _ in range(80):
                            srv.sendall(_encode_frame(FRAME_CONTINUATION, 0, 1, extra))
                    except OSError:
                        pass
                    return

        with self.assertRaises(EgressGuardError) as ctx:
            _run_h2_pair(continuation_flood_server, url_str="https://example.test/cont-flood")
        self.assertEqual(ctx.exception.error_code, "UPSTREAM_PROTOCOL_ERROR")
        self.assertEqual(ctx.exception.http_status, 502)

    def test_h2_stream_reset_fails_closed(self) -> None:
        def rst_before_headers(srv: socket.socket) -> None:
            sconn, _, _ = _h2_handshake_and_read_headers(srv)
            sconn.reset_stream(1, error_code=8)
            srv.sendall(sconn.data_to_send())

        with self.assertRaises(EgressGuardError) as ctx1:
            _run_h2_pair(rst_before_headers, url_str="https://example.test/rst-headers")
        self.assertEqual(ctx1.exception.error_code, "UPSTREAM_PROTOCOL_ERROR")
        self.assertEqual(ctx1.exception.http_status, 502)

        def rst_mid_body(srv: socket.socket) -> None:
            sconn, _, _ = _h2_handshake_and_read_headers(srv)
            sconn.send_headers(1, [(":status", "200"), ("content-type", "text/plain")], end_stream=False)
            sconn.send_data(1, b"partial-prefix-", end_stream=False)
            sconn.reset_stream(1, error_code=8)
            srv.sendall(sconn.data_to_send())

        with self.assertRaises(EgressGuardError) as ctx2:
            _run_h2_pair(rst_mid_body, url_str="https://example.test/rst-body")
        self.assertEqual(ctx2.exception.error_code, "UPSTREAM_PROTOCOL_ERROR")
        self.assertEqual(ctx2.exception.http_status, 502)

    def test_h2_outbound_chunked_body_informational_1xx_and_trailers(self) -> None:
        payload = b"B" * 24000  # Exceeds 16384 max frame size -> tests multi-frame DATA send

        def full_h2_server(srv: socket.socket) -> None:
            sconn, req_hdrs, req_body = _h2_handshake_and_read_headers(srv)
            self.assertEqual(dict(req_hdrs).get(":method"), "POST")
            self.assertEqual(req_body, payload)
            sconn.send_headers(1, [(":status", "103"), ("link", "</style.css>; rel=preload")], end_stream=False)
            sconn.send_headers(1, [(":status", "200"), ("x-echo-len", str(len(req_body)))], end_stream=False)
            sconn.send_data(1, b"ok-post", end_stream=False)
            sconn.send_headers(1, [("x-trailer", "done")], end_stream=True)
            srv.sendall(sconn.data_to_send())

        (status, headers, body), errors = _run_h2_pair(
            full_h2_server,
            url_str="https://example.test/post-trailers",
            method="POST",
            headers=(("Content-Type", "application/octet-stream"),),
            body=payload,
        )
        self.assertEqual(errors, [])
        self.assertEqual(status, 200)
        self.assertEqual(dict(headers).get("x-echo-len"), str(len(payload)))
        self.assertEqual(body, b"ok-post")


if __name__ == "__main__":
    unittest.main()
