"""Security review regression tests demonstrating verified gaps in packages/egress_guard.

Every test in this module asserts the SPEC.md-compliant (fail-closed / safe) behavior
against the current unpatched code, so each failure reproduces a real bypass, smuggling,
or resource-limit finding. Run offline with `--network none`.

Do NOT expect these tests to pass until the corresponding findings are fixed.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import socket
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone

import h2.config
import h2.connection
import h2.events

import egress_guard.client as eg_client
from egress_guard import (
    AuthorizationSnapshot,
    BlockedAddressError,
    BudgetReservation,
    DnsQueryResponse,
    EgressGuardClient,
    EgressGuardError,
    FailClosedStateGuard,
    HeaderIntegrityError,
    InvalidUrlError,
    LabTargetEntry,
    PassthroughRule,
    ProjectPolicySnapshot,
    ScopeRule,
    ScopeViolationError,
    ValidatedDnsResolver,
    canonicalize_host,
    canonicalize_url,
    compute_scope_hash,
    evaluate_ip,
    evaluate_passthrough,
    evaluate_scope,
    validate_lab_target_entry,
    validate_request_headers,
)
from egress_guard.client import (
    WS_MAX_FRAME_BYTES,
    _read_chunked,
    _send_and_recv_http1,
    _send_and_recv_http2,
)
from egress_guard.passthrough import GuardedPassthroughTunnel, PassthroughDecision

NOW = datetime.now(timezone.utc)


def _make_state(
    rules: tuple[ScopeRule, ...],
    *,
    lab_targets: tuple[LabTargetEntry, ...] = (),
    passthrough_rules: tuple[PassthroughRule, ...] = (),
    budget_log: list[tuple[str, int]] | None = None,
):
    scope_hash = compute_scope_hash(rules, lab_targets)

    class _Provider:
        def is_stopped(self, project_id: str) -> bool:
            return False

        def get_policy_snapshot(self, project_id: str) -> ProjectPolicySnapshot:
            return ProjectPolicySnapshot(
                project_id=project_id,
                project_stopped=False,
                global_stopped=False,
                current_scope_version=1,
                current_scope_hash=scope_hash,
                scope_rules=rules,
                lab_targets=lab_targets,
                authorizations=(
                    AuthorizationSnapshot(
                        authorization_id="authz-1",
                        project_id=project_id,
                        status="active",
                        approved_scope_hash=scope_hash,
                        effective_scope_hash=scope_hash,
                        start_at=NOW - timedelta(minutes=5),
                        expires_at=NOW + timedelta(hours=1),
                        allowed_modes=frozenset({"proxy", "repeater_manual"}),
                    ),
                ),
                passthrough_rules=passthrough_rules,
            )

        def reserve_budget(self, project_id: str, user_id: str, host: str, port: int, byte_count: int) -> BudgetReservation:
            if budget_log is not None:
                budget_log.append((host, byte_count))
            return BudgetReservation(allowed=True)

    return _Provider()


def _make_dns(mapping: dict[str, tuple[tuple[str, ...], tuple[str, ...]]]):
    """Map hostname -> (A_records, AAAA_records)."""

    class _Dns:
        def query(self, name: str, qtype: str) -> DnsQueryResponse:
            a_recs, aaaa_recs = mapping.get(name, ((), ()))
            if qtype == "A":
                return DnsQueryResponse(addresses=a_recs, ttl_seconds=60)
            return DnsQueryResponse(addresses=aaaa_recs, ttl_seconds=60)

    return _Dns()


def _capture_http1(
    method: str,
    headers: list[tuple[str, str]],
    body: bytes,
    raw_response: bytes = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
):
    c, s = socket.socketpair()
    c.settimeout(2.0)
    s.settimeout(2.0)
    captured: list[bytes] = []

    def _srv() -> None:
        try:
            captured.append(s.recv(16384))
            s.sendall(raw_response)
        finally:
            s.close()

    t = threading.Thread(target=_srv, daemon=True)
    t.start()
    try:
        res = _send_and_recv_http1(
            c,
            method=method,
            url=canonicalize_url("http://allowed.example/ok"),
            headers=headers,
            body=body,
            keep_alive=True,
            max_response_bytes=65536,
        )
        return (captured[0] if captured else b""), res
    finally:
        c.close()
        t.join(timeout=2.0)


class EgressGuardSecurityReviewGapTests(unittest.TestCase):
    # ------------------------------------------------------------------
    # CRITICAL
    # ------------------------------------------------------------------

    def test_f01_http1_transfer_encoding_plus_injected_content_length_smuggling(self) -> None:
        """F-01 (Critical, SPEC §5.2 #3): TE header alone must be rejected before emitting TE + Content-Length."""
        with self.assertRaises(HeaderIntegrityError):
            _capture_http1(
                "POST",
                [("Transfer-Encoding", "chunked")],
                b"0\r\n\r\nGET /admin HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
            )

    def test_f02_siit_ipv4_translated_blocks_metadata_loopback_private_and_passthrough(self) -> None:
        """F-02 (Critical, SPEC §5.2 #6 & §5.3): ::ffff:0:0:0/96 must unwrap and block embedded IPv4."""
        for addr, port in (
            ("::ffff:0:169.254.169.254", 80),
            ("::ffff:0:127.0.0.1", 5432),
            ("::ffff:0:172.30.12.5", 5432),
            ("::ffff:0:10.0.0.1", 80),
        ):
            with self.subTest(addr=addr, port=port):
                with self.assertRaises(BlockedAddressError):
                    evaluate_ip(addr, port)

        # Also bypasses pass-through blind-tunnel guard end-to-end.
        with self.assertRaises(BlockedAddressError):
            evaluate_passthrough(
                "pt.example",
                443,
                project_id="p1",
                rules=(PassthroughRule("r1", "pt.example", (443,)),),
                state_guard=FailClosedStateGuard(_make_state(())),
                dns_resolver=ValidatedDnsResolver(_make_dns({"pt.example": ((), ("::ffff:0:169.254.169.254",))})),
                now_utc=NOW,
            )

    # ------------------------------------------------------------------
    # HIGH
    # ------------------------------------------------------------------

    def test_f03_http_method_crlf_and_space_injection_blocked(self) -> None:
        """F-03 (High, SPEC §5.2 #2-3): HTTP method must reject spaces/CRLF in both HTTP/1.1 and HTTP/2."""
        injected_method = "GET /api/admin HTTP/1.1\r\nHost: allowed.example\r\n\r\nGET"
        with self.assertRaises((HeaderIntegrityError, InvalidUrlError)):
            _capture_http1(injected_method, [], b"")

        # HTTP/2 also must reject non-token :method rather than letting h2 strip trailing CRLF.
        c, s = socket.socketpair()
        c.settimeout(2.0)
        s.settimeout(2.0)

        def _h2_srv() -> None:
            try:
                sc = h2.connection.H2Connection(
                    config=h2.config.H2Configuration(client_side=False, header_encoding="latin-1")
                )
                sc.initiate_connection()
                s.sendall(sc.data_to_send())
                while True:
                    data = s.recv(65536)
                    if not data:
                        return
                    evs = sc.receive_data(data)
                    pending = sc.data_to_send()
                    if pending:
                        s.sendall(pending)
                    if any(isinstance(e, h2.events.StreamEnded) for e in evs):
                        sc.send_headers(1, [(":status", "200")], end_stream=True)
                        s.sendall(sc.data_to_send())
                        return
            finally:
                s.close()

        t = threading.Thread(target=_h2_srv, daemon=True)
        t.start()
        try:
            with self.assertRaises((HeaderIntegrityError, InvalidUrlError)):
                _send_and_recv_http2(
                    c,
                    method="GET /a HTTP/1.1\r\n",
                    url=canonicalize_url("https://allowed.example/ok"),
                    headers=(),
                    body=b"",
                    max_response_bytes=65536,
                )
        finally:
            c.close()
            t.join(timeout=2.0)

    def test_f04_outbound_content_length_mismatch_blocked(self) -> None:
        """F-04 (High, SPEC §5.2 #3): Content-Length != len(body) enables request smuggling on keep-alive."""
        with self.assertRaises(HeaderIntegrityError):
            _capture_http1(
                "POST",
                [("Content-Length", "5")],
                b"helloGET /api/admin HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
            )

    def test_f05_scope_exclude_bypass_percent_encoding_and_matrix_params(self) -> None:
        """F-05 (High, SPEC §5.2 #5): /api/%61dmin and /api/admin;jsessionid=1 must not bypass exclude /api/admin."""
        rules = (
            ScopeRule("inc", "include", "allowed.example", path_prefix="/api"),
            ScopeRule("exc", "exclude", "allowed.example", path_prefix="/api/admin"),
        )
        for bypassed_url in (
            "https://allowed.example/api/%61dmin",
            "https://allowed.example/api/admin;jsessionid=1",
            "https://allowed.example/api/admin;v=1/users",
            "https://allowed.example/api/admin%3bjsessionid=1",
        ):
            with self.subTest(url=bypassed_url):
                with self.assertRaises((InvalidUrlError, ScopeViolationError)):
                    u = canonicalize_url(bypassed_url)
                    evaluate_scope(u, rules)

    def test_f06_scope_ipv4_exclude_bypass_via_ipv6_embedded_ipv4(self) -> None:
        """F-06 (High, SPEC §5.2 #5-6): IPv6-embedded IPv4 must match IPv4 exclude CIDR rules."""
        rules = (
            ScopeRule("inc", "include", "allowed.example"),
            ScopeRule("exc", "exclude", "93.184.216.34/32"),
        )
        for embedded_ip in ("::ffff:93.184.216.34", "64:ff9b::93.184.216.34", "2002:5db8:d822::1"):
            with self.subTest(resolved_ip=embedded_ip):
                with self.assertRaises(ScopeViolationError):
                    evaluate_scope(canonicalize_url("https://allowed.example/"), rules, resolved_ips=(embedded_ip,))

        # Literal IP URL form also bypasses IPv4 exclude rule.
        lit_rules = (
            ScopeRule("inc", "include", "::ffff:0:0/96", ports=(443,)),
            ScopeRule("exc", "exclude", "93.184.216.34/32", ports=(443,)),
        )
        with self.assertRaises(ScopeViolationError):
            evaluate_scope(canonicalize_url("https://[::ffff:93.184.216.34]/"), lit_rules)

    def test_f07_abort_project_terminates_inflight_http_and_blocks_pool_return(self) -> None:
        """F-07 (High, SPEC §5.1, §5.2, §8.3): abort_project() must kill active HTTP sockets <= 5 s."""
        gate = threading.Event()
        orig_dial = eg_client._dial_pinned_socket

        def _fake_dial(*args, **kwargs):
            c, s = socket.socketpair()
            c.settimeout(3.0)
            s.settimeout(3.0)

            def _srv() -> None:
                try:
                    s.recv(4096)
                    gate.wait(2.5)
                    s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                except OSError:
                    pass
                finally:
                    s.close()

            threading.Thread(target=_srv, daemon=True).start()
            return c

        rules = (ScopeRule("r1", "include", "allowed.example", ports=(80,)),)
        client = EgressGuardClient(
            state_guard=FailClosedStateGuard(_make_state(rules)),
            dns_resolver=ValidatedDnsResolver(_make_dns({"allowed.example": (("93.184.216.34",), ())})),
            read_timeout=3.0,
        )
        eg_client._dial_pinned_socket = _fake_dial
        try:
            outcomes: list[tuple] = []

            def _run_req() -> None:
                try:
                    r = client.request(
                        project_id="p1",
                        user_id="u1",
                        method="GET",
                        url="http://allowed.example/slow",
                        keep_alive=True,
                    )
                    outcomes.append(("OK", r.status_code))
                except Exception as exc:
                    outcomes.append(("ERR", type(exc).__name__))

            t = threading.Thread(target=_run_req, daemon=True)
            t.start()
            time.sleep(0.15)
            closed = client.abort_project("p1", reason="STOP_ALL")
            gate.set()
            t.join(timeout=2.0)
            self.assertGreaterEqual(closed, 1, f"abort_project closed 0 sockets; outcomes={outcomes}")
            self.assertEqual(outcomes[0][0], "ERR", f"in-flight request completed despite abort_project: {outcomes}")
            self.assertEqual(len(client._pool), 0, "aborted request returned its socket into the pool")
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()

    def test_f08_websocket_terminates_when_lab_target_expires(self) -> None:
        """F-08 (High, SPEC §5.2 #6 & #9, §5.3): GuardedWebSocket must re-check evaluate_ip & lab expiry."""
        orig_dial = eg_client._dial_pinned_socket
        clock = [NOW]
        lab_entry = LabTargetEntry(
            entry_id="lt1",
            project_id="p1",
            cidr=ipaddress.ip_network("10.0.0.5/32"),
            ports=frozenset({80}),
            label="lab",
            expires_at=NOW + timedelta(seconds=10),
        )
        rules = (ScopeRule("rw", "include", "lab.internal", ports=(80,)),)

        def _fake_ws_dial(*args, **kwargs):
            c, s = socket.socketpair()
            c.settimeout(2.0)
            s.settimeout(2.0)

            def _srv() -> None:
                try:
                    raw = s.recv(4096).decode("latin-1")
                    key = [
                        ln.split(":", 1)[1].strip()
                        for ln in raw.split("\r\n")
                        if ln.lower().startswith("sec-websocket-key:")
                    ][0]
                    acc = base64.b64encode(
                        hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
                    ).decode()
                    s.sendall(
                        f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n".encode()
                    )
                    time.sleep(1.0)
                finally:
                    s.close()

            threading.Thread(target=_srv, daemon=True).start()
            return c

        client = EgressGuardClient(
            state_guard=FailClosedStateGuard(_make_state(rules, lab_targets=(lab_entry,))),
            dns_resolver=ValidatedDnsResolver(_make_dns({"lab.internal": (("10.0.0.5",), ())})),
            now_fn=lambda: clock[0],
        )
        eg_client._dial_pinned_socket = _fake_ws_dial
        try:
            ws = client.connect_websocket(
                project_id="p1",
                user_id="u1",
                url="ws://lab.internal/chat",
                watch_interval_s=0.1,
            )
            clock[0] = NOW + timedelta(seconds=20)
            time.sleep(0.3)
            try:
                self.assertTrue(ws.closed, "WebSocket stayed open after LabTargetEntry expired")
                with self.assertRaises(EgressGuardError):
                    ws.send_text("after-lab-expiry")
            finally:
                ws.close()
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()

    def test_f09_validate_lab_target_entry_rejects_embedded_never_platform_and_reserved_ports(self) -> None:
        """F-09 (High, SPEC §5.3): validate_lab_target_entry must reject embedded NEVER/platform/reserved ranges."""
        exp = NOW + timedelta(days=1)
        for cidr, ports in (
            ("::ffff:172.30.0.0/112", [5432, 6379]),
            ("::ffff:192.0.0.0/120", [80]),
            ("::ffff:168.63.0.0/112", [80]),
            ("64:ff9b::192.0.0.0/120", [80]),
            ("::ffff:127.0.0.1/128", [5432]),
            ("::ffff:0:169.254.169.254/128", [80]),
        ):
            with self.subTest(cidr=cidr, ports=ports):
                with self.assertRaises(BlockedAddressError):
                    validate_lab_target_entry(cidr, ports, expires_at=exp, now=NOW)

    def test_f10_redirect_303_strips_transfer_encoding_on_get_hop(self) -> None:
        """F-10 (High, SPEC §5.2 #3 & #8): TE rejected upfront and 303 POST->GET drops Content-Length."""
        orig_dial = eg_client._dial_pinned_socket
        seen_hops: list[str] = []
        hop = [0]

        def _fake_dial(*args, **kwargs):
            c, s = socket.socketpair()
            c.settimeout(2.0)
            s.settimeout(2.0)
            idx = hop[0]
            hop[0] += 1

            def _srv() -> None:
                try:
                    seen_hops.append(s.recv(8192).decode("latin-1"))
                    if idx == 0:
                        s.sendall(b"HTTP/1.1 303 See Other\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n")
                    else:
                        s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                finally:
                    s.close()

            threading.Thread(target=_srv, daemon=True).start()
            return c

        rules = (ScopeRule("r1", "include", "allowed.example", ports=(80,)),)
        client = EgressGuardClient(
            state_guard=FailClosedStateGuard(_make_state(rules)),
            dns_resolver=ValidatedDnsResolver(_make_dns({"allowed.example": (("93.184.216.34",), ())})),
        )
        eg_client._dial_pinned_socket = _fake_dial
        try:
            with self.assertRaises(HeaderIntegrityError):
                client.request(
                    project_id="p1",
                    user_id="u1",
                    method="POST",
                    url="http://allowed.example/start",
                    headers=[("Transfer-Encoding", "chunked")],
                    body=b"0\r\n\r\n",
                    follow_redirects=True,
                    keep_alive=False,
                )
            # Clean POST with Content-Length redirects 303 -> GET without Content-Length or TE.
            client.request(
                project_id="p1",
                user_id="u1",
                method="POST",
                url="http://allowed.example/start",
                headers=[("Content-Length", "5")],
                body=b"hello",
                follow_redirects=True,
                keep_alive=False,
            )
            self.assertGreaterEqual(len(seen_hops), 2)
            self.assertNotIn("transfer-encoding:", seen_hops[1].lower())
            self.assertNotIn("content-length:", seen_hops[1].lower())
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()

    # ------------------------------------------------------------------
    # MEDIUM
    # ------------------------------------------------------------------

    def test_f11_http1_response_framing_smuggling_and_negative_chunk_size(self) -> None:
        """F-11 (Medium, SPEC §5.2 #3 & #11): HTTP/1.1 response parser must reject ambiguous/negative framing."""
        cases = (
            ("cl_plus_te", b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\n"),
            ("dual_conflicting_cl", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\nhello"),
            ("negative_cl", b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\nConnection: keep-alive\r\n\r\nHIDDEN"),
            ("status_99999", b"HTTP/1.1 99999 Weird\r\nContent-Length: 0\r\n\r\n"),
            ("bare_100_continue", b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
        )
        for name, raw in cases:
            with self.subTest(case=name):
                with self.assertRaises(EgressGuardError):
                    _capture_http1("GET", [], b"", raw_response=raw)

        c, s = socket.socketpair()
        c.settimeout(2.0)
        s.settimeout(2.0)
        t = threading.Thread(target=lambda: (s.sendall(b"-1\r\n0\r\n\r\n"), s.close()), daemon=True)
        t.start()
        try:
            with self.assertRaises(EgressGuardError):
                _read_chunked(c, max_bytes=65536)
        finally:
            c.close()
            t.join(timeout=2.0)

    def test_f12_ws_upgrade_strips_framing_and_permessage_deflate_and_checks_101_headers(self) -> None:
        """F-12 (Medium, SPEC §5.2 #9 & §10.7): WS upgrade must drop TE/CL, handle/block permessage-deflate, validate 101."""
        orig_dial = eg_client._dial_pinned_socket
        seen_req: list[str] = []

        def _fake_ws_dial(*args, **kwargs):
            c, s = socket.socketpair()
            c.settimeout(2.0)
            s.settimeout(2.0)

            def _srv() -> None:
                try:
                    raw = s.recv(4096).decode("latin-1")
                    seen_req.append(raw)
                    key = [
                        ln.split(":", 1)[1].strip()
                        for ln in raw.split("\r\n")
                        if ln.lower().startswith("sec-websocket-key:")
                    ][0]
                    acc = base64.b64encode(
                        hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
                    ).decode()
                    # Omit Upgrade: websocket and Connection: Upgrade headers intentionally!
                    s.sendall(
                        f"HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: {acc}\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n".encode()
                    )
                    time.sleep(0.5)
                finally:
                    s.close()

            threading.Thread(target=_srv, daemon=True).start()
            return c

        rules = (ScopeRule("rw", "include", "allowed.example", ports=(80,)),)
        client = EgressGuardClient(
            state_guard=FailClosedStateGuard(_make_state(rules)),
            dns_resolver=ValidatedDnsResolver(_make_dns({"allowed.example": (("93.184.216.34",), ())})),
        )
        eg_client._dial_pinned_socket = _fake_ws_dial
        try:
            # 1. Pre-dial rejection of TE and permessage-deflate.
            with self.assertRaises(HeaderIntegrityError):
                client.connect_websocket(
                    project_id="p1",
                    user_id="u1",
                    url="ws://allowed.example/chat",
                    headers=[("Transfer-Encoding", "chunked")],
                )
            with self.assertRaises(HeaderIntegrityError):
                client.connect_websocket(
                    project_id="p1",
                    user_id="u1",
                    url="ws://allowed.example/chat",
                    headers=[("Sec-WebSocket-Extensions", "permessage-deflate")],
                )
            self.assertEqual(seen_req, [])

            # 2. Invalid 101 response (missing Upgrade/Connection + negotiated permessage-deflate) rejected.
            with self.assertRaises(EgressGuardError) as ctx:
                ws = client.connect_websocket(
                    project_id="p1",
                    user_id="u1",
                    url="ws://allowed.example/chat",
                    headers=[("Content-Length", "0")],
                )
                ws.close()
            self.assertEqual(ctx.exception.error_code, "WS_UPGRADE_FAILED")
            self.assertNotIn("content-length:", seen_req[0].lower())
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()

    def test_f13_authority_port_and_ip_literal_sni_mismatch_blocked(self) -> None:
        """F-13 (Medium, SPEC §5.2 #3): Host portless mismatch on :8443 and IP-literal tls_sni mismatch must fail."""
        with self.assertRaises(HeaderIntegrityError):
            validate_request_headers(canonicalize_url("https://allowed.example:8443/"), [("Host", "allowed.example")])
        with self.assertRaises(HeaderIntegrityError):
            validate_request_headers(canonicalize_url("https://[2001:db8::1]:8443/"), [("Host", "[2001:db8::1]")])
        with self.assertRaises(HeaderIntegrityError):
            validate_request_headers(canonicalize_url("https://93.184.216.34/"), [], tls_sni="evil.example")

    def test_f14_duplicate_conflicting_redirect_location_rejected(self) -> None:
        """F-14 (Medium, SPEC §5.2 #2 & #8): Conflicting Location headers on 3xx must fail closed."""
        orig_dial = eg_client._dial_pinned_socket
        hop = [0]

        def _fake_dial(*args, **kwargs):
            c, s = socket.socketpair()
            c.settimeout(2.0)
            s.settimeout(2.0)
            idx = hop[0]
            hop[0] += 1

            def _srv() -> None:
                try:
                    s.recv(4096)
                    if idx == 0:
                        s.sendall(
                            b"HTTP/1.1 302 Found\r\n"
                            b"Location: http://allowed.example/ok\r\n"
                            b"Location: http://evil.outside.example/\r\n"
                            b"Content-Length: 0\r\n\r\n"
                        )
                    else:
                        s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                finally:
                    s.close()

            threading.Thread(target=_srv, daemon=True).start()
            return c

        rules = (ScopeRule("r1", "include", "allowed.example", ports=(80,)),)
        client = EgressGuardClient(
            state_guard=FailClosedStateGuard(_make_state(rules)),
            dns_resolver=ValidatedDnsResolver(_make_dns({"allowed.example": (("93.184.216.34",), ())})),
        )
        eg_client._dial_pinned_socket = _fake_dial
        try:
            with self.assertRaises(EgressGuardError):
                client.request(
                    project_id="p1",
                    user_id="u1",
                    method="GET",
                    url="http://allowed.example/start",
                    follow_redirects=True,
                    keep_alive=False,
                )
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()

    def test_f15a_http1_response_headers_and_trailers_unbounded(self) -> None:
        """F-15a (Medium): HTTP/1.1 response header count and chunked trailer count must be capped."""
        with self.assertRaises(EgressGuardError):
            _capture_http1(
                "GET",
                [],
                b"",
                raw_response=b"HTTP/1.1 200 OK\r\n" + (b"X-H: v\r\n" * 5000) + b"Content-Length: 0\r\n\r\n",
            )
        with self.assertRaises(EgressGuardError):
            _capture_http1(
                "GET",
                [],
                b"",
                raw_response=b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n" + (b"X-T: v\r\n" * 5000) + b"\r\n",
            )

    def test_f15b_http2_post_header_empty_data_flood_capped(self) -> None:
        """F-15b (Medium): HTTP/2 frame flood after :status (before END_STREAM) must be capped."""
        c, s = socket.socketpair()
        c.settimeout(3.0)
        s.settimeout(3.0)

        def _srv() -> None:
            try:
                sc = h2.connection.H2Connection(
                    config=h2.config.H2Configuration(client_side=False, header_encoding="latin-1")
                )
                sc.initiate_connection()
                s.sendall(sc.data_to_send())
                while True:
                    d = s.recv(65536)
                    if not d:
                        return
                    evs = sc.receive_data(d)
                    p = sc.data_to_send()
                    if p:
                        s.sendall(p)
                    if any(isinstance(e, h2.events.StreamEnded) for e in evs):
                        break
                sc.send_headers(1, [(":status", "200")], end_stream=False)
                s.sendall(sc.data_to_send())
                s.sendall(bytes([0, 0, 0, 0x0, 0, 0, 0, 0, 1]) * 70000)
                sc.send_data(1, b"end", end_stream=True)
                s.sendall(sc.data_to_send())
            except OSError:
                pass
            finally:
                s.close()

        t = threading.Thread(target=_srv, daemon=True)
        t.start()
        try:
            with self.assertRaises(EgressGuardError):
                _send_and_recv_http2(
                    c,
                    method="GET",
                    url=canonicalize_url("https://allowed.example/ok"),
                    headers=(),
                    body=b"",
                    max_response_bytes=1024,
                )
        finally:
            c.close()
            t.join(timeout=3.0)

    def test_f15c_watch_interval_capped_within_5s_sla(self) -> None:
        """F-15c (Medium, SPEC §5.2 #9-10 & §8.3): watch_interval_s must reject values exceeding <= 5 s SLA."""
        sa, sb = socket.socketpair()
        try:
            with self.assertRaises(ValueError):
                tun = GuardedPassthroughTunnel(
                    sock=sa,
                    decision=PassthroughDecision(True, "ext.example", 443, "93.184.216.34", "r1"),
                    project_id="p1",
                    state_guard=FailClosedStateGuard(_make_state(())),
                    get_current_rules=lambda: (),
                    watch_interval_s=60.0,
                )
                tun.close()
        finally:
            try:
                sa.close()
            except OSError:
                pass
            sb.close()

    def test_f16_dns_timeout_does_not_leak_worker_threads(self) -> None:
        """F-16 (Medium, SPEC §5.2 #6 & §10.5): Repeated DNS timeouts must not leak threads unboundedly."""
        release = threading.Event()

        class _SlowDns:
            def query(self, name: str, qtype: str) -> DnsQueryResponse:
                release.wait(2.0)
                return DnsQueryResponse(addresses=("93.184.216.34",), ttl_seconds=60)

        before = threading.active_count()
        resolver = ValidatedDnsResolver(_SlowDns(), timeout_seconds=0.05)
        for i in range(16):
            with self.assertRaises(EgressGuardError):
                resolver.resolve_and_validate(f"slow-{i}.example", 80, project_id="p1")
        after = threading.active_count()
        release.set()
        self.assertLessEqual(
            after - before,
            resolver.max_workers,
            f"DNS timeouts leaked {after - before} worker threads (cap={resolver.max_workers})",
        )

    def test_f17_egress_client_blocks_hosts_on_passthrough_list(self) -> None:
        """F-17 (Medium, SPEC §5.2 #10): Pass-through hosts must not be testable via EgressGuardClient."""
        orig_dial = eg_client._dial_pinned_socket

        def _fake_dial(*args, **kwargs):
            c, s = socket.socketpair()
            c.settimeout(2.0)
            s.settimeout(2.0)

            def _srv() -> None:
                try:
                    s.recv(4096)
                    s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                finally:
                    s.close()

            threading.Thread(target=_srv, daemon=True).start()
            return c

        rules = (ScopeRule("r1", "include", "both.example", ports=(80,)),)
        client = EgressGuardClient(
            state_guard=FailClosedStateGuard(_make_state(rules, passthrough_rules=(PassthroughRule("pt-1", "both.example", (80,)),))),
            dns_resolver=ValidatedDnsResolver(_make_dns({"both.example": (("93.184.216.34",), ())})),
        )
        eg_client._dial_pinned_socket = _fake_dial
        try:
            with self.assertRaises(ScopeViolationError):
                client.request(project_id="p1", user_id="u1", method="GET", url="http://both.example/ok", keep_alive=False)
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()

    # ------------------------------------------------------------------
    # LOW / HARDENING
    # ------------------------------------------------------------------

    def test_f18_header_name_tokens_unicode_nel_and_non_latin1_rejected_cleanly(self) -> None:
        """F-18 (Low, SPEC §5.2 #2-3 & #11): Invalid token chars and non-latin-1 must raise EgressGuardError, not UnicodeEncodeError."""
        with self.assertRaises(HeaderIntegrityError):
            validate_request_headers(canonicalize_url("http://allowed.example/"), [("Bad(Name)/1", "val")])
        with self.assertRaises(HeaderIntegrityError):
            validate_request_headers(canonicalize_url("http://allowed.example/"), [("X-Test", "a\x85b")])
        with self.assertRaises(HeaderIntegrityError):
            validate_request_headers(canonicalize_url("http://allowed.example/"), [("X-Test", "\u0100")])
        with self.assertRaises(InvalidUrlError):
            canonicalize_url("http://allowed.example/caf\u0100")

    def test_f19_evaluate_ip_rejects_bool_port_and_special_reserved_ranges(self) -> None:
        """F-19 (Low, SPEC §5.3): Reject bool port=True and deprecated/discard/benchmarking IP ranges."""
        with self.assertRaises(BlockedAddressError):
            evaluate_ip("93.184.216.34", True)  # type: ignore[arg-type]
        for addr in ("100::1", "fec0::1", "192.88.99.1", "2001:2::1"):
            with self.subTest(addr=addr):
                with self.assertRaises(BlockedAddressError):
                    evaluate_ip(addr, 80)

    def test_f20_compute_scope_hash_normalizes_utc_timezone_offset(self) -> None:
        """F-20 (Low, SPEC §5.1): Equivalent UTC instants must produce identical scope hashes."""
        rules = (ScopeRule("r1", "include", "allowed.example"),)
        lt_utc = LabTargetEntry(
            "l1", "p1", ipaddress.ip_network("10.0.0.1/32"), frozenset({80}), "x",
            datetime(2027, 1, 1, 0, 0, 0, tzinfo=timezone.utc),
        )
        lt_ist = LabTargetEntry(
            "l1", "p1", ipaddress.ip_network("10.0.0.1/32"), frozenset({80}), "x",
            datetime(2027, 1, 1, 5, 30, 0, tzinfo=timezone(timedelta(hours=5, minutes=30))),
        )
        self.assertEqual(compute_scope_hash(rules, (lt_utc,)), compute_scope_hash(rules, (lt_ist,)))

    def test_f21_punycode_latin_extended_confusable_blocked(self) -> None:
        """F-21 (Low, SPEC §5.2 #2): Latin-extended confusable punycode ('oogleɟ.example') should be blocked."""
        with self.assertRaises(InvalidUrlError):
            canonicalize_host("xn--oogle-jmc.example")

    def test_f22_ws_oversized_frame_does_not_charge_budget(self) -> None:
        """F-22 (Low, SPEC §8.1): Oversized (> 1 MB) WS outbound frame must be rejected before charging budget."""
        orig_dial = eg_client._dial_pinned_socket
        budget_log: list[tuple[str, int]] = []

        def _fake_ws_dial(*args, **kwargs):
            c, s = socket.socketpair()
            c.settimeout(2.0)
            s.settimeout(2.0)

            def _srv() -> None:
                try:
                    raw = s.recv(4096).decode("latin-1")
                    key = [
                        ln.split(":", 1)[1].strip()
                        for ln in raw.split("\r\n")
                        if ln.lower().startswith("sec-websocket-key:")
                    ][0]
                    acc = base64.b64encode(
                        hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
                    ).decode()
                    s.sendall(
                        f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n".encode()
                    )
                    time.sleep(0.3)
                finally:
                    s.close()

            threading.Thread(target=_srv, daemon=True).start()
            return c

        rules = (ScopeRule("rw", "include", "allowed.example", ports=(80,)),)
        client = EgressGuardClient(
            state_guard=FailClosedStateGuard(_make_state(rules, budget_log=budget_log)),
            dns_resolver=ValidatedDnsResolver(_make_dns({"allowed.example": (("93.184.216.34",), ())})),
        )
        eg_client._dial_pinned_socket = _fake_ws_dial
        try:
            ws = client.connect_websocket(project_id="p1", user_id="u1", url="ws://allowed.example/chat")
            budget_log.clear()
            with self.assertRaises(EgressGuardError) as ctx:
                ws.send_bytes(b"X" * (WS_MAX_FRAME_BYTES + 1))
            self.assertEqual(ctx.exception.error_code, "WS_FRAME_TOO_LARGE")
            self.assertEqual(budget_log, [], f"budget charged for rejected oversized frame: {budget_log}")
            ws.close()
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()

    def test_f23_request_body_cap_and_passthrough_dns_revalidation_and_server_masked_ws(self) -> None:
        """Extra hardening checks: 10 MB request cap, pass-through DNS re-validation, RFC 6455 masked server frame."""
        rules = (ScopeRule("r1", "include", "allowed.example", ports=(80,)),)
        client = EgressGuardClient(
            state_guard=FailClosedStateGuard(_make_state(rules)),
            dns_resolver=ValidatedDnsResolver(_make_dns({"allowed.example": (("93.184.216.34",), ())})),
            max_request_bytes=128,
        )
        try:
            with self.assertRaises(EgressGuardError) as ctx:
                client.request(
                    project_id="p1",
                    user_id="u1",
                    method="POST",
                    url="http://allowed.example/upload",
                    body=b"A" * 129,
                )
            self.assertEqual(ctx.exception.http_status, 413)
        finally:
            client.close()

        # Pass-through tunnel closes when DNS rebinds after pin expiry.
        clock = [100.0]
        dns_ips = [("93.184.216.34",)]

        class _RebindDns:
            def query(self, name: str, qtype: str) -> DnsQueryResponse:
                if qtype == "A":
                    return DnsQueryResponse(addresses=tuple(dns_ips[0]), ttl_seconds=5)
                return DnsQueryResponse(ttl_seconds=5)

        resolver = ValidatedDnsResolver(_RebindDns(), monotonic_fn=lambda: clock[0])
        initial = resolver.resolve_and_validate("ext.example", 443, project_id="p1")
        sa, sb = socket.socketpair()
        try:
            tun = GuardedPassthroughTunnel(
                sock=sa,
                decision=PassthroughDecision(True, "ext.example", 443, initial.primary_ip, "r1"),
                project_id="p1",
                state_guard=FailClosedStateGuard(_make_state(())),
                get_current_rules=lambda: (PassthroughRule("r1", "ext.example", (443,)),),
                dns_resolver=resolver,
                pin_expires_at=initial.expires_at,
                watch_interval_s=0.05,
            )
            dns_ips[0] = ("169.254.169.254",)
            clock[0] = 110.0
            time.sleep(0.2)
            self.assertTrue(tun.closed)
            self.assertEqual(tun.close_reason, "EGRESS_DNS_REBIND_BLOCKED")
        finally:
            sb.close()

        # Server-masked WebSocket frame rejected per RFC 6455.
        ws_c, ws_s = socket.socketpair()
        ws_c.settimeout(2.0)
        ws_s.settimeout(2.0)
        try:
            ws_s.sendall(bytes([0x81, 0x82, 1, 2, 3, 4, ord("h") ^ 1, ord("i") ^ 2]))
            with self.assertRaises(EgressGuardError) as ctx_ws:
                eg_client._ws_recv_frame(ws_c)
            self.assertEqual(ctx_ws.exception.error_code, "WS_PROTOCOL_ERROR")
        finally:
            ws_c.close()
            ws_s.close()


if __name__ == "__main__":
    unittest.main()
