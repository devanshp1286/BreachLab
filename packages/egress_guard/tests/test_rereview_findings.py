"""Exact re-review failing tests for packages/egress_guard (findings 1-7, 10, 11)."""

from __future__ import annotations

import base64
import hashlib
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
    PassthroughRule,
    ProjectPolicySnapshot,
    ScopeRule,
    ScopeViolationError,
    ValidatedDnsResolver,
    canonicalize_host,
    canonicalize_url,
    compute_scope_hash,
    evaluate_scope,
    validate_http_method,
    validate_lab_target_entry,
    validate_request_headers,
)
from egress_guard.client import _send_and_recv_http1, _send_and_recv_http2

NOW = datetime.now(timezone.utc)


def _make_state(
    rules: tuple[ScopeRule, ...],
    *,
    passthrough_ref: list[tuple[PassthroughRule, ...]] | None = None,
):
    scope_hash = compute_scope_hash(rules)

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
                lab_targets=(),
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
                passthrough_rules=passthrough_ref[0] if passthrough_ref is not None else (),
            )

        def reserve_budget(self, project_id: str, user_id: str, host: str, port: int, byte_count: int) -> BudgetReservation:
            return BudgetReservation(allowed=True)

    return _Provider()


def _make_dns(mapping: dict[str, tuple[tuple[str, ...], tuple[str, ...]]]):
    class _Dns:
        def query(self, name: str, qtype: str) -> DnsQueryResponse:
            a_recs, aaaa_recs = mapping.get(name, ((), ()))
            if qtype == "A":
                return DnsQueryResponse(addresses=a_recs, ttl_seconds=60)
            return DnsQueryResponse(addresses=aaaa_recs, ttl_seconds=60)

    return _Dns()


class EgressGuardReReviewFindingsTests(unittest.TestCase):
    def test_01_header_name_trailing_newline_bypasses_te_cl_host_ws_and_h2_cl(self) -> None:
        url = canonicalize_url("https://allowed.example/ok")
        for hdr in (
            ("Transfer-Encoding\n", "chunked"),
            ("Host\n", "evil.example"),
            ("Content-Length\n", "999"),
            ("Sec-WebSocket-Extensions\n", "permessage-deflate"),
            ("X-Test\n", "val"),
        ):
            with self.subTest(header=hdr):
                with self.assertRaises(HeaderIntegrityError):
                    validate_request_headers(url, [hdr], body_length=0)
        c, s = socket.socketpair()
        c.settimeout(2.0); s.settimeout(2.0)

        def _h2_srv() -> None:
            try:
                sc = h2.connection.H2Connection(
                    config=h2.config.H2Configuration(client_side=False, header_encoding="latin-1")
                )
                sc.initiate_connection(); s.sendall(sc.data_to_send())
                while True:
                    d = s.recv(65536)
                    if not d: return
                    evs = sc.receive_data(d)
                    p = sc.data_to_send()
                    if p: s.sendall(p)
                    if any(isinstance(e, h2.events.StreamEnded) for e in evs):
                        sc.send_headers(1, [(":status", "200")], end_stream=True)
                        s.sendall(sc.data_to_send()); return
            finally:
                s.close()

        t = threading.Thread(target=_h2_srv, daemon=True); t.start()
        try:
            with self.assertRaises(HeaderIntegrityError):
                _send_and_recv_http2(
                    c, method="GET", url=url,
                    headers=[("Content-Length\n", "999")], body=b"", max_response_bytes=4096,
                )
        finally:
            c.close(); t.join(timeout=2.0)

    def test_02_space_in_path_bypasses_scope_exclude_and_injects_request_line_space(self) -> None:
        rules = (
            ScopeRule("inc", "include", "allowed.example", path_prefix="/api"),
            ScopeRule("exc", "exclude", "allowed.example", path_prefix="/api/admin"),
        )
        for bad_url in (
            "http://allowed.example/api/admin ?x=1",
            "http://allowed.example/api/admin HTTP/1.1#",
        ):
            with self.subTest(url=bad_url):
                with self.assertRaises((InvalidUrlError, ScopeViolationError)):
                    u = canonicalize_url(bad_url)
                    evaluate_scope(u, rules)

    def test_03_abort_project_during_ws_handshake_leaves_ws_open(self) -> None:
        gate = threading.Event()
        orig_dial = eg_client._dial_pinned_socket

        def _slow_ws_dial(*args, **kwargs):
            c, s = socket.socketpair()
            c.settimeout(3.0); s.settimeout(3.0)

            def _srv() -> None:
                try:
                    raw = s.recv(4096).decode("latin-1")
                    key = [ln.split(":", 1)[1].strip() for ln in raw.split("\r\n") if ln.lower().startswith("sec-websocket-key:")][0]
                    acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
                    gate.wait(2.0)
                    s.sendall(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n".encode())
                    time.sleep(0.5)
                except OSError:
                    pass
                finally:
                    s.close()

            threading.Thread(target=_srv, daemon=True).start()
            return c

        rules = (ScopeRule("rw", "include", "allowed.example", ports=(80,)),)
        client = EgressGuardClient(
            state_guard=FailClosedStateGuard(_make_state(rules)),
            dns_resolver=ValidatedDnsResolver(_make_dns({"allowed.example": (("93.184.216.34",), ())})),
        )
        eg_client._dial_pinned_socket = _slow_ws_dial
        try:
            outcomes = []

            def _run_ws() -> None:
                try:
                    ws = client.connect_websocket(project_id="p1", user_id="u1", url="ws://allowed.example/chat")
                    outcomes.append(("OPEN", ws))
                except Exception as exc:
                    outcomes.append(("ERR", exc))

            t = threading.Thread(target=_run_ws, daemon=True)
            t.start()
            time.sleep(0.1)
            closed = client.abort_project("p1", reason="STOP_ALL")
            gate.set()
            t.join(timeout=2.0)
            self.assertGreaterEqual(closed, 1)
            self.assertEqual(outcomes[0][0], "ERR")
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()

    def test_04_live_ws_stays_open_when_host_added_to_passthrough(self) -> None:
        orig_dial = eg_client._dial_pinned_socket
        pt_ref: list[tuple[PassthroughRule, ...]] = [()]

        def _fake_ws_dial(*args, **kwargs):
            c, s = socket.socketpair()
            c.settimeout(2.0); s.settimeout(2.0)

            def _srv() -> None:
                try:
                    raw = s.recv(4096).decode("latin-1")
                    key = [ln.split(":", 1)[1].strip() for ln in raw.split("\r\n") if ln.lower().startswith("sec-websocket-key:")][0]
                    acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
                    s.sendall(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n".encode())
                    time.sleep(1.0)
                finally:
                    s.close()

            threading.Thread(target=_srv, daemon=True).start()
            return c

        rules = (ScopeRule("rw", "include", "both.example", ports=(80,)),)
        client = EgressGuardClient(
            state_guard=FailClosedStateGuard(_make_state(rules, passthrough_ref=pt_ref)),
            dns_resolver=ValidatedDnsResolver(_make_dns({"both.example": (("93.184.216.34",), ())})),
        )
        eg_client._dial_pinned_socket = _fake_ws_dial
        try:
            ws = client.connect_websocket(project_id="p1", user_id="u1", url="ws://both.example/chat", watch_interval_s=0.1)
            pt_ref[0] = (PassthroughRule("pt-1", "both.example", (80,)),)
            time.sleep(0.3)
            try:
                self.assertTrue(ws.closed)
            finally:
                ws.close()
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()

    def test_05_isatap_cidr_bypasses_validate_lab_target_entry(self) -> None:
        exp = NOW + timedelta(days=1)
        for cidr, ports in (
            ("fc00::5efe:172.30.0.0/112", [5432, 6379]),
            ("fc00::5efe:168.63.0.0/112", [80]),
            ("fc00::5efe:192.0.0.0/112", [80]),
            ("fc00::200:5efe:172.30.0.0/112", [5432]),
        ):
            with self.subTest(cidr=cidr, ports=ports):
                with self.assertRaises(BlockedAddressError):
                    validate_lab_target_entry(cidr, ports, expires_at=exp, now=NOW)

    def test_06_http_method_trailing_newline_bypasses_validate_http_method(self) -> None:
        with self.assertRaises(HeaderIntegrityError):
            validate_http_method("GET\n")

    def test_07_concurrency_limit_toctou_race_exceeds_target_cap(self) -> None:
        rules = (ScopeRule("r1", "include", "allowed.example", ports=(80,)),)
        dns = ValidatedDnsResolver(_make_dns({"allowed.example": (("93.184.216.34",), ())}))
        dns.resolve_and_validate("allowed.example", 80, project_id="p1")
        barrier = threading.Barrier(12)
        orig_dial = eg_client._dial_pinned_socket

        def _barrier_http_dial(*args, **kwargs):
            barrier.wait(timeout=3.0)
            c, s = socket.socketpair()
            c.settimeout(3.0); s.settimeout(3.0)

            def _srv() -> None:
                try:
                    s.recv(4096); time.sleep(0.2)
                    s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                finally:
                    s.close()

            threading.Thread(target=_srv, daemon=True).start()
            return c

        client = EgressGuardClient(state_guard=FailClosedStateGuard(_make_state(rules)), dns_resolver=dns)
        eg_client._dial_pinned_socket = _barrier_http_dial
        results: list[str] = []
        lock = threading.Lock()
        try:
            def _worker() -> None:
                try:
                    client.request(project_id="p1", user_id="u1", method="GET", url="http://allowed.example/ok", keep_alive=False)
                    with lock: results.append("OK")
                except EgressGuardError as exc:
                    with lock: results.append(exc.error_code)

            threads = [threading.Thread(target=_worker) for _ in range(12)]
            for th in threads: th.start()
            for th in threads: th.join(timeout=5.0)
            self.assertLessEqual(results.count("OK"), eg_client.MAX_POOL_TARGET)
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()

    def test_08_http1_response_te_substring_status_newline_and_204_pool_poisoning(self) -> None:
        url = canonicalize_url("http://allowed.example/ok")
        for raw_resp in (
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: notchunked\r\n\r\n0\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, identity\r\n\r\n0\r\n\r\n",
            b"HTTP/1.1 200\n OK\r\nContent-Length: 0\r\n\r\n",
        ):
            c, s = socket.socketpair()
            c.settimeout(2.0); s.settimeout(2.0)
            t = threading.Thread(target=lambda r=raw_resp: (s.recv(4096), s.sendall(r), s.close()), daemon=True)
            t.start()
            try:
                with self.subTest(resp=raw_resp):
                    with self.assertRaises(EgressGuardError):
                        _send_and_recv_http1(c, method="GET", url=url, headers=(), body=b"", keep_alive=True, max_response_bytes=4096)
            finally:
                c.close(); t.join(timeout=2.0)
        orig_dial = eg_client._dial_pinned_socket
        dial_count = 0
        dial_lock = threading.Lock()

        def _fake_dial(*args, **kwargs):
            nonlocal dial_count
            with dial_lock:
                dial_count += 1
                dial_num = dial_count
            c, s = socket.socketpair()
            c.settimeout(2.0); s.settimeout(2.0)

            def _srv() -> None:
                try:
                    s.recv(4096)
                    if dial_num == 1:
                        s.sendall(b"HTTP/1.1 204 No Content\r\nContent-Length: 38\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        s.recv(4096)
                        s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nPOISONED_REUSED")
                    else:
                        s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nREAL")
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
        )
        eg_client._dial_pinned_socket = _fake_dial
        try:
            r1 = client.request(project_id="p1", user_id="u1", method="GET", url="http://allowed.example/1", keep_alive=True)
            self.assertEqual(r1.status_code, 204)
            r2 = client.request(project_id="p1", user_id="u1", method="GET", url="http://allowed.example/2", keep_alive=True)
            self.assertEqual(r2.body, b"REAL")
            self.assertFalse(r2.reused_connection)
            self.assertEqual(dial_count, 2)
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()

    def test_09_latin_extended_b_and_cherokee_punycode_confusables(self) -> None:
        for domain in (
            "paypa\u01c0.example".encode("idna").decode("ascii"),   # xn--paypa-9tb.example
            "\u0131bm.example".encode("idna").decode("ascii"),      # xn--bm-gpa.example
            "\u0237ava.example".encode("idna").decode("ascii"),     # xn--ava-gpb.example
            "\u13b3\u13a9\u13c2.example".encode("idna").decode("ascii"),  # xn--f9dt0c.example
        ):
            with self.subTest(domain=domain):
                with self.assertRaises(InvalidUrlError):
                    canonicalize_host(domain)


if __name__ == "__main__":
    unittest.main()
