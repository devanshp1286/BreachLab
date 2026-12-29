"""Regression tests covering root-cause fixes for the 12 re-review findings."""

from __future__ import annotations

import base64
import hashlib
import socket
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone

import egress_guard.client as eg_client
from egress_guard import (
    AuthorizationSnapshot,
    BudgetReservation,
    DnsQueryResponse,
    EgressGuardClient,
    EgressGuardError,
    FailClosedStateGuard,
    InvalidUrlError,
    ProjectPolicySnapshot,
    ScopeRule,
    ValidatedDnsResolver,
    compute_scope_hash,
)

NOW = datetime.now(timezone.utc)


def _make_state(rules: tuple[ScopeRule, ...]):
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


def _ws_accept(raw_req: str) -> str:
    key = [ln.split(":", 1)[1].strip() for ln in raw_req.split("\r\n") if ln.lower().startswith("sec-websocket-key:")][0]
    return base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()


class ReReviewRootCauseTests(unittest.TestCase):
    def test_http_atomic_slot_reservation_and_release_on_failure(self) -> None:
        rules = (ScopeRule("r1", "include", "allowed.example", ports=(80,)),)
        dns = ValidatedDnsResolver(_make_dns({"allowed.example": (("93.184.216.34",), ())}))
        dns.resolve_and_validate("allowed.example", 80, project_id="p1")
        cap = eg_client.MAX_POOL_TARGET
        barrier = threading.Barrier(cap)
        dial_count = 0
        lock = threading.Lock()
        orig_dial = eg_client._dial_pinned_socket

        def _barrier_dial(*args, **kwargs):
            nonlocal dial_count
            with lock:
                dial_count += 1
            barrier.wait(timeout=3.0)
            c, s = socket.socketpair()
            c.settimeout(3.0)
            s.settimeout(3.0)

            def _srv() -> None:
                try:
                    s.recv(4096)
                    time.sleep(0.1)
                    s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                finally:
                    s.close()

            threading.Thread(target=_srv, daemon=True).start()
            return c

        client = EgressGuardClient(state_guard=FailClosedStateGuard(_make_state(rules)), dns_resolver=dns)
        eg_client._dial_pinned_socket = _barrier_dial
        results: list[str] = []
        try:
            def _worker() -> None:
                try:
                    client.request(project_id="p1", user_id="u1", method="GET", url="http://allowed.example/ok", keep_alive=False)
                    with lock:
                        results.append("OK")
                except EgressGuardError as exc:
                    with lock:
                        results.append(exc.error_code)

            threads = [threading.Thread(target=_worker) for _ in range(cap + 2)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(timeout=5.0)
            self.assertEqual(dial_count, cap)
            self.assertEqual(results.count("OK"), cap)
            self.assertEqual(results.count("CONCURRENCY_LIMIT_EXCEEDED"), 2)

            # Verify slots are released on dial failure so subsequent requests succeed.
            def _failing_dial(*args, **kwargs):
                raise EgressGuardError("UPSTREAM_CONNECT_FAILED", "simulated failure", http_status=502)

            eg_client._dial_pinned_socket = _failing_dial
            for _ in range(cap + 3):
                with self.assertRaises(EgressGuardError) as ctx:
                    client.request(project_id="p1", user_id="u1", method="GET", url="http://allowed.example/fail", keep_alive=False)
                self.assertEqual(ctx.exception.error_code, "UPSTREAM_CONNECT_FAILED")
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()

    def test_ws_atomic_slot_reservation_and_abort_during_dial(self) -> None:
        rules = (ScopeRule("rw", "include", "allowed.example", ports=(80,)),)
        dns = ValidatedDnsResolver(_make_dns({"allowed.example": (("93.184.216.34",), ())}))
        dns.resolve_and_validate("allowed.example", 80, project_id="p1")
        cap = eg_client.MAX_WS_TARGET
        barrier = threading.Barrier(cap)
        dial_count = 0
        lock = threading.Lock()
        orig_dial = eg_client._dial_pinned_socket

        def _ws_barrier_dial(*args, **kwargs):
            nonlocal dial_count
            with lock:
                dial_count += 1
            barrier.wait(timeout=3.0)
            c, s = socket.socketpair()
            c.settimeout(3.0)
            s.settimeout(3.0)

            def _srv() -> None:
                try:
                    raw = s.recv(4096).decode("latin-1")
                    acc = _ws_accept(raw)
                    s.sendall(
                        f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n".encode()
                    )
                    time.sleep(0.5)
                except OSError:
                    pass
                finally:
                    s.close()

            threading.Thread(target=_srv, daemon=True).start()
            return c

        client = EgressGuardClient(state_guard=FailClosedStateGuard(_make_state(rules)), dns_resolver=dns)
        eg_client._dial_pinned_socket = _ws_barrier_dial
        opened = []
        errors = []
        try:
            def _worker() -> None:
                try:
                    ws = client.connect_websocket(project_id="p1", user_id="u1", url="ws://allowed.example/chat", watch_interval_s=0.5)
                    with lock:
                        opened.append(ws)
                except EgressGuardError as exc:
                    with lock:
                        errors.append(exc.error_code)

            threads = [threading.Thread(target=_worker) for _ in range(cap + 3)]
            for th in threads:
                th.start()
            for th in threads:
                th.join(timeout=5.0)
            self.assertEqual(dial_count, cap)
            self.assertEqual(len(opened), cap)
            self.assertEqual(errors.count("CONCURRENCY_LIMIT_EXCEEDED"), 3)
            for ws in opened:
                ws.close()

            # Abort during dial before socket exists must still fail closed and release the slot.
            dial_started = threading.Event()
            dial_release = threading.Event()

            def _slow_dial(*args, **kwargs):
                dial_started.set()
                dial_release.wait(2.0)
                c, s = socket.socketpair()
                s.close()
                return c

            eg_client._dial_pinned_socket = _slow_dial
            outcome = []

            def _run_abort() -> None:
                try:
                    client.connect_websocket(project_id="p1", user_id="u1", url="ws://allowed.example/abort")
                    outcome.append("OPEN")
                except EgressGuardError as exc:
                    outcome.append(exc.error_code)

            t = threading.Thread(target=_run_abort, daemon=True)
            t.start()
            self.assertTrue(dial_started.wait(2.0))
            closed = client.abort_project("p1", reason="STOP_ALL")
            dial_release.set()
            t.join(timeout=2.0)
            self.assertEqual(closed, 1)
            self.assertEqual(outcome, ["KILL_SWITCH_ACTIVE"])
            self.assertEqual(len(client._active_ws_slots), 0)
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()

    def test_exact_punycode_host_allowed_only_when_exact_scoped(self) -> None:
        puny_exact = "paypa\u01c0.corp.example".encode("idna").decode("ascii")
        puny_other = "\u0131bm.corp.example".encode("idna").decode("ascii")
        rules = (
            ScopeRule("r_exact", "include", puny_exact, ports=(80,)),
            ScopeRule("r_wild", "include", "*.corp.example", ports=(80,)),
        )
        dns = ValidatedDnsResolver(
            _make_dns(
                {
                    puny_exact: (("93.184.216.34",), ()),
                    puny_other: (("93.184.216.34",), ()),
                }
            )
        )
        orig_dial = eg_client._dial_pinned_socket

        def _ok_dial(*args, **kwargs):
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

        client = EgressGuardClient(state_guard=FailClosedStateGuard(_make_state(rules)), dns_resolver=dns)
        eg_client._dial_pinned_socket = _ok_dial
        try:
            resp = client.request(
                project_id="p1",
                user_id="u1",
                method="GET",
                url=f"http://{puny_exact}/ok",
                keep_alive=False,
            )
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.body, b"ok")

            # Wildcard *.example must NOT admit a non-exact punycode host.
            with self.assertRaises(InvalidUrlError):
                client.request(
                    project_id="p1",
                    user_id="u1",
                    method="GET",
                    url=f"http://{puny_other}/ok",
                    keep_alive=False,
                )
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()

    def test_head_stray_bytes_and_204_chunked_not_reused_and_wsproto_masks_rejected(self) -> None:
        rules = (ScopeRule("r1", "include", "allowed.example", ports=(80,)),)
        dns = ValidatedDnsResolver(_make_dns({"allowed.example": (("93.184.216.34",), ())}))
        orig_dial = eg_client._dial_pinned_socket
        dials = 0

        def _dial_head_then_ok(*args, **kwargs):
            nonlocal dials
            dials += 1
            d = dials
            c, s = socket.socketpair()
            c.settimeout(2.0)
            s.settimeout(2.0)

            def _srv() -> None:
                try:
                    s.recv(4096)
                    if d == 1:
                        s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nSTRAY")
                    elif d == 2:
                        s.sendall(b"HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
                    else:
                        s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nCLEAN")
                finally:
                    s.close()

            threading.Thread(target=_srv, daemon=True).start()
            return c

        client = EgressGuardClient(state_guard=FailClosedStateGuard(_make_state(rules)), dns_resolver=dns)
        eg_client._dial_pinned_socket = _dial_head_then_ok
        try:
            r1 = client.request(project_id="p1", user_id="u1", method="HEAD", url="http://allowed.example/1", keep_alive=True)
            self.assertEqual(r1.status_code, 200)
            self.assertEqual(r1.body, b"")
            r2 = client.request(project_id="p1", user_id="u1", method="GET", url="http://allowed.example/2", keep_alive=True)
            self.assertEqual(r2.status_code, 204)
            self.assertFalse(r2.reused_connection)
            r3 = client.request(project_id="p1", user_id="u1", method="GET", url="http://allowed.example/3", keep_alive=True)
            self.assertEqual(r3.body, b"CLEAN")
            self.assertFalse(r3.reused_connection)
            self.assertEqual(dials, 3)

            # Live GuardedWebSocket.recv_text() backed by wsproto rejects server-masked frames.
            def _ws_masked_dial(*args, **kwargs):
                c, s = socket.socketpair()
                c.settimeout(2.0)
                s.settimeout(2.0)

                def _srv() -> None:
                    try:
                        raw = s.recv(4096).decode("latin-1")
                        acc = _ws_accept(raw)
                        s.sendall(
                            f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n".encode()
                        )
                        s.sendall(bytes([0x81, 0x82, 1, 2, 3, 4, ord("h") ^ 1, ord("i") ^ 2]))
                        time.sleep(0.2)
                    except OSError:
                        pass
                    finally:
                        s.close()

                threading.Thread(target=_srv, daemon=True).start()
                return c

            eg_client._dial_pinned_socket = _ws_masked_dial
            ws = client.connect_websocket(project_id="p1", user_id="u1", url="ws://allowed.example/ws", watch_interval_s=0.5)
            try:
                with self.assertRaises(EgressGuardError) as ctx:
                    ws.recv_text(timeout=2.0)
                self.assertEqual(ctx.exception.error_code, "WS_PROTOCOL_ERROR")
            finally:
                ws.close()
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()

    def test_ws_handshake_conflicting_headers_and_64kb_cap_plus_ping_policy_check(self) -> None:
        rules = (ScopeRule("rw", "include", "allowed.example", ports=(80,)),)
        dns = ValidatedDnsResolver(_make_dns({"allowed.example": (("93.184.216.34",), ())}))
        orig_dial = eg_client._dial_pinned_socket
        bad_variants = (
            lambda acc: f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: foo\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n",
            lambda acc: f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nConnection: close\r\nSec-WebSocket-Accept: {acc}\r\n\r\n",
            lambda acc: f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\nTransfer-Encoding: chunked\r\n\r\n",
            lambda acc: f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\nContent-Length: 5\r\n\r\n",
            lambda acc: f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\nX-Big: {'a' * 70000}\r\n\r\n",
        )
        client = EgressGuardClient(state_guard=FailClosedStateGuard(_make_state(rules)), dns_resolver=dns)
        try:
            for idx, builder in enumerate(bad_variants):
                def _bad_ws_dial(*args, _b=builder, **kwargs):
                    c, s = socket.socketpair()
                    c.settimeout(2.0)
                    s.settimeout(2.0)

                    def _srv() -> None:
                        try:
                            raw = s.recv(4096).decode("latin-1")
                            acc = _ws_accept(raw)
                            s.sendall(_b(acc).encode("latin-1"))
                            time.sleep(0.1)
                        except OSError:
                            pass
                        finally:
                            s.close()

                    threading.Thread(target=_srv, daemon=True).start()
                    return c

                eg_client._dial_pinned_socket = _bad_ws_dial
                with self.subTest(variant=idx):
                    with self.assertRaises(EgressGuardError) as ctx:
                        ws = client.connect_websocket(project_id="p1", user_id="u1", url="ws://allowed.example/chat", watch_interval_s=0.5)
                        ws.close()
                    self.assertEqual(ctx.exception.error_code, "WS_UPGRADE_FAILED")

            # Verify Ping triggers live policy check BEFORE sending Pong.
            pong_received = []
            stopped_flag = [False]

            class _StopState:
                def is_stopped(self, project_id: str) -> bool:
                    return stopped_flag[0]

                def get_policy_snapshot(self, project_id: str) -> ProjectPolicySnapshot:
                    sh = compute_scope_hash(rules)
                    return ProjectPolicySnapshot(
                        project_id=project_id,
                        project_stopped=stopped_flag[0],
                        global_stopped=False,
                        current_scope_version=1,
                        current_scope_hash=sh,
                        scope_rules=rules,
                        lab_targets=(),
                        authorizations=(
                            AuthorizationSnapshot(
                                authorization_id="authz-1",
                                project_id=project_id,
                                status="active",
                                approved_scope_hash=sh,
                                effective_scope_hash=sh,
                                start_at=NOW - timedelta(minutes=5),
                                expires_at=NOW + timedelta(hours=1),
                                allowed_modes=frozenset({"proxy", "repeater_manual"}),
                            ),
                        ),
                    )

                def reserve_budget(self, project_id: str, user_id: str, host: str, port: int, byte_count: int) -> BudgetReservation:
                    return BudgetReservation(allowed=True)

            ping_client = EgressGuardClient(state_guard=FailClosedStateGuard(_StopState()), dns_resolver=dns)

            def _ping_ws_dial(*args, **kwargs):
                c, s = socket.socketpair()
                c.settimeout(2.0)
                s.settimeout(2.0)

                def _srv() -> None:
                    try:
                        raw = s.recv(4096).decode("latin-1")
                        acc = _ws_accept(raw)
                        s.sendall(
                            f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\n\r\n".encode()
                        )
                        time.sleep(0.1)
                        # Send PING then wait briefly to verify no PONG arrives before close
                        s.sendall(bytes([0x89, 0x02]) + b"hi")
                        data = s.recv(64)
                        if data:
                            pong_received.append(data)
                    except OSError:
                        pass
                    finally:
                        s.close()

                threading.Thread(target=_srv, daemon=True).start()
                return c

            eg_client._dial_pinned_socket = _ping_ws_dial
            ws2 = ping_client.connect_websocket(project_id="p1", user_id="u1", url="ws://allowed.example/chat", watch_interval_s=1.0)
            stopped_flag[0] = True
            with self.assertRaises(EgressGuardError) as ctx_ping:
                ws2.recv_text(timeout=1.5)
            self.assertEqual(ctx_ping.exception.error_code, "KILL_SWITCH_ACTIVE")
            time.sleep(0.1)
            # Only Close frame (0x88) may have been sent during ws2.close(); no Pong (0x8A)!
            self.assertFalse(any((b[0] & 0x0F) == 0x0A for b in pong_received if b))
            ping_client.close()
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()


if __name__ == "__main__":
    unittest.main()
