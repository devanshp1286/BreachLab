"""Tests for the 5 remaining re-review findings (added first to show failures)."""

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
    PassthroughRule,
    ProjectPolicySnapshot,
    ScopeRule,
    ValidatedDnsResolver,
    canonicalize_url,
    compute_scope_hash,
)

NOW = datetime.now(timezone.utc)


def _make_state(
    rules: tuple[ScopeRule, ...],
    *,
    passthrough_ref: list[tuple[PassthroughRule, ...]] | None = None,
    stopped_ref: list[bool] | None = None,
):
    scope_hash = compute_scope_hash(rules)

    class _Provider:
        def is_stopped(self, project_id: str) -> bool:
            return stopped_ref[0] if stopped_ref is not None else False

        def get_policy_snapshot(self, project_id: str) -> ProjectPolicySnapshot:
            stopped = stopped_ref[0] if stopped_ref is not None else False
            return ProjectPolicySnapshot(
                project_id=project_id,
                project_stopped=stopped,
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
            return DnsQueryResponse(addresses=a_recs if qtype == "A" else aaaa_recs, ttl_seconds=60)

    return _Dns()


def _ws_accept(raw_req: str) -> str:
    key = [ln.split(":", 1)[1].strip() for ln in raw_req.split("\r\n") if ln.lower().startswith("sec-websocket-key:")][0]
    return base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()


class RemainingFiveFindingsTests(unittest.TestCase):
    def test_v1_h11_eof_delimited_http11_returns_can_reuse_and_crashes_next_request(self) -> None:
        url = canonicalize_url("http://allowed.example/1")
        c, s = socket.socketpair()
        c.settimeout(2.0)
        s.settimeout(2.0)
        t = threading.Thread(
            target=lambda: (s.recv(4096), s.sendall(b"HTTP/1.1 200 OK\r\n\r\nhello-eof"), s.close()),
            daemon=True,
        )
        t.start()
        try:
            status, _, body, can_reuse = eg_client._send_and_recv_http1(
                c, method="GET", url=url, headers=(), body=b"", keep_alive=True, max_response_bytes=4096
            )
            self.assertEqual(status, 200)
            self.assertEqual(body, b"hello-eof")
            self.assertFalse(can_reuse)
        finally:
            c.close()
            t.join(timeout=2.0)

        rules = (ScopeRule("r1", "include", "allowed.example", ports=(80,)),)
        client = EgressGuardClient(
            state_guard=FailClosedStateGuard(_make_state(rules)),
            dns_resolver=ValidatedDnsResolver(_make_dns({"allowed.example": (("93.184.216.34",), ())})),
        )
        orig_dial = eg_client._dial_pinned_socket

        def _eof_dial(*args, **kwargs):
            c2, s2 = socket.socketpair()
            c2.settimeout(2.0)
            s2.settimeout(2.0)
            threading.Thread(
                target=lambda: (s2.recv(4096), s2.sendall(b"HTTP/1.1 200 OK\r\n\r\nfirst"), s2.close()),
                daemon=True,
            ).start()
            return c2

        eg_client._dial_pinned_socket = _eof_dial
        try:
            r1 = client.request(project_id="p1", user_id="u1", method="GET", url="http://allowed.example/1", keep_alive=True)
            self.assertEqual(r1.body, b"first")
            r2 = client.request(project_id="p1", user_id="u1", method="GET", url="http://allowed.example/2", keep_alive=True)
            self.assertEqual(r2.body, b"first")
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()

    def test_v2_pooled_socket_checkout_bypasses_max_pool_target_cap(self) -> None:
        rules = (ScopeRule("r1", "include", "allowed.example", ports=(80,)),)
        client = EgressGuardClient(
            state_guard=FailClosedStateGuard(_make_state(rules)),
            dns_resolver=ValidatedDnsResolver(_make_dns({"allowed.example": (("93.184.216.34",), ())})),
        )
        orig_dial = eg_client._dial_pinned_socket
        orig_send = eg_client._send_and_recv_http1
        gate = threading.Event()
        lock = threading.Lock()
        cur_active = 0
        max_active = 0
        extra_errors: list[str] = []

        def _ka_dial(*args, **kwargs):
            c, s = socket.socketpair()
            c.settimeout(3.0)
            s.settimeout(3.0)

            def _srv() -> None:
                try:
                    while s.recv(4096):
                        s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                except OSError:
                    pass
                finally:
                    s.close()

            threading.Thread(target=_srv, daemon=True).start()
            return c

        def _wrapped_send(*args, **kwargs):
            nonlocal cur_active, max_active
            with lock:
                cur_active += 1
                max_active = max(max_active, cur_active)
            try:
                gate.wait(2.0)
                return orig_send(*args, **kwargs)
            finally:
                with lock:
                    cur_active -= 1

        eg_client._dial_pinned_socket = _ka_dial
        eg_client._send_and_recv_http1 = _wrapped_send
        try:
            gate.set()
            client.request(project_id="p1", user_id="u1", method="GET", url="http://allowed.example/seed", keep_alive=True)
            gate.clear()
            cur_active = 0
            max_active = 0

            threads = [
                threading.Thread(
                    target=lambda: client.request(
                        project_id="p1", user_id="u1", method="GET", url="http://allowed.example/x", keep_alive=False
                    ),
                    daemon=True,
                )
                for _ in range(eg_client.MAX_POOL_TARGET)
            ]
            for th in threads:
                th.start()
            time.sleep(0.15)

            def _extra_worker() -> None:
                try:
                    client.request(
                        project_id="p1", user_id="u1", method="GET", url="http://allowed.example/y", keep_alive=True
                    )
                except EgressGuardError as exc:
                    extra_errors.append(exc.error_code)

            extra = threading.Thread(target=_extra_worker, daemon=True)
            extra.start()
            time.sleep(0.15)
            observed = max_active
            gate.set()
            for th in threads:
                th.join(timeout=2.0)
            extra.join(timeout=2.0)
            self.assertLessEqual(observed, eg_client.MAX_POOL_TARGET)
            self.assertEqual(extra_errors, ["CONCURRENCY_LIMIT_EXCEEDED"])
        finally:
            eg_client._send_and_recv_http1 = orig_send
            eg_client._dial_pinned_socket = orig_dial
            client.close()

    def test_v3_ws_recv_text_skips_live_policy_and_serves_frames_after_passthrough_and_stop_all(self) -> None:
        orig_dial = eg_client._dial_pinned_socket
        pt_ref: list[tuple[PassthroughRule, ...]] = [()]
        stop_ref: list[bool] = [False]

        def _ws_dial(*args, **kwargs):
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
                    s.sendall(bytes([0x81, 0x06]) + b"secret")
                    time.sleep(0.5)
                except OSError:
                    pass
                finally:
                    s.close()

            threading.Thread(target=_srv, daemon=True).start()
            return c

        rules = (ScopeRule("rw", "include", "both.example", ports=(80,)),)
        client = EgressGuardClient(
            state_guard=FailClosedStateGuard(_make_state(rules, passthrough_ref=pt_ref, stopped_ref=stop_ref)),
            dns_resolver=ValidatedDnsResolver(_make_dns({"both.example": (("93.184.216.34",), ())})),
        )
        eg_client._dial_pinned_socket = _ws_dial
        try:
            ws = client.connect_websocket(project_id="p1", user_id="u1", url="ws://both.example/chat", watch_interval_s=1.0)
            pt_ref[0] = (PassthroughRule("pt-1", "both.example", (80,)),)
            stop_ref[0] = True
            with self.assertRaises(EgressGuardError):
                ws.recv_text(timeout=1.5)
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()

    def test_v4_wsproto_handshake_accepts_duplicate_sec_websocket_accept(self) -> None:
        orig_dial = eg_client._dial_pinned_socket

        def _dup_accept_dial(*args, **kwargs):
            c, s = socket.socketpair()
            c.settimeout(2.0)
            s.settimeout(2.0)

            def _srv() -> None:
                try:
                    raw = s.recv(4096).decode("latin-1")
                    acc = _ws_accept(raw)
                    s.sendall(
                        f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: bogus\r\nSec-WebSocket-Accept: {acc}\r\n\r\n".encode()
                    )
                    time.sleep(0.3)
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
        eg_client._dial_pinned_socket = _dup_accept_dial
        try:
            with self.assertRaises(EgressGuardError):
                ws = client.connect_websocket(project_id="p1", user_id="u1", url="ws://allowed.example/chat", watch_interval_s=0.5)
                ws.close()
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()

    def test_v5_wsproto_handshake_rejects_18kb_headers_below_64kb_limit(self) -> None:
        orig_dial = eg_client._dial_pinned_socket

        def _slow_18kb_dial(*args, **kwargs):
            c, s = socket.socketpair()
            c.settimeout(2.0)
            s.settimeout(2.0)

            def _srv() -> None:
                try:
                    raw = s.recv(4096).decode("latin-1")
                    acc = _ws_accept(raw)
                    s.sendall(
                        (
                            f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                            f"Connection: Upgrade\r\nSec-WebSocket-Accept: {acc}\r\nX-Pad: " + ("a" * 18000)
                        ).encode()
                    )
                    time.sleep(0.05)
                    s.sendall(b"\r\n\r\n")
                    time.sleep(0.3)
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
        eg_client._dial_pinned_socket = _slow_18kb_dial
        try:
            ws = client.connect_websocket(project_id="p1", user_id="u1", url="ws://allowed.example/chat", watch_interval_s=0.5)
            ws.close()
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()


if __name__ == "__main__":
    unittest.main()
