"""Phase 2 Task 1 tests for egress_guard upgrades:
1. lab_targets_net (172.30.14.0/24) removed from reserved ranges; egress_net (172.30.15.0/24) added;
   negative tests proving 172.30.14.x stays blocked without lab entry, scope, AND authorization.
2. /proc-based platform address discovery & merge (zero docker.sock).
3. passthrough_rules port-level precision on client preflight and live WebSocket watcher.
4. Opt-in encoded traversal dual-check (raw bytes sent only when unambiguous & allowed).
5. Safe bounded chunked upload framing validation, streaming decoder, and encoder.
6. Pluggable ConcurrencyHook atomic acquire/release & fail-closed behavior.
7. Policy-keyed HTTP/2 connection pooling & isolation across scope/authz/pin/project/GOAWAY/abort.
"""

from __future__ import annotations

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
    AuthorizationError,
    AuthorizationSnapshot,
    BlockedAddressError,
    BudgetReservation,
    ConcurrencyLease,
    DnsQueryResponse,
    EgressGuardClient,
    EgressGuardError,
    FailClosedStateGuard,
    HeaderIntegrityError,
    InvalidUrlError,
    LabTargetEntry,
    PassthroughRule,
    PlatformAddressConfig,
    ProjectPolicySnapshot,
    ScopeRule,
    ScopeViolationError,
    StateUnavailableError,
    ValidatedDnsResolver,
    canonicalize_url,
    compute_scope_hash,
    discover_local_platform_addresses,
    encode_chunked_stream,
    evaluate_ip,
    evaluate_scope,
    iter_decoded_chunked_body,
    merge_platform_config,
    parse_proc_net_fib_trie,
    parse_proc_net_if_inet6,
    parse_proc_net_ipv6_route,
    parse_proc_net_route,
    validate_lab_target_entry,
    validate_upload_framing,
)

NOW = datetime.now(timezone.utc)


class _MapDns:
    def __init__(self, mapping: dict[str, tuple[str, ...]], ttl: int = 60):
        self.mapping = mapping
        self.ttl = ttl

    def query(self, name: str, qtype: str) -> DnsQueryResponse:
        if qtype == "AAAA":
            return DnsQueryResponse(ttl_seconds=self.ttl)
        return DnsQueryResponse(addresses=self.mapping.get(name, ()), ttl_seconds=self.ttl)


class _MutableProvider:
    def __init__(
        self,
        *,
        rules: tuple[ScopeRule, ...],
        lab_targets: tuple[LabTargetEntry, ...] = (),
        authorizations: tuple[AuthorizationSnapshot, ...] | None = None,
        passthrough_rules: tuple[PassthroughRule, ...] = (),
        project_id: str = "p1",
    ) -> None:
        self.project_id = project_id
        self.rules = rules
        self.lab_targets = lab_targets
        self.passthrough_rules = passthrough_rules
        self.scope_hash = compute_scope_hash(rules, lab_targets)
        self.stopped = False
        if authorizations is None:
            self.authorizations = (
                AuthorizationSnapshot(
                    authorization_id="az-1",
                    project_id=project_id,
                    status="active",
                    approved_scope_hash=self.scope_hash,
                    effective_scope_hash=self.scope_hash,
                    start_at=NOW - timedelta(minutes=5),
                    expires_at=NOW + timedelta(hours=1),
                    allowed_modes=frozenset({"proxy", "repeater_manual"}),
                ),
            )
        else:
            self.authorizations = authorizations

    def is_stopped(self, project_id: str) -> bool:
        return self.stopped

    def get_policy_snapshot(self, project_id: str) -> ProjectPolicySnapshot:
        authz = tuple(
            AuthorizationSnapshot(
                authorization_id=a.authorization_id,
                project_id=project_id,
                status=a.status,
                approved_scope_hash=a.approved_scope_hash,
                effective_scope_hash=a.effective_scope_hash,
                start_at=a.start_at,
                expires_at=a.expires_at,
                allowed_modes=a.allowed_modes,
            )
            if self.project_id == "*"
            else a
            for a in self.authorizations
        )
        return ProjectPolicySnapshot(
            project_id=project_id,
            project_stopped=self.stopped,
            global_stopped=False,
            current_scope_version=1,
            current_scope_hash=self.scope_hash,
            scope_rules=self.rules,
            lab_targets=self.lab_targets,
            authorizations=authz,
            passthrough_rules=self.passthrough_rules,
        )

    def reserve_budget(self, project_id: str, user_id: str, host: str, port: int, byte_count: int) -> BudgetReservation:
        return BudgetReservation(allowed=True)


class LabTargetsNetAndReservedCidrsTests(unittest.TestCase):
    def test_lab_targets_net_removed_and_egress_net_reserved(self) -> None:
        cfg = PlatformAddressConfig()
        cidrs = {str(n) for n in cfg.reserved_cidrs}
        self.assertNotIn("172.30.14.0/24", cidrs)
        self.assertIn("172.30.15.0/24", cidrs)
        for core in ("172.30.10.0/24", "172.30.11.0/24", "172.30.12.0/24", "172.30.13.0/24"):
            self.assertIn(core, cidrs)

        # Admin can now register an exact container IP:port on 172.30.14.0/24.
        net, ports = validate_lab_target_entry(
            "172.30.14.10/32", [3000], expires_at=NOW + timedelta(days=7), now=NOW
        )
        self.assertEqual(str(net), "172.30.14.10/32")
        self.assertEqual(ports, frozenset({3000}))

        # egress_net (172.30.15.0/24) is hard-blocked even with Admin lab entry.
        with self.assertRaises(BlockedAddressError):
            validate_lab_target_entry("172.30.15.10/32", [443], expires_at=NOW + timedelta(days=7), now=NOW)
        with self.assertRaises(BlockedAddressError):
            evaluate_ip("172.30.15.10", 443, project_id="p1", now=NOW)

    def test_lab_target_on_172_30_14_blocked_without_all_three_gates(self) -> None:
        dns = ValidatedDnsResolver(_MapDns({"juice.lab.internal": ("172.30.14.10",)}))
        lab_ok = LabTargetEntry(
            entry_id="lt-1",
            project_id="p1",
            cidr=ipaddress.ip_network("172.30.14.10/32"),
            ports=frozenset({3000}),
            label="Juice Shop",
            expires_at=NOW + timedelta(days=1),
        )
        scope_ok = (ScopeRule("r1", "include", "juice.lab.internal", ports=(3000, 3001)),)

        # (a) Scope + authz present, NO LabTargetEntry -> BlockedAddressError.
        c_no_lab = EgressGuardClient(
            state_guard=FailClosedStateGuard(_MutableProvider(rules=scope_ok, lab_targets=())),
            dns_resolver=dns,
        )
        with self.assertRaises(BlockedAddressError):
            c_no_lab.request(project_id="p1", user_id="u1", method="GET", url="http://juice.lab.internal:3000/")

        # (b) LabTargetEntry + authz present, NO matching ScopeRule -> ScopeViolationError.
        c_no_scope = EgressGuardClient(
            state_guard=FailClosedStateGuard(_MutableProvider(rules=(), lab_targets=(lab_ok,))),
            dns_resolver=dns,
        )
        with self.assertRaises(ScopeViolationError):
            c_no_scope.request(project_id="p1", user_id="u1", method="GET", url="http://juice.lab.internal:3000/")

        # (c) LabTargetEntry + scope present, missing / expired / revoked / invalidated authz -> AuthorizationError.
        scope_hash = compute_scope_hash(scope_ok, (lab_ok,))
        for bad_authz in (
            (),
            (AuthorizationSnapshot("az-exp", "p1", "active", scope_hash, scope_hash, NOW - timedelta(hours=2), NOW - timedelta(seconds=1), frozenset({"repeater_manual"})),),
            (AuthorizationSnapshot("az-rev", "p1", "revoked", scope_hash, scope_hash, NOW - timedelta(hours=1), NOW + timedelta(hours=1), frozenset({"repeater_manual"})),),
            (AuthorizationSnapshot("az-inv", "p1", "invalidated_scope_change", scope_hash, scope_hash, NOW - timedelta(hours=1), NOW + timedelta(hours=1), frozenset({"repeater_manual"})),),
        ):
            with self.subTest(bad_authz=bad_authz):
                c_bad_az = EgressGuardClient(
                    state_guard=FailClosedStateGuard(
                        _MutableProvider(rules=scope_ok, lab_targets=(lab_ok,), authorizations=bad_authz)
                    ),
                    dns_resolver=dns,
                )
                with self.assertRaises(AuthorizationError):
                    c_bad_az.request(project_id="p1", user_id="u1", method="GET", url="http://juice.lab.internal:3000/")

        # (d) Wrong project, expired lab entry, and wrong port -> BlockedAddressError.
        lab_other_proj = LabTargetEntry("lt-2", "p-other", ipaddress.ip_network("172.30.14.10/32"), frozenset({3000}), "other", NOW + timedelta(days=1))
        lab_expired = LabTargetEntry("lt-3", "p1", ipaddress.ip_network("172.30.14.10/32"), frozenset({3000}), "exp", NOW - timedelta(seconds=1))
        for lt, url in (
            (lab_other_proj, "http://juice.lab.internal:3000/"),
            (lab_expired, "http://juice.lab.internal:3000/"),
            (lab_ok, "http://juice.lab.internal:3001/"),
        ):
            with self.subTest(lt=lt.entry_id, url=url):
                c_bad_lab = EgressGuardClient(
                    state_guard=FailClosedStateGuard(_MutableProvider(rules=scope_ok, lab_targets=(lt,))),
                    dns_resolver=dns,
                )
                with self.assertRaises(BlockedAddressError):
                    c_bad_lab.request(project_id="p1", user_id="u1", method="GET", url=url)

        # (e) mitmproxy's own lab_targets_net /32 IP merged into PlatformAddressConfig is hard-blocked.
        merged_cfg = merge_platform_config(peer_ips=("172.30.14.254",))
        with self.assertRaises(BlockedAddressError):
            validate_lab_target_entry(
                "172.30.14.254/32", [8888], expires_at=NOW + timedelta(days=1), now=NOW, platform_config=merged_cfg
            )
        with self.assertRaises(BlockedAddressError):
            evaluate_ip("172.30.14.254", 8888, project_id="p1", platform_config=merged_cfg, now=NOW)


class DiscoveryTests(unittest.TestCase):
    def test_proc_parsers_and_merge_platform_config(self) -> None:
        fib = """
Main:
  Local:
     |-- 127.0.0.1
        /32 host LOCAL
     |-- 172.31.88.12
        /32 host LOCAL
     |-- 10.200.5.7
        /32 host LOCAL
     |-- 224.0.0.1
        /32 host MULTICAST
"""
        route = (
            "Iface\tDestination\tGateway\tFlags\n"
            "eth0\t00000000\t01581FAC\t0003\n"  # 172.31.88.1 in little-endian hex
            "eth0\t00581FAC\t00000000\t0001\n"
        )
        inet6 = (
            "00000000000000000000000000000001 01 80 10 80 lo\n"
            "fe800000000000000000000000000002 02 40 20 80 eth0\n"
            "fd000000000000000000000000000042 02 40 00 80 eth0\n"
        )
        route6 = (
            "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fd000000000000000000000000000001\n"
        )
        self.assertEqual(parse_proc_net_fib_trie(fib), frozenset({"172.31.88.12", "10.200.5.7"}))
        self.assertEqual(parse_proc_net_route(route), frozenset({"172.31.88.1"}))
        self.assertEqual(parse_proc_net_if_inet6(inet6), frozenset({"fd00::42"}))
        self.assertEqual(parse_proc_net_ipv6_route(route6), frozenset({"fd00::1"}))

        merged = merge_platform_config(
            extra_cidrs=("172.31.90.0/24",),
            extra_hosts=("mitmproxy",),
            extra_ports=(8888, 8001),
            peer_ips=("172.31.88.1", "fd00::42", "127.0.0.1"),
        )
        self.assertIn("mitmproxy", merged.self_hosts)
        self.assertIn(8888, merged.reserved_ports)
        self.assertIn(8001, merged.reserved_ports)
        # 127.0.0.1 is NOT added as a blanket CIDR so loopback lab rules retain port checks.
        self.assertNotIn("127.0.0.1/32", {str(n) for n in merged.reserved_cidrs})
        for blocked_cidr in ("172.31.90.5/32", "172.31.88.1/32", "fd00::42/128"):
            with self.assertRaises(BlockedAddressError):
                validate_lab_target_entry(blocked_cidr, [9999], expires_at=NOW + timedelta(days=1), now=NOW, platform_config=merged)

        # Live /proc read must never fail.
        live = discover_local_platform_addresses()
        self.assertIsNotNone(live.all_ips)


class PassthroughPortPrecisionTests(unittest.TestCase):
    def test_passthrough_rule_matches_exact_port_only(self) -> None:
        orig_dial = eg_client._dial_pinned_socket

        def _fake_dial(*args, **kwargs):
            c, s = socket.socketpair()
            c.settimeout(2.0)
            s.settimeout(2.0)

            def _srv():
                try:
                    s.recv(4096)
                    s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                finally:
                    s.close()

            threading.Thread(target=_srv, daemon=True).start()
            return c

        rules = (ScopeRule("r1", "include", "both.example", ports=(80, 443)),)
        prov = _MutableProvider(
            rules=rules,
            passthrough_rules=(PassthroughRule("pt-443", "both.example", (443,)),),
        )
        client = EgressGuardClient(
            state_guard=FailClosedStateGuard(prov),
            dns_resolver=ValidatedDnsResolver(_MapDns({"both.example": ("93.184.216.34",)})),
        )
        eg_client._dial_pinned_socket = _fake_dial
        try:
            with self.assertRaises(ScopeViolationError):
                client.request(project_id="p1", user_id="u1", method="GET", url="https://both.example:443/")
            resp = client.request(project_id="p1", user_id="u1", method="GET", url="http://both.example:80/", keep_alive=False)
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.body, b"ok")
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()


class EncodedTraversalDualCheckTests(unittest.TestCase):
    def test_default_mode_still_denies_encoded_traversal(self) -> None:
        for u in (
            "http://allowed.example/api/items/%2e%2e/public",
            "http://allowed.example/api/items/../public",
        ):
            with self.subTest(url=u):
                with self.assertRaises(InvalidUrlError):
                    canonicalize_url(u)

    def test_opt_in_encoded_traversal_dual_check_and_wire_bytes(self) -> None:
        rules = (
            ScopeRule("inc", "include", "allowed.example", path_prefix="/api"),
            ScopeRule("exc", "exclude", "allowed.example", path_prefix="/api/admin"),
        )
        # Allowed unambiguous payload stays inside /api and never touches /api/admin.
        u = canonicalize_url("http://allowed.example/api/items/%2e%2e/public", allow_encoded_traversal=True)
        self.assertEqual(u.path, "/api/public")
        self.assertEqual(u.wire_path, "/api/items/%2e%2e/public")
        self.assertTrue(evaluate_scope(u, rules).allowed)

        # Single-dot segment inside /api/items scope.
        item_rules = (ScopeRule("inc", "include", "allowed.example", path_prefix="/api/items"),)
        u_dot = canonicalize_url("http://allowed.example/api/items/%2e/detail", allow_encoded_traversal=True)
        self.assertEqual(u_dot.path, "/api/items/detail")
        self.assertEqual(u_dot.wire_path, "/api/items/%2e/detail")
        self.assertTrue(evaluate_scope(u_dot, item_rules).allowed)

        # Scope violations (final, raw prefix, intermediate touch, or leaving include prefix).
        for bad_scope_url in (
            "http://allowed.example/api/items/%2e%2e/admin",
            "http://allowed.example/api/admin/%2e%2e/public",
            "http://allowed.example/api/items/%2e%2e/admin/%2e%2e/public",
            "http://allowed.example/api/%2e%2e/outside",
            "http://allowed.example/api/items/%2e%2e/%2e%2e/etc/passwd",
        ):
            with self.subTest(scope_denied=bad_scope_url):
                parsed = canonicalize_url(bad_scope_url, allow_encoded_traversal=True)
                with self.assertRaises(ScopeViolationError):
                    evaluate_scope(parsed, rules)

        # Ambiguous / forbidden encodings always rejected.
        for bad_enc_url in (
            "http://allowed.example/api/items/%2e%2e/%2e%2e/%2e%2e/etc/passwd",
            "http://allowed.example/api/%252e%252e/public",
            "http://allowed.example/api/%2e%2e%2fadmin",
            "http://allowed.example/api/%2e%2e%5cadmin",
            "http://allowed.example/api/items/.%2e/public",
            "http://allowed.example/api/items/%2e./public",
            "http://allowed.example/api/items/..;/admin",
            "http://allowed.example/api/items/%2e%2e/%c0%af",
        ):
            with self.subTest(enc_denied=bad_enc_url):
                with self.assertRaises(InvalidUrlError):
                    canonicalize_url(bad_enc_url, allow_encoded_traversal=True)

        # Confirm exact raw bytes are transmitted over the wire when allowed.
        seen_line: list[bytes] = []
        orig_dial = eg_client._dial_pinned_socket

        def _fake_dial(*args, **kwargs):
            c, s = socket.socketpair()
            c.settimeout(2.0)
            s.settimeout(2.0)

            def _srv():
                try:
                    raw = s.recv(4096)
                    seen_line.append(raw.split(b"\r\n", 1)[0])
                    s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                finally:
                    s.close()

            threading.Thread(target=_srv, daemon=True).start()
            return c

        client = EgressGuardClient(
            state_guard=FailClosedStateGuard(_MutableProvider(rules=rules)),
            dns_resolver=ValidatedDnsResolver(_MapDns({"allowed.example": ("93.184.216.34",)})),
        )
        eg_client._dial_pinned_socket = _fake_dial
        try:
            resp = client.request(
                project_id="p1",
                user_id="u1",
                method="GET",
                url="http://allowed.example/api/items/%2e%2e/public",
                keep_alive=False,
                allow_encoded_traversal=True,
            )
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(seen_line, [b"GET /api/items/%2e%2e/public HTTP/1.1"])
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()


class ChunkedUploadTests(unittest.TestCase):
    def test_validate_upload_framing(self) -> None:
        self.assertEqual(validate_upload_framing([("Host", "a.example")]), ("none", 0))
        self.assertEqual(validate_upload_framing([("Transfer-Encoding", "chunked")]), ("chunked", None))
        self.assertEqual(validate_upload_framing([("Content-Length", "42")]), ("content_length", 42))

        for bad_hdrs in (
            [("Content-Length", "4"), ("Transfer-Encoding", "chunked")],
            [("Content-Length", "4"), ("Content-Length", "5")],
            [("Content-Length", "-1")],
            [("Transfer-Encoding", "gzip")],
            [("Transfer-Encoding", "chunked"), ("Transfer-Encoding", "chunked")],
            [("Transfer-Encoding", "chunked, identity")],
            [("X-Test", "val\r\nInjected: 1")],
        ):
            with self.subTest(bad_hdrs=bad_hdrs):
                with self.assertRaises(HeaderIntegrityError):
                    validate_upload_framing(bad_hdrs)

        with self.assertRaises(EgressGuardError) as ctx:
            validate_upload_framing([("Content-Length", "1024")], max_bytes=100)
        self.assertEqual(ctx.exception.http_status, 413)

    def test_streaming_decode_and_encode_rejects_smuggling_and_overflow(self) -> None:
        original = [b"hello-", b"chunked-", b"world!"]
        wire = b"".join(encode_chunked_stream(original, max_bytes=100))
        # Feed 1 byte at a time to stress streaming boundary state machine.
        decoded = b"".join(iter_decoded_chunked_body([bytes([b]) for b in wire], max_bytes=100))
        self.assertEqual(decoded, b"".join(original))

        with self.assertRaises(EgressGuardError) as ctx:
            list(encode_chunked_stream([b"a" * 60, b"b" * 50], max_bytes=100))
        self.assertEqual(ctx.exception.http_status, 413)

        for bad_wire in (
            b"5;ext=1\r\nhello\r\n0\r\n\r\n",  # chunk extension
            b" 5\r\nhello\r\n0\r\n\r\n",  # leading space
            b"-5\r\nhello\r\n0\r\n\r\n",  # negative
            b"5\nhello\r\n0\r\n\r\n",  # bare LF
            b"5\r\nhelloXX0\r\n\r\n",  # missing CRLF
            b"0\r\nX-Trailer: 1\r\n\r\n",  # trailer smuggling
            b"5\r\nhello\r\n",  # incomplete stream
            b"0\r\n\r\nGET /smuggled HTTP/1.1\r\n\r\n",  # trailing bytes
            b"A" * 70 + b"\r\n",  # oversize chunk line
        ):
            with self.subTest(bad_wire=bad_wire):
                with self.assertRaises(HeaderIntegrityError):
                    list(iter_decoded_chunked_body([bad_wire], max_bytes=100))

        with self.assertRaises(EgressGuardError) as ctx2:
            list(iter_decoded_chunked_body([b"a\r\n0123456789\r\n0\r\n\r\n"], max_bytes=5))
        self.assertEqual(ctx2.exception.http_status, 413)


class ConcurrencyHookAndH2PoolTests(unittest.TestCase):
    def test_concurrency_hook_acquire_release_and_fail_closed(self) -> None:
        events: list[tuple[str, str]] = []

        class _RecordingHook:
            def __init__(self, mode: str = "ok") -> None:
                self.mode = mode

            def acquire_slot(self, *, project_id: str, user_id: str, target_hp: tuple[str, int], kind: str) -> ConcurrencyLease:
                events.append(("acquire", kind))
                if self.mode == "deny":
                    raise EgressGuardError("CONCURRENCY_LIMIT_EXCEEDED", "full", http_status=429)
                if self.mode == "boom":
                    raise RuntimeError("redis down")
                return ConcurrencyLease(lease_id="l1", project_id=project_id, target_hp=target_hp, kind=kind)

            def release_slot(self, lease: ConcurrencyLease) -> None:
                events.append(("release", lease.kind))

        orig_dial = eg_client._dial_pinned_socket

        def _ok_dial(*args, **kwargs):
            c, s = socket.socketpair()
            c.settimeout(2.0)
            s.settimeout(2.0)
            threading.Thread(target=lambda: (s.recv(4096), s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"), s.close()), daemon=True).start()
            return c

        rules = (ScopeRule("r1", "include", "allowed.example", ports=(80,)),)
        dns = ValidatedDnsResolver(_MapDns({"allowed.example": ("93.184.216.34",)}))
        eg_client._dial_pinned_socket = _ok_dial
        try:
            c_ok = EgressGuardClient(state_guard=FailClosedStateGuard(_MutableProvider(rules=rules)), dns_resolver=dns, concurrency_hook=_RecordingHook("ok"))
            c_ok.request(project_id="p1", user_id="u1", method="GET", url="http://allowed.example/", keep_alive=False)
            self.assertEqual(events, [("acquire", "http"), ("release", "http")])

            c_deny = EgressGuardClient(state_guard=FailClosedStateGuard(_MutableProvider(rules=rules)), dns_resolver=dns, concurrency_hook=_RecordingHook("deny"))
            with self.assertRaises(EgressGuardError) as ctx:
                c_deny.request(project_id="p1", user_id="u1", method="GET", url="http://allowed.example/")
            self.assertEqual(ctx.exception.http_status, 429)

            c_boom = EgressGuardClient(state_guard=FailClosedStateGuard(_MutableProvider(rules=rules)), dns_resolver=dns, concurrency_hook=_RecordingHook("boom"))
            with self.assertRaises(StateUnavailableError):
                c_boom.request(project_id="p1", user_id="u1", method="GET", url="http://allowed.example/")
        finally:
            eg_client._dial_pinned_socket = orig_dial

    def test_h2_policy_keyed_pooling_and_invalidation(self) -> None:
        dials = [0]
        send_goaway_on_stream = [None]
        orig_dial = eg_client._dial_pinned_socket

        def _h2_dial(*args, **kwargs):
            dials[0] += 1
            c, s = socket.socketpair()
            c.settimeout(2.0)
            s.settimeout(2.0)

            def _srv():
                try:
                    sc = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False, header_encoding="latin-1"))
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
                        for ev in evs:
                            if isinstance(ev, h2.events.StreamEnded):
                                sid = ev.stream_id
                                body = f"sid={sid}".encode("ascii")
                                sc.send_headers(sid, [(":status", "200"), ("content-length", str(len(body)))], end_stream=False)
                                sc.send_data(sid, body, end_stream=True)
                                if send_goaway_on_stream[0] == sid:
                                    sc.close_connection(error_code=0, last_stream_id=sid)
                                s.sendall(sc.data_to_send())
                except OSError:
                    pass
                finally:
                    s.close()

            threading.Thread(target=_srv, daemon=True).start()
            return c

        rules = (ScopeRule("r1", "include", "allowed.example", ports=(80,)),)
        prov = _MutableProvider(rules=rules, project_id="*")
        client = EgressGuardClient(
            state_guard=FailClosedStateGuard(prov),
            dns_resolver=ValidatedDnsResolver(_MapDns({"allowed.example": ("93.184.216.34",)}, ttl=60)),
        )
        eg_client._dial_pinned_socket = _h2_dial
        try:
            r1 = client.request(project_id="p1", user_id="u1", method="GET", url="http://allowed.example/1", protocol="h2", keep_alive=True)
            r2 = client.request(project_id="p1", user_id="u1", method="GET", url="http://allowed.example/2", protocol="h2", keep_alive=True)
            self.assertFalse(r1.reused_connection)
            self.assertTrue(r2.reused_connection)
            self.assertEqual(r1.body, b"sid=1")
            self.assertEqual(r2.body, b"sid=3")
            self.assertEqual(dials[0], 1)

            # Different project never reuses p1's pooled H2 socket.
            r_p2 = client.request(project_id="p2", user_id="u1", method="GET", url="http://allowed.example/p2", protocol="h2", keep_alive=True)
            self.assertFalse(r_p2.reused_connection)
            self.assertEqual(dials[0], 2)

            # Scope hash change invalidates p1's pooled H2 connection immediately.
            new_rules = (ScopeRule("r1", "include", "allowed.example", ports=(80,), path_prefix="/"),)
            prov.scope_hash = "f" * 64
            prov.authorizations = (
                AuthorizationSnapshot("az-1", "p1", "active", prov.scope_hash, prov.scope_hash, NOW - timedelta(minutes=5), NOW + timedelta(hours=1), frozenset({"repeater_manual"})),
            )
            r3 = client.request(project_id="p1", user_id="u1", method="GET", url="http://allowed.example/3", protocol="h2", keep_alive=True)
            self.assertFalse(r3.reused_connection)
            self.assertEqual(dials[0], 3)

            # Server GOAWAY forces clean non-reuse on subsequent request.
            send_goaway_on_stream[0] = 3
            r4 = client.request(project_id="p1", user_id="u1", method="GET", url="http://allowed.example/4", protocol="h2", keep_alive=True)
            self.assertTrue(r4.reused_connection)
            r5 = client.request(project_id="p1", user_id="u1", method="GET", url="http://allowed.example/5", protocol="h2", keep_alive=True)
            self.assertFalse(r5.reused_connection)
            self.assertEqual(dials[0], 4)

            # abort_project() drops p1's pooled H2 socket.
            closed = client.abort_project("p1")
            self.assertGreaterEqual(closed, 1)
            r6 = client.request(project_id="p1", user_id="u1", method="GET", url="http://allowed.example/6", protocol="h2", keep_alive=True)
            self.assertFalse(r6.reused_connection)
            self.assertEqual(dials[0], 5)
            del new_rules
        finally:
            eg_client._dial_pinned_socket = orig_dial
            client.close()


if __name__ == "__main__":
    unittest.main()
