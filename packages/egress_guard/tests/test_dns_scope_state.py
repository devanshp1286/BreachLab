"""Table-driven and fuzz tests for dns_resolver, scope_eval, and state_provider."""

from __future__ import annotations

import random
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone

from egress_guard import (
    AuthorizationError,
    AuthorizationSnapshot,
    BlockedAddressError,
    BudgetExceededError,
    BudgetReservation,
    DnsQueryResponse,
    DnsResolutionError,
    FailClosedStateGuard,
    KillSwitchActiveError,
    ProjectPolicySnapshot,
    ScopeRule,
    ScopeViolationError,
    StateUnavailableError,
    ValidatedDnsResolver,
    canonicalize_url,
    compile_scope_rule,
    compute_scope_hash,
    evaluate_scope,
)


class _FakeDnsBackend:
    def __init__(self, table: dict[tuple[str, str], DnsQueryResponse], *, delay: float = 0.0, fail: bool = False) -> None:
        self.table = table
        self.delay = delay
        self.fail = fail
        self.calls: list[tuple[str, str]] = []

    def query(self, name: str, qtype: str) -> DnsQueryResponse:
        self.calls.append((name, qtype))
        if self.delay:
            time.sleep(self.delay)
        if self.fail:
            raise RuntimeError("resolver boom")
        return self.table.get((name, qtype), DnsQueryResponse())


class _FakeStateProvider:
    def __init__(self, *, stopped=False, snapshot=None, budget=None, raise_exc=False) -> None:
        self._stopped = stopped
        self._snapshot = snapshot
        self._budget = budget
        self._raise = raise_exc

    def is_stopped(self, project_id: str) -> bool:
        if self._raise:
            raise RuntimeError("redis down")
        return self._stopped

    def get_policy_snapshot(self, project_id: str) -> ProjectPolicySnapshot:
        if self._raise:
            raise RuntimeError("db down")
        return self._snapshot  # type: ignore[return-value]

    def reserve_budget(self, project_id: str, user_id: str, host: str, port: int, byte_count: int) -> BudgetReservation:
        if self._raise:
            raise RuntimeError("redis down")
        return self._budget  # type: ignore[return-value]


class DnsResolverTests(unittest.TestCase):
    def test_mixed_safe_and_blocked_answers_denied(self) -> None:
        cases = [
            # Safe IPv4 + loopback IPv4 in A
            {
                ("mix.example.com", "A"): DnsQueryResponse(addresses=("93.184.216.34", "127.0.0.1"), ttl_seconds=30),
                ("mix.example.com", "AAAA"): DnsQueryResponse(ttl_seconds=30),
            },
            # Safe IPv4 + metadata IPv4 in A
            {
                ("mix.example.com", "A"): DnsQueryResponse(addresses=("93.184.216.34", "169.254.169.254"), ttl_seconds=30),
                ("mix.example.com", "AAAA"): DnsQueryResponse(ttl_seconds=30),
            },
            # Safe IPv4 + IPv4-mapped metadata in AAAA
            {
                ("mix.example.com", "A"): DnsQueryResponse(addresses=("93.184.216.34",), ttl_seconds=30),
                ("mix.example.com", "AAAA"): DnsQueryResponse(addresses=("::ffff:169.254.169.254",), ttl_seconds=30),
            },
            # Safe IPv4 + private IPv6 ULA in AAAA
            {
                ("mix.example.com", "A"): DnsQueryResponse(addresses=("93.184.216.34",), ttl_seconds=30),
                ("mix.example.com", "AAAA"): DnsQueryResponse(addresses=("fd00:ec2::254",), ttl_seconds=30),
            },
            # Safe IPv4 + obfuscated IP string returned by malicious resolver
            {
                ("mix.example.com", "A"): DnsQueryResponse(addresses=("93.184.216.34", "0177.0.0.1"), ttl_seconds=30),
                ("mix.example.com", "AAAA"): DnsQueryResponse(ttl_seconds=30),
            },
        ]
        for idx, table in enumerate(cases):
            with self.subTest(case=idx):
                resolver = ValidatedDnsResolver(_FakeDnsBackend(table))
                with self.assertRaises(BlockedAddressError):
                    resolver.resolve_and_validate("mix.example.com", 443, project_id="p1")

    def test_cname_loops_depth_limit_and_metadata_cname_blocked(self) -> None:
        # Self loop
        r_self = ValidatedDnsResolver(
            _FakeDnsBackend({("loop.example.com", "A"): DnsQueryResponse(cnames=("loop.example.com",), ttl_seconds=30)})
        )
        with self.assertRaises(DnsResolutionError) as ctx:
            r_self.resolve_and_validate("loop.example.com", 443, project_id="p1")
        self.assertEqual(ctx.exception.error_code, "EGRESS_CNAME_LOOP_BLOCKED")

        # 2-node cycle a -> b -> a
        r_cyc = ValidatedDnsResolver(
            _FakeDnsBackend(
                {
                    ("a.example.com", "A"): DnsQueryResponse(cnames=("b.example.com.",), ttl_seconds=30),
                    ("b.example.com", "A"): DnsQueryResponse(cnames=("a.example.com",), ttl_seconds=30),
                }
            )
        )
        with self.assertRaises(DnsResolutionError) as ctx2:
            r_cyc.resolve_and_validate("a.example.com", 443, project_id="p1")
        self.assertEqual(ctx2.exception.error_code, "EGRESS_CNAME_LOOP_BLOCKED")

        # Chain exceeding max depth 5
        deep_table = {
            (f"h{i}.example.com", "A"): DnsQueryResponse(cnames=(f"h{i+1}.example.com",), ttl_seconds=30)
            for i in range(7)
        }
        deep_table[("h7.example.com", "A")] = DnsQueryResponse(addresses=("93.184.216.34",), ttl_seconds=30)
        r_deep = ValidatedDnsResolver(_FakeDnsBackend(deep_table), max_cname_depth=5)
        with self.assertRaises(DnsResolutionError) as ctx3:
            r_deep.resolve_and_validate("h0.example.com", 443, project_id="p1")
        self.assertEqual(ctx3.exception.error_code, "EGRESS_CNAME_DEPTH_EXCEEDED")

        # CNAME pointing to metadata hostname
        r_meta = ValidatedDnsResolver(
            _FakeDnsBackend({("ok.example.com", "A"): DnsQueryResponse(cnames=("metadata.google.internal.",), ttl_seconds=30)})
        )
        with self.assertRaises(BlockedAddressError) as ctx4:
            r_meta.resolve_and_validate("ok.example.com", 80, project_id="p1")
        self.assertEqual(ctx4.exception.error_code, "EGRESS_METADATA_BLOCKED")

        # Conflicting multiple CNAMEs
        r_multi = ValidatedDnsResolver(
            _FakeDnsBackend(
                {
                    ("ok.example.com", "A"): DnsQueryResponse(cnames=("a.example.com",), ttl_seconds=30),
                    ("ok.example.com", "AAAA"): DnsQueryResponse(cnames=("b.example.com",), ttl_seconds=30),
                }
            )
        )
        with self.assertRaises(DnsResolutionError):
            r_multi.resolve_and_validate("ok.example.com", 443, project_id="p1")

    def test_resolver_timeout_error_empty_and_rebinding(self) -> None:
        # Timeout returns promptly with 504 DNS_TIMEOUT.
        t0 = time.monotonic()
        r_to = ValidatedDnsResolver(_FakeDnsBackend({}, delay=2.0), timeout_seconds=0.15)
        with self.assertRaises(DnsResolutionError) as ctx_to:
            r_to.resolve_and_validate("slow.example.com", 443, project_id="p1")
        self.assertEqual(ctx_to.exception.error_code, "DNS_TIMEOUT")
        self.assertEqual(ctx_to.exception.http_status, 504)
        self.assertLess(time.monotonic() - t0, 1.0)

        # Resolver error fails closed (503).
        r_err = ValidatedDnsResolver(_FakeDnsBackend({}, fail=True))
        with self.assertRaises(DnsResolutionError) as ctx_err:
            r_err.resolve_and_validate("err.example.com", 443, project_id="p1")
        self.assertEqual(ctx_err.exception.http_status, 503)

        # Empty answer fails closed.
        r_empty = ValidatedDnsResolver(_FakeDnsBackend({}))
        with self.assertRaises(DnsResolutionError):
            r_empty.resolve_and_validate("empty.example.com", 443, project_id="p1")

        # TTL clamped to <= 60 s and DNS rebinding detected & evicted on re-resolve.
        clock = [100.0]
        backend = _FakeDnsBackend(
            {("rebind.example.com", "A"): DnsQueryResponse(addresses=("93.184.216.34",), ttl_seconds=300)}
        )
        resolver = ValidatedDnsResolver(backend, monotonic_fn=lambda: clock[0])
        res1 = resolver.resolve_and_validate("rebind.example.com", 443, project_id="p1")
        self.assertEqual(res1.ttl_seconds, 60)
        self.assertEqual(res1.primary_ip, "93.184.216.34")

        # While pinned, backend flip to 127.0.0.1 does not cause TOCTOU.
        backend.table[("rebind.example.com", "A")] = DnsQueryResponse(addresses=("127.0.0.1",), ttl_seconds=5)
        clock[0] = 150.0
        res2 = resolver.resolve_and_validate("rebind.example.com", 443, project_id="p1")
        self.assertEqual(res2.primary_ip, "93.184.216.34")

        # After 60 s clamped TTL expiry, re-resolve detects rebind and blocks!
        clock[0] = 161.0
        with self.assertRaises(DnsResolutionError) as ctx_rb:
            resolver.resolve_and_validate("rebind.example.com", 443, project_id="p1")
        self.assertEqual(ctx_rb.exception.error_code, "EGRESS_DNS_REBIND_BLOCKED")
        self.assertIsNone(resolver.cache.get_fresh("p1", "rebind.example.com", 443, now_mono=161.0))


class ScopeEvalTests(unittest.TestCase):
    def test_lookalike_domains_and_excludes_override_includes(self) -> None:
        rules = [
            ScopeRule("inc-exact", "include", "allowed.example.com", scheme="https", ports=(443,), path_prefix="/"),
            ScopeRule("inc-wild", "include", "*.corp.example.com", scheme="https", ports=(443,), path_prefix="/api"),
            ScopeRule("exc-admin", "exclude", "allowed.example.com", path_prefix="/admin"),
            ScopeRule("exc-sub", "exclude", "secret.corp.example.com"),
            ScopeRule("exc-ip", "exclude", "203.0.113.5"),
        ]
        # Allowed exact & subdomain & trailing dot normalization
        self.assertTrue(evaluate_scope(canonicalize_url("https://allowed.example.com/public"), rules).allowed)
        self.assertTrue(evaluate_scope(canonicalize_url("https://allowed.example.com./public"), rules).allowed)
        self.assertTrue(evaluate_scope(canonicalize_url("https://app.corp.example.com/api/v1"), rules).allowed)
        self.assertTrue(evaluate_scope(canonicalize_url("https://app.corp.example.com/api"), rules).allowed)

        # Denied lookalikes, wrong path boundary, wrong port/scheme, and excludes overriding includes!
        denied = [
            ("https://allowed.example.com.evil.com/", ()),
            ("https://notallowed.example.com/", ()),
            ("https://evil-allowed.example.com/", ()),
            ("https://corp.example.com/api", ()),  # bare apex does NOT match *.corp.example.com
            ("https://corp.example.com.evil.com/api", ()),
            ("https://app.corp.example.com/apiv2", ()),  # segment-boundary check!
            ("https://allowed.example.com/admin", ()),
            ("https://allowed.example.com/admin/users", ()),
            ("https://allowed.example.com./admin/users", ()),
            ("https://secret.corp.example.com/api/v1", ()),  # exclude overrides wildcard include
            ("http://allowed.example.com/public", ()),  # wrong scheme
            ("https://allowed.example.com:8443/public", ()),  # wrong port
            ("https://allowed.example.com/public", ("203.0.113.5",)),  # IP exclude overrides host include
        ]
        for raw, ips in denied:
            with self.subTest(raw=raw, ips=ips):
                with self.assertRaises(ScopeViolationError):
                    evaluate_scope(canonicalize_url(raw), rules, resolved_ips=ips)

        # Empty rules deny fail-closed.
        with self.assertRaises(ScopeViolationError):
            evaluate_scope(canonicalize_url("https://allowed.example.com/"), [])

    def test_ambiguous_scope_rules_rejected_and_hash_deterministic(self) -> None:
        bad_rules = [
            ScopeRule("b1", "include", "*"),
            ScopeRule("b2", "include", "*.*"),
            ScopeRule("b3", "include", "*.com"),
            ScopeRule("b4", "include", "*example.com"),
            ScopeRule("b5", "include", "a.*.example.com"),
            ScopeRule("b6", "include", "0.0.0.0/0"),
            ScopeRule("b7", "include", "::/0"),
            ScopeRule("b8", "include", "allowed.example.com", path_prefix="/../admin"),
            ScopeRule("b9", "include", "allowed.example.com", scheme="gopher"),
            ScopeRule("b10", "include", "\u0430llowed.example.com"),
        ]
        for r in bad_rules:
            with self.subTest(rule_id=r.rule_id, pattern=r.host_pattern):
                with self.assertRaises(ScopeViolationError):
                    compile_scope_rule(r)

        r1 = ScopeRule("1", "include", "a.example.com", ports=(443, 80))
        r2 = ScopeRule("2", "exclude", "b.example.com")
        self.assertEqual(compute_scope_hash([r1, r2]), compute_scope_hash([r2, r1]))

    def test_fuzz_lookalike_suffixes_always_denied(self) -> None:
        rng = random.Random(20261230)
        rules = [ScopeRule("inc", "include", "target.example.com", ports=(443,))]
        prefixes = ["evil-", "sub", "not", "x", "api-"]
        suffixes = [".evil.com", "-evil.com", ".attacker.local", "x.com", ".target.example.com"]
        for _ in range(200):
            host = f"{rng.choice(prefixes)}target.example.com{rng.choice(suffixes)}"
            url = canonicalize_url(f"https://{host}/")
            with self.assertRaises(ScopeViolationError):
                evaluate_scope(url, rules)


class StateProviderFailClosedTests(unittest.TestCase):
    def test_default_and_failing_providers_always_deny(self) -> None:
        guard_default = FailClosedStateGuard()
        with self.assertRaises(KillSwitchActiveError):
            guard_default.assert_not_stopped("p1")
        with self.assertRaises(StateUnavailableError):
            guard_default.load_snapshot("p1")
        with self.assertRaises(StateUnavailableError):
            guard_default.reserve_budget("p1", "u1", "a.example.com", 443, 100)

        guard_err = FailClosedStateGuard(_FakeStateProvider(raise_exc=True))
        with self.assertRaises(StateUnavailableError):
            guard_err.assert_not_stopped("p1")
        with self.assertRaises(StateUnavailableError):
            guard_err.load_snapshot("p1")
        with self.assertRaises(StateUnavailableError):
            guard_err.reserve_budget("p1", "u1", "a.example.com", 443, 100)

        # Malformed None snapshot / wrong project_id / non-bool stopped -> 503
        with self.assertRaises(StateUnavailableError):
            FailClosedStateGuard(_FakeStateProvider(snapshot=None)).load_snapshot("p1")
        with self.assertRaises(StateUnavailableError):
            FailClosedStateGuard(_FakeStateProvider(stopped="no")).assert_not_stopped("p1")  # type: ignore[arg-type]

        now = datetime.now(timezone.utc)
        snap = ProjectPolicySnapshot(
            project_id="p1",
            project_stopped=False,
            global_stopped=False,
            current_scope_version=1,
            current_scope_hash="a" * 64,
            scope_rules=(),
            lab_targets=(),
            authorizations=(
                AuthorizationSnapshot(
                    authorization_id="az1",
                    project_id="p1",
                    status="active",
                    approved_scope_hash="a" * 64,
                    effective_scope_hash="a" * 64,
                    start_at=now - timedelta(hours=1),
                    expires_at=now + timedelta(hours=1),
                    allowed_modes=frozenset({"proxy"}),
                ),
            ),
        )
        ok_guard = FailClosedStateGuard(_FakeStateProvider(stopped=False, snapshot=snap, budget=BudgetReservation(allowed=True)))
        ok_guard.assert_not_stopped("p1")
        loaded = ok_guard.load_snapshot("p1")
        self.assertEqual(ok_guard.assert_authorized(loaded, mode="proxy", now_utc=now).authorization_id, "az1")
        with self.assertRaises(AuthorizationError) as ctx_mode:
            ok_guard.assert_authorized(loaded, mode="repeater_manual", now_utc=now)
        self.assertEqual(ctx_mode.exception.error_code, "AUTHZ_MODE_DENIED")
        with self.assertRaises(AuthorizationError) as ctx_exp:
            ok_guard.assert_authorized(loaded, mode="proxy", now_utc=now + timedelta(hours=2))
        self.assertEqual(ctx_exp.exception.error_code, "AUTHZ_EXPIRED")

        # Scope hash mismatch denied.
        snap_mismatch = ProjectPolicySnapshot(
            project_id="p1",
            project_stopped=False,
            global_stopped=False,
            current_scope_version=2,
            current_scope_hash="b" * 64,
            scope_rules=(),
            lab_targets=(),
            authorizations=snap.authorizations,
        )
        with self.assertRaises(AuthorizationError) as ctx_mm:
            ok_guard.assert_authorized(snap_mismatch, mode="proxy", now_utc=now)
        self.assertEqual(ctx_mm.exception.error_code, "AUTHZ_SCOPE_MISMATCH")

        # Exhausted budget -> 429 BudgetExceededError.
        b_guard = FailClosedStateGuard(_FakeStateProvider(budget=BudgetReservation(allowed=False, scope="per_target", retry_after_seconds=5)))
        with self.assertRaises(BudgetExceededError) as ctx_b:
            b_guard.reserve_budget("p1", "u1", "a.example.com", 443, 100)
        self.assertEqual(ctx_b.exception.retry_after_seconds, 5)


if __name__ == "__main__":
    unittest.main()
