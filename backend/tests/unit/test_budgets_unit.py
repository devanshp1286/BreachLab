"""Unit tests for Phase 2 Task 3 budget defaults, key safety, and validation."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app.schemas.errors import AppError  # noqa: E402
from app.services.budgets import (  # noqa: E402
    DEFAULT_GLOBAL_LIMITS,
    DEFAULT_PROJECT_LIMITS,
    DEFAULT_TARGET_MAX_HTTP_CONN,
    DEFAULT_TARGET_MAX_WS_CONN,
    DEFAULT_TARGET_RPM,
    DEFAULT_TARGET_RPS,
    DEFAULT_USER_MAX_EXPORT_JOBS,
    DEFAULT_USER_MAX_REPEATER_CONN,
    DEFAULT_USER_RPM,
    DEFAULT_USER_RPS,
    DEFAULT_WS_CONN_FRAME_RPS,
    DEFAULT_WS_PROJECT_FRAME_RPS,
    DEFAULT_GLOBAL_MAX_WORKER_JOBS,
    BudgetLimits,
    RedisConcurrencyHook,
    _target_tag,
    _validate_limits,
    _validate_safe_id,
)
from egress_guard.state_provider import ConcurrencyLease  # noqa: E402


class BudgetsUnitTests(unittest.TestCase):
    def test_spec_section_8_defaults_exact(self) -> None:
        self.assertEqual(DEFAULT_GLOBAL_LIMITS.rps, 200)
        self.assertEqual(DEFAULT_GLOBAL_LIMITS.rpm, 6000)
        self.assertEqual(DEFAULT_GLOBAL_LIMITS.rpd, 500_000)
        self.assertEqual(DEFAULT_GLOBAL_LIMITS.bytes_per_day, 50 * 1024**3)
        self.assertEqual(DEFAULT_GLOBAL_LIMITS.max_http_conn, 200)
        self.assertEqual(DEFAULT_GLOBAL_LIMITS.max_ws_conn, 50)

        self.assertEqual(DEFAULT_PROJECT_LIMITS.rps, 50)
        self.assertEqual(DEFAULT_PROJECT_LIMITS.rpm, 1500)
        self.assertEqual(DEFAULT_PROJECT_LIMITS.rpd, 100_000)
        self.assertEqual(DEFAULT_PROJECT_LIMITS.bytes_per_day, 10 * 1024**3)
        self.assertEqual(DEFAULT_PROJECT_LIMITS.max_http_conn, 50)
        self.assertEqual(DEFAULT_PROJECT_LIMITS.max_ws_conn, 20)

        self.assertEqual(DEFAULT_USER_RPS, 20)
        self.assertEqual(DEFAULT_USER_RPM, 600)
        self.assertEqual(DEFAULT_TARGET_RPS, 10)
        self.assertEqual(DEFAULT_TARGET_RPM, 600)
        self.assertEqual(DEFAULT_TARGET_MAX_HTTP_CONN, 10)
        self.assertEqual(DEFAULT_TARGET_MAX_WS_CONN, 5)
        self.assertEqual(DEFAULT_WS_CONN_FRAME_RPS, 30)
        self.assertEqual(DEFAULT_WS_PROJECT_FRAME_RPS, 100)
        self.assertEqual(DEFAULT_USER_MAX_REPEATER_CONN, 5)
        self.assertEqual(DEFAULT_USER_MAX_EXPORT_JOBS, 2)
        self.assertEqual(DEFAULT_GLOBAL_MAX_WORKER_JOBS, 10)

    def test_key_safety_and_target_tag_normalization(self) -> None:
        self.assertEqual(_target_tag("Example.COM.", 443), _target_tag("example.com", 443))
        self.assertNotEqual(_target_tag("example.com", 443), _target_tag("example.com", 8443))
        tag_v6 = _target_tag("::1", 8080)
        self.assertEqual(len(tag_v6), 16)
        self.assertNotIn(":", tag_v6)
        for bad in ("abc:def", "abc*", "a?b", "a b", "a\nb", "", "a/b"):
            with self.assertRaises(ValueError):
                _validate_safe_id("project_id", bad)

    def test_validate_limits_monotonicity_and_ceiling(self) -> None:
        _validate_limits(DEFAULT_PROJECT_LIMITS, ceiling=DEFAULT_GLOBAL_LIMITS, scope_label="project")
        bad_cases = [
            BudgetLimits(100, 50, 1000, 1024, 5, 5),  # rpm < rps
            BudgetLimits(10, 500, 100, 1024, 5, 5),  # rpd < rpm
            BudgetLimits(0, 10, 100, 1024, 5, 5),  # < 1
            BudgetLimits(201, 6000, 500000, 1024, 5, 5),  # > global rps
            BudgetLimits(10, 100, 1000, 1024, 201, 5),  # > global max_http_conn
        ]
        for cand in bad_cases:
            with self.assertRaises(AppError) as ctx:
                _validate_limits(cand, ceiling=DEFAULT_GLOBAL_LIMITS, scope_label="project")
            self.assertEqual(ctx.exception.status_code, 422)

    def test_concurrency_hook_adapter_delegates(self) -> None:
        calls: list[str] = []
        dummy_lease = ConcurrencyLease("l1", "p1", ("a.example", 443), "http")

        class _StubBudget:
            def acquire_lease(self, **kwargs):
                calls.append(f"acq:{kwargs['kind']}")
                return dummy_lease

            def renew_lease(self, lease):
                calls.append(f"ren:{lease.lease_id}")
                return True

            def release_lease(self, lease):
                calls.append(f"rel:{lease.lease_id}")

        hook = RedisConcurrencyHook(_StubBudget())  # type: ignore[arg-type]
        got = hook.acquire_slot(project_id="p1", user_id="u1", target_hp=("a.example", 443), kind="http")
        self.assertEqual(got, dummy_lease)
        self.assertTrue(hook.renew_slot(got))
        hook.release_slot(got)
        self.assertEqual(calls, ["acq:http", "ren:l1", "rel:l1"])


if __name__ == "__main__":
    unittest.main()
