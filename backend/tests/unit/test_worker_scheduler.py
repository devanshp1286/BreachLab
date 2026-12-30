"""Unit tests for the worker's 24-hour scheduled audit integrity verifier timer."""

from __future__ import annotations

import signal
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import worker_main


class WorkerAuditVerifierTimerTests(unittest.TestCase):
    def test_audit_verify_interval_constant_is_24_hours(self) -> None:
        self.assertEqual(worker_main.AUDIT_VERIFY_INTERVAL_SECONDS, 86400.0)

    def test_runs_on_startup_and_every_24h_surviving_errors_and_outages(self) -> None:
        # Simulated monotonic clock timestamps across startup, before 24h, at 24h, recovery, and 48h.
        # (time.monotonic() is only consulted when _check_dependencies returns True.)
        clock_values = iter([0.0, 86399.0, 86400.0, 172799.5, 172800.0])
        dep_values = iter([True, True, True, False, True, True])
        verify_calls: list[float] = []
        captured_handlers: dict[int, object] = {}

        def _fake_signal(signum: int, handler: object):
            captured_handlers[signum] = handler
            return None

        def _fake_monotonic() -> float:
            try:
                return next(clock_values)
            except StopIteration:
                captured_handlers[signal.SIGTERM](signal.SIGTERM, None)  # type: ignore[operator]
                return 172800.0

        def _fake_check_deps(_settings, _rclient) -> bool:
            try:
                return next(dep_values)
            except StopIteration:
                captured_handlers[signal.SIGTERM](signal.SIGTERM, None)  # type: ignore[operator]
                return False

        last_seen_time = {"t": 0.0}

        def _fake_mono_tracked() -> float:
            t = _fake_monotonic()
            last_seen_time["t"] = t
            return t

        def _fake_verify(_engine, *, hmac_salt=None) -> None:
            verify_calls.append(last_seen_time["t"])
            if len(verify_calls) == 2:
                # Simulate transient verifier error; scheduler must still keep running.
                raise RuntimeError("transient verifier error")

        fake_settings = mock.Mock(
            env="test",
            redis_host="redis",
            redis_port=6379,
            redis_username="u",
            redis_password="p",
            postgres_host="postgres",
            postgres_port=5432,
            postgres_db="breachlab",
            postgres_user="app_rw",
            postgres_password="pw",
            audit_hmac_key=b"k" * 32,
            audit_checkpoint_export_dir=None,
            audit_checkpoint_interval_seconds=3600.0,
        )

        with tempfile.TemporaryDirectory() as td:
            hb = Path(td) / "worker.heartbeat"
            with (
                mock.patch.object(worker_main, "HEARTBEAT_PATH", hb),
                mock.patch.object(worker_main.Settings, "load", return_value=fake_settings),
                mock.patch.object(worker_main.redis, "Redis", return_value=mock.Mock()),
                mock.patch.object(worker_main, "build_engine", return_value=mock.Mock()),
                mock.patch.object(worker_main, "_check_dependencies", side_effect=_fake_check_deps),
                mock.patch.object(worker_main, "sweep_expired_authorizations", return_value=0),
                mock.patch.object(worker_main, "run_audit_integrity_check", side_effect=_fake_verify),
                mock.patch.object(worker_main.signal, "signal", side_effect=_fake_signal),
                mock.patch.object(worker_main.time, "monotonic", side_effect=_fake_mono_tracked),
                mock.patch.object(worker_main.time, "sleep", return_value=None),
            ):
                rc = worker_main.main()

        self.assertEqual(rc, 0)
        # Startup (0s), exactly at 24h (86400s, raised error), and at 48h (172800s).
        # Skipped at 86399s, 172799s (dependency outage), and 172799.5s (recovery before 48h).
        self.assertEqual(verify_calls, [0.0, 86400.0, 172800.0])


if __name__ == "__main__":
    unittest.main()
