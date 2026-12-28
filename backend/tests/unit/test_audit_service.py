"""Unit tests for Task 3 audit secret scrubber and 60 s noise aggregator."""

from __future__ import annotations

import json
import os
import sys
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.services.audit_aggregator import AuditNoiseAggregator  # noqa: E402
from app.services.audit_scrubber import scrub_audit_metadata  # noqa: E402


class AuditScrubberTests(unittest.TestCase):
    def test_redacts_sensitive_keys_and_value_patterns_while_keeping_safe_fields(self) -> None:
        salt = os.urandom(32)
        jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        aws_key = "AKIAIOSFODNN7EXAMPLE"
        pat = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
        pem = (
            "-----" + "BEGIN PRIVATE KEY" + "-----\n"
            "MIIEvgIBADANBgkqhkiG9w0BAQ==\n"
            "-----" + "END PRIVATE KEY" + "-----"
        )
        otpauth = "otpauth://totp/BreachLab:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=BreachLab"

        raw = {
            "reason_code": "SCOPE_VIOLATION",
            "error_code": "AUTHZ_EXPIRED",
            "status_code": 403,
            "target_host": "juice.lab",
            "password": "SuperSecretPassword123!",
            "Authorization": "Bearer super-secret-bearer-token-999",
            "nested": {
                "Set-Cookie": "sid=topsecretcookieval; HttpOnly",
                "x-api-key": "my-secret-api-key-value",
                "totp_secret": "JBSWY3DPEHPK3PXP",
                "recovery_code": "abcd-efgh-ijkl-mnop",
                "items": [
                    {"note": f"seen {jwt} and {aws_key} and {pat}"},
                    {"detail": f"pem={pem} uri={otpauth}"},
                    {"url": "https://alice:hunter2pw@example.com/path"},
                ],
            },
        }
        cleaned = scrub_audit_metadata(raw, salt=salt)
        serialized = json.dumps(cleaned)

        for leaked in (
            "SuperSecretPassword123!",
            "super-secret-bearer-token-999",
            "topsecretcookieval",
            "my-secret-api-key-value",
            "JBSWY3DPEHPK3PXP",
            "abcd-efgh-ijkl-mnop",
            jwt,
            aws_key,
            pat,
            "MIIEvgIBADANBgkqhkiG9w0BAQ==",
            "hunter2pw",
        ):
            self.assertNotIn(leaked, serialized, f"Secret leaked into scrubbed audit metadata: {leaked}")

        # Safe fields preserved.
        self.assertEqual(cleaned["reason_code"], "SCOPE_VIOLATION")
        self.assertEqual(cleaned["error_code"], "AUTHZ_EXPIRED")
        self.assertEqual(cleaned["status_code"], 403)
        self.assertEqual(cleaned["target_host"], "juice.lab")
        # Original caller dict not mutated.
        self.assertEqual(raw["password"], "SuperSecretPassword123!")
        # Deterministic HMAC-8 placeholder produced.
        self.assertTrue(cleaned["password"].startswith("[REDACTED:secret:"))
        self.assertEqual(cleaned["password"], scrub_audit_metadata(raw, salt=salt)["password"])

    def test_bounds_depth_and_collection_size(self) -> None:
        deep: dict = {"leaf": "ok"}
        for _ in range(25):
            deep = {"child": deep}
        cleaned = scrub_audit_metadata(deep)
        self.assertIn("TRUNCATED:max_depth", json.dumps(cleaned))

        wide = {f"k{i}": i for i in range(150)}
        cleaned_wide = scrub_audit_metadata(wide)
        self.assertEqual(cleaned_wide["_truncated_keys"], 50)


class AuditNoiseAggregatorTests(unittest.TestCase):
    def test_aggregates_noisy_events_over_60s_preserving_exact_count(self) -> None:
        now = 100.0
        agg = AuditNoiseAggregator(window_seconds=60.0, clock=lambda: now)
        proj = uuid.uuid4()

        def send(action: str, host: str = "evil.example", reason: str = "SCOPE_VIOLATION"):
            return agg.record(
                action=action,
                project_id=proj,
                target_host=host,
                reason_code=reason,
                actor_user_id=None,
                service_id="proxy",
                actor_role="tester",
                actor_ip="127.0.0.1",
                user_agent="ua",
                session_id_hash=None,
                target_resource_type="egress",
                target_resource_id=host,
                outcome="denied",
                lab_override=False,
                metadata={"target_host": host},
            )

        # First egress.blocked emits immediately.
        emit, flushed = send("egress.blocked")
        self.assertTrue(emit)
        self.assertEqual(flushed, [])

        # Next 5 identical events inside 60 s window are suppressed/counted.
        for delta in (5.0, 15.0, 30.0, 45.0, 59.0):
            now = 100.0 + delta
            emit, flushed = send("egress.blocked")
            self.assertFalse(emit)
            self.assertEqual(flushed, [])

        # Distinct host emits separately.
        emit_other, flushed_other = send("egress.blocked", host="other.example")
        self.assertTrue(emit_other)
        self.assertEqual(flushed_other, [])

        # Advance past 60 s: next event emits and flushes exact suppressed_count=5.
        now = 160.5
        emit_after, flushed_after = send("egress.blocked")
        self.assertTrue(emit_after)
        self.assertEqual(len(flushed_after), 1)
        self.assertEqual(flushed_after[0].suppressed_count, 5)
        self.assertEqual(flushed_after[0].target_host, "evil.example")

    def test_critical_mutations_never_aggregated(self) -> None:
        agg = AuditNoiseAggregator(window_seconds=60.0, clock=lambda: 1.0)
        for action in (
            "auth.login_failed",
            "auth.offline_mfa_reset",
            "scope.widened",
            "stop_all.engaged",
            "audit.export",
        ):
            for _ in range(5):
                emit, flushed = agg.record(
                    action=action,
                    project_id=None,
                    target_host=None,
                    reason_code="OK",
                    actor_user_id=None,
                    service_id=None,
                    actor_role="admin",
                    actor_ip="127.0.0.1",
                    user_agent="ua",
                    session_id_hash=None,
                    target_resource_type="system",
                    target_resource_id=None,
                    outcome="success",
                    lab_override=False,
                    metadata={},
                )
                self.assertTrue(emit, f"{action} must never be suppressed")
                self.assertEqual(flushed, [])
        self.assertEqual(agg.flush_all(), [])


if __name__ == "__main__":
    unittest.main()
