"""Unit tests for Task 5 RFC 6238 TOTP, recovery codes, and lockout doubling."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.crypto.totp import (  # noqa: E402
    RECOVERY_CODE_COUNT,
    build_otpauth_uri,
    current_totp_step,
    generate_recovery_codes,
    generate_totp_secret,
    match_totp_step,
    normalize_recovery_code,
    totp_code_for_step,
)
from app.services.auth import _lockout_duration  # noqa: E402


class TotpAndRecoveryUnitTests(unittest.TestCase):
    def test_totp_skew_window_and_validation(self) -> None:
        secret = generate_totp_secret(20)
        self.assertGreaterEqual(len(secret), 32)
        now_unix = 1_700_000_010.0
        base = current_totp_step(now_unix)

        for delta in (-1, 0, 1):
            code = totp_code_for_step(secret, base + delta)
            self.assertEqual(len(code), 6)
            self.assertEqual(match_totp_step(secret, code, now_unix=now_unix, skew=1), base + delta)

        for delta in (-2, 2):
            code = totp_code_for_step(secret, base + delta)
            self.assertIsNone(match_totp_step(secret, code, now_unix=now_unix, skew=1))

        for bad in ("", "12345", "1234567", "abcdef"):
            self.assertIsNone(match_totp_step(secret, bad, now_unix=now_unix, skew=1))

        uri = build_otpauth_uri(secret, "admin@example.local")
        self.assertTrue(uri.startswith("otpauth://totp/BreachLab:admin%40example.local"))
        self.assertIn(f"secret={secret}", uri)

    def test_recovery_codes_count_entropy_and_normalization(self) -> None:
        codes = generate_recovery_codes()
        self.assertEqual(len(codes), RECOVERY_CODE_COUNT)
        self.assertEqual(len(set(codes)), RECOVERY_CODE_COUNT)
        for code in codes:
            norm = normalize_recovery_code(code)
            self.assertEqual(len(norm), 16)  # 16 Base32 chars = 80 bits entropy
            self.assertEqual(normalize_recovery_code("  " + code.lower().replace("-", " ") + "  "), norm)

    def test_lockout_duration_doubling_capped_at_24h(self) -> None:
        expected_minutes = [15, 30, 60, 120, 240, 480, 960, 1440, 1440]
        actual = [int(_lockout_duration(lvl).total_seconds() // 60) for lvl in range(1, 10)]
        self.assertEqual(actual, expected_minutes)


if __name__ == "__main__":
    unittest.main()
