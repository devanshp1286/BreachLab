"""Unit tests for Task 4 error contract, cookie attributes, Origin, CSRF, and step-up checks."""

from __future__ import annotations

import os
import sys
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import FastAPI, Response

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.crypto.tokens import hash_token  # noqa: E402
from app.schemas.errors import AppError, register_exception_handlers  # noqa: E402
from app.services.sessions import (  # noqa: E402
    ActiveSession,
    SESSION_COOKIE_DEV,
    SESSION_COOKIE_HTTPS,
    require_fresh_step_up,
    set_session_cookie,
    verify_csrf_token,
    verify_origin,
)


class SessionHelpersUnitTests(unittest.TestCase):
    def test_cookie_flags_https_host_prefix_and_no_domain(self) -> None:
        resp = Response()
        set_session_cookie(resp, "tok123", dev_allow_insecure_localhost=False)
        header = resp.headers["set-cookie"]
        self.assertTrue(header.startswith(f"{SESSION_COOKIE_HTTPS}=tok123"))
        self.assertIn("HttpOnly", header)
        self.assertIn("Secure", header)
        self.assertIn("SameSite=lax", header)
        self.assertIn("Path=/", header)
        self.assertNotIn("Domain=", header)

        dev_resp = Response()
        set_session_cookie(dev_resp, "tok123", dev_allow_insecure_localhost=True)
        self.assertTrue(dev_resp.headers["set-cookie"].startswith(f"{SESSION_COOKIE_DEV}=tok123"))

    def test_origin_validation_strict(self) -> None:
        allowed = ("https://localhost:19443", "https://127.0.0.1:19443")
        verify_origin(origin_header="https://localhost:19443", referer_header=None, allowed_origins=allowed)
        verify_origin(origin_header=None, referer_header="https://localhost:19443/projects", allowed_origins=allowed)

        for bad_origin in (
            "",
            "null",
            "https://evil.example",
            "http://localhost:19443",
            "https://localhost:443",
            "https://allowed.example@localhost:19443",
        ):
            with self.assertRaises(AppError) as ctx:
                verify_origin(origin_header=bad_origin, referer_header=None, allowed_origins=allowed)
            self.assertEqual(ctx.exception.status_code, 403)
            self.assertEqual(ctx.exception.error_code, "CSRF_INVALID")

        # WebSocket requires explicit Origin (no Referer fallback).
        with self.assertRaises(AppError) as ctx:
            verify_origin(
                origin_header=None,
                referer_header="https://localhost:19443/ws",
                allowed_origins=allowed,
                require_origin_header=True,
            )
        self.assertEqual(ctx.exception.error_code, "CSRF_INVALID")

    def test_csrf_validation(self) -> None:
        salt = os.urandom(32)
        token = "csrf-valid-token-" + os.urandom(16).hex()
        expected = hash_token(token, salt)
        verify_csrf_token(presented_token=token, expected_csrf_hash=expected, salt=salt)

        for bad in (None, "", "wrong-token"):
            with self.assertRaises(AppError) as ctx:
                verify_csrf_token(presented_token=bad, expected_csrf_hash=expected, salt=salt)
            self.assertEqual(ctx.exception.status_code, 403)
            self.assertEqual(ctx.exception.error_code, "CSRF_INVALID")

    def test_step_up_freshness_10_min(self) -> None:
        now = datetime.now(timezone.utc)

        def make_session(step_up_at: datetime | None) -> ActiveSession:
            return ActiveSession(
                session_id=uuid.uuid4(),
                token_hash="a" * 64,
                user_id=uuid.uuid4(),
                csrf_token_hash="b" * 64,
                state="active",
                platform_role="admin",
                created_at=now,
                last_seen_at=now,
                expires_at=now + timedelta(hours=12),
                mfa_verified_at=now,
                step_up_at=step_up_at,
            )

        require_fresh_step_up(make_session(now - timedelta(minutes=9, seconds=59)), now=now)
        with self.assertRaises(AppError) as ctx:
            require_fresh_step_up(make_session(None), now=now)
        self.assertEqual(ctx.exception.error_code, "STEP_UP_REQUIRED")
        with self.assertRaises(AppError) as ctx:
            require_fresh_step_up(make_session(now - timedelta(minutes=10, seconds=1)), now=now)
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.error_code, "STEP_UP_REQUIRED")

    def test_error_handlers_registered(self) -> None:
        app = FastAPI()
        register_exception_handlers(app)
        self.assertIn(AppError, app.exception_handlers)
        self.assertIn(Exception, app.exception_handlers)


if __name__ == "__main__":
    unittest.main()
