"""Unit tests for deterministic session-bound CSRF token derivation."""

from __future__ import annotations

import unittest
import uuid

from app.crypto.tokens import hash_token
from app.services.sessions import derive_session_csrf_token


class SessionCsrfDerivationTests(unittest.TestCase):
    def test_deterministic_for_same_session_and_handles_padding(self) -> None:
        sid = uuid.uuid4()
        salt = b"s" * 32
        th = "a" * 64
        t1 = derive_session_csrf_token(sid, th, salt)
        t2 = derive_session_csrf_token(sid, th + "   ", salt)
        self.assertEqual(t1, t2)
        self.assertGreaterEqual(len(t1), 43)  # >= 256 bits base64url without padding

    def test_rotates_on_new_session_id_or_token_hash_and_distinct_from_hash_token(self) -> None:
        salt = b"k" * 32
        sid1 = uuid.uuid4()
        sid2 = uuid.uuid4()
        th1 = "1" * 64
        th2 = "2" * 64
        base = derive_session_csrf_token(sid1, th1, salt)
        self.assertNotEqual(base, derive_session_csrf_token(sid2, th1, salt))
        self.assertNotEqual(base, derive_session_csrf_token(sid1, th2, salt))
        self.assertNotEqual(base, derive_session_csrf_token(sid1, th1, b"z" * 32))
        self.assertNotEqual(base, hash_token(f"bl-csrf-v1|{sid1}|{th1}", salt))

    def test_rejects_empty_salt_or_token_hash(self) -> None:
        sid = uuid.uuid4()
        with self.assertRaises(ValueError):
            derive_session_csrf_token(sid, "a" * 64, b"")
        with self.assertRaises(ValueError):
            derive_session_csrf_token(sid, "   ", b"k" * 32)

    def test_salt_loaded_from_server_secret_file_changes_derived_csrf(self) -> None:
        import base64
        import os
        import tempfile
        from pathlib import Path

        from app.config import Settings

        def _make_secrets_dir(root: Path, salt_bytes: bytes) -> None:
            root.mkdir(mode=0o700, exist_ok=True)
            for name, raw in (
                ("kek", os.urandom(32)),
                ("audit_hmac_key", os.urandom(32)),
                ("session_hash_salt", salt_bytes),
            ):
                p = root / name
                p.write_text(base64.b64encode(raw).decode("ascii"), encoding="utf-8")
                os.chmod(p, 0o400)
            for name in ("pg_app_rw_password", "redis_password"):
                p = root / name
                p.write_text(os.urandom(32).hex(), encoding="utf-8")
                os.chmod(p, 0o400)

        sid = uuid.uuid4()
        th = "b" * 64
        with tempfile.TemporaryDirectory() as td1, tempfile.TemporaryDirectory() as td2:
            d1, d2 = Path(td1), Path(td2)
            _make_secrets_dir(d1, bytes(range(32)))
            _make_secrets_dir(d2, bytes(range(32, 64)))
            s1 = Settings.load({"SECRETS_DIR": str(d1), "BREACHLAB_ROLE": "api"})
            s2 = Settings.load({"SECRETS_DIR": str(d2), "BREACHLAB_ROLE": "api"})
            self.assertNotEqual(s1.session_hash_salt, s2.session_hash_salt)
            self.assertNotEqual(
                derive_session_csrf_token(sid, th, s1.session_hash_salt),
                derive_session_csrf_token(sid, th, s2.session_hash_salt),
            )


if __name__ == "__main__":
    unittest.main()
