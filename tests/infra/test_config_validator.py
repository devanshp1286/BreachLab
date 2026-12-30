"""Unit tests for BreachLab fail-fast configuration and secret validation."""

from __future__ import annotations

import base64
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.config import ConfigError, Settings  # noqa: E402


def _write_secret(directory: Path, name: str, content: str, mode: int = 0o400) -> Path:
    path = directory / name
    path.write_text(content, encoding="utf-8")
    os.chmod(path, mode)
    return path


def _valid_secrets(directory: Path) -> None:
    _write_secret(directory, "kek", base64.b64encode(os.urandom(32)).decode("ascii"))
    _write_secret(directory, "audit_hmac_key", base64.b64encode(os.urandom(32)).decode("ascii"))
    _write_secret(directory, "session_hash_salt", base64.b64encode(os.urandom(32)).decode("ascii"))
    _write_secret(directory, "pg_app_rw_password", os.urandom(32).hex())
    _write_secret(directory, "pg_migrator_password", os.urandom(32).hex())
    _write_secret(directory, "pg_audit_append_password", os.urandom(32).hex())
    _write_secret(directory, "redis_password", os.urandom(32).hex())


def _base_env(secrets_dir: Path, **overrides: str) -> dict[str, str]:
    env = {
        "BREACHLAB_ENV": "production",
        "BREACHLAB_ROLE": "api",
        "ALLOWED_ORIGINS": "https://localhost",
        "DEV_ALLOW_INSECURE_LOCALHOST": "false",
        "SECRETS_DIR": str(secrets_dir),
        "POSTGRES_DB": "breachlab",
        "POSTGRES_HOST": "postgres",
        "POSTGRES_PORT": "5432",
        "REDIS_HOST": "redis",
        "REDIS_PORT": "6379",
        "REDIS_USERNAME": "breachlab_app",
    }
    env.update(overrides)
    return env


class ConfigValidatorTests(unittest.TestCase):
    def test_valid_secrets_load_and_repr_redacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sec = Path(tmp)
            _valid_secrets(sec)
            settings = Settings.load(_base_env(sec))
            self.assertEqual(len(settings.kek), 32)
            self.assertEqual(settings.postgres_user, "app_rw")
            rendered = repr(settings)
            self.assertIn("redacted", rendered)
            self.assertNotIn(settings.postgres_password, rendered)
            self.assertNotIn(settings.redis_password, rendered)

    def test_missing_secret_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sec = Path(tmp)
            _valid_secrets(sec)
            (sec / "kek").unlink()
            with self.assertRaises(ConfigError):
                Settings.load(_base_env(sec))

    def test_world_readable_secret_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sec = Path(tmp)
            _valid_secrets(sec)
            os.chmod(sec / "kek", stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
            with self.assertRaisesRegex(ConfigError, "permissive mode"):
                Settings.load(_base_env(sec))

    def test_group_readable_secret_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sec = Path(tmp)
            _valid_secrets(sec)
            os.chmod(sec / "redis_password", 0o440)
            with self.assertRaisesRegex(ConfigError, "permissive mode"):
                Settings.load(_base_env(sec))

    def test_short_key_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sec = Path(tmp)
            _valid_secrets(sec)
            os.chmod(sec / "kek", 0o600)
            _write_secret(sec, "kek", base64.b64encode(os.urandom(16)).decode("ascii"))
            with self.assertRaisesRegex(ConfigError, "32 bytes"):
                Settings.load(_base_env(sec))

    def test_low_entropy_key_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sec = Path(tmp)
            _valid_secrets(sec)
            os.chmod(sec / "audit_hmac_key", 0o600)
            _write_secret(sec, "audit_hmac_key", base64.b64encode(b"\xaa" * 32).decode("ascii"))
            with self.assertRaisesRegex(ConfigError, "entropy"):
                Settings.load(_base_env(sec))

    def test_placeholder_password_fails_without_echoing_value(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sec = Path(tmp)
            _valid_secrets(sec)
            secret_val = "ChangeMe-Super-Long-Unique-Value-0123456789ABCDEF!"
            os.chmod(sec / "pg_app_rw_password", 0o600)
            _write_secret(sec, "pg_app_rw_password", secret_val)
            with self.assertRaises(ConfigError) as ctx:
                Settings.load(_base_env(sec))
            self.assertNotIn(secret_val, str(ctx.exception))

    def test_duplicate_crypto_keys_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sec = Path(tmp)
            _valid_secrets(sec)
            shared = base64.b64encode(os.urandom(32)).decode("ascii")
            os.chmod(sec / "kek", 0o600)
            os.chmod(sec / "audit_hmac_key", 0o600)
            _write_secret(sec, "kek", shared)
            _write_secret(sec, "audit_hmac_key", shared)
            with self.assertRaisesRegex(ConfigError, "distinct"):
                Settings.load(_base_env(sec))

    def test_insecure_origin_rejected_in_production(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sec = Path(tmp)
            _valid_secrets(sec)
            with self.assertRaises(ConfigError):
                Settings.load(_base_env(sec, ALLOWED_ORIGINS="http://localhost"))
            with self.assertRaises(ConfigError):
                Settings.load(
                    _base_env(
                        sec,
                        BREACHLAB_ENV="production",
                        DEV_ALLOW_INSECURE_LOCALHOST="true",
                    )
                )

    def test_role_secret_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sec = Path(tmp)
            _valid_secrets(sec)
            (sec / "pg_migrator_password").unlink()
            (sec / "pg_audit_append_password").unlink()
            api_settings = Settings.load(_base_env(sec, BREACHLAB_ROLE="api"))
            self.assertEqual(api_settings.postgres_user, "app_rw")
            with self.assertRaises(ConfigError):
                Settings.load(_base_env(sec, BREACHLAB_ROLE="migrator", POSTGRES_USER="migrator"))
            with self.assertRaises(ConfigError):
                Settings.load(_base_env(sec, BREACHLAB_ROLE="cli", POSTGRES_USER="audit_append"))

    def test_internal_api_token_validation_and_rotation_support(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sec = Path(tmp)
            _valid_secrets(sec)
            # Missing proxy_control_token fails closed for internal_api role.
            with self.assertRaisesRegex(ConfigError, "proxy_control_token"):
                Settings.load(_base_env(sec, BREACHLAB_ROLE="internal_api"))

            tok1 = base64.b64encode(os.urandom(32)).decode("ascii")
            _write_secret(sec, "proxy_control_token", tok1)
            cfg = Settings.load(_base_env(sec, BREACHLAB_ROLE="internal_api"))
            self.assertEqual(cfg.proxy_control_tokens, (tok1,))
            self.assertNotIn(tok1, repr(cfg))

            # Optional previous token accepted during rotation overlap.
            tok_prev = base64.b64encode(os.urandom(32)).decode("ascii")
            _write_secret(sec, "proxy_control_token_previous", tok_prev)
            cfg_rot = Settings.load(_base_env(sec, BREACHLAB_ROLE="internal_api"))
            self.assertEqual(cfg_rot.proxy_control_tokens, (tok1, tok_prev))

            # Group-readable token fails closed.
            os.chmod(sec / "proxy_control_token", 0o440)
            with self.assertRaisesRegex(ConfigError, "permissive mode"):
                Settings.load(_base_env(sec, BREACHLAB_ROLE="internal_api"))
            os.chmod(sec / "proxy_control_token", 0o400)

            # Reusing kek as proxy_control_token is rejected.
            kek_val = (sec / "kek").read_text(encoding="utf-8")
            os.chmod(sec / "proxy_control_token", 0o600)
            _write_secret(sec, "proxy_control_token", kek_val)
            with self.assertRaisesRegex(ConfigError, "distinct"):
                Settings.load(_base_env(sec, BREACHLAB_ROLE="internal_api"))

            # Relative HISTORY_STORAGE_DIR rejected.
            os.chmod(sec / "proxy_control_token", 0o600)
            _write_secret(sec, "proxy_control_token", tok1)
            with self.assertRaisesRegex(ConfigError, "HISTORY_STORAGE_DIR"):
                Settings.load(_base_env(sec, BREACHLAB_ROLE="internal_api", HISTORY_STORAGE_DIR="relative/history"))


if __name__ == "__main__":
    unittest.main()
