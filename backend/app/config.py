"""Fail-fast runtime configuration and secret validation for BreachLab."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

VALID_ENVS = frozenset({"production", "staging", "development", "test"})
VALID_ROLES = frozenset({"api", "internal_api", "worker", "migrator", "cli"})
_PLACEHOLDER_MARKERS = (
    "changeme",
    "change-me",
    "replace-me",
    "placeholder",
    "example",
    "default",
    "password",
    "secret",
    "insecure",
    "test-only",
)


class ConfigError(RuntimeError):
    """Raised when configuration or secret material fails startup checks."""


def _validate_secret_file(path: Path) -> str:
    if not path.exists():
        raise ConfigError(f"Required secret file is missing: {path.name}")
    try:
        st = os.stat(path)
    except OSError as exc:
        raise ConfigError(f"Cannot inspect secret file {path.name}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise ConfigError(f"Secret path is not a regular file: {path.name}")
    if (st.st_mode & 0o077) != 0:
        raise ConfigError(
            f"Secret file {path.name} has overly permissive mode "
            f"({oct(stat.S_IMODE(st.st_mode))}); group/other bits must be 0."
        )
    try:
        raw = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"Cannot read secret file {path.name}") from exc
    if not raw:
        raise ConfigError(f"Secret file {path.name} is empty.")
    return raw


def _reject_weak_text(name: str, value: str, min_len: int = 32, min_unique: int = 12) -> None:
    if len(value) < min_len:
        raise ConfigError(f"Secret {name} must be at least {min_len} characters.")
    lowered = value.lower()
    for marker in _PLACEHOLDER_MARKERS:
        if marker in lowered:
            raise ConfigError(f"Secret {name} contains a forbidden placeholder pattern.")
    if len(set(value)) < min_unique:
        raise ConfigError(f"Secret {name} has insufficient character diversity.")


def _load_b64_key(secrets_dir: Path, name: str, min_bytes: int = 32) -> bytes:
    raw = _validate_secret_file(secrets_dir / name)
    lowered = raw.lower()
    for marker in _PLACEHOLDER_MARKERS:
        if marker in lowered:
            raise ConfigError(f"Secret {name} contains a forbidden placeholder pattern.")
    try:
        decoded = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ConfigError(f"Secret {name} is not valid base64.") from exc
    if len(decoded) < min_bytes:
        raise ConfigError(f"Secret {name} must decode to at least {min_bytes} bytes ({min_bytes * 8} bits).")
    if len(set(decoded)) < 16:
        raise ConfigError(f"Secret {name} has insufficient byte entropy.")
    return decoded


def _load_password(secrets_dir: Path, name: str) -> str:
    value = _validate_secret_file(secrets_dir / name)
    _reject_weak_text(name, value, min_len=32, min_unique=12)
    return value


def _parse_origins(raw: str, allow_insecure_localhost: bool) -> tuple[str, ...]:
    origins = tuple(item.strip().rstrip("/") for item in raw.split(",") if item.strip())
    if not origins:
        raise ConfigError("ALLOWED_ORIGINS must specify at least one origin.")
    for origin in origins:
        if origin.startswith("https://"):
            continue
        if (
            allow_insecure_localhost
            and (origin.startswith("http://localhost") or origin.startswith("http://127.0.0.1"))
        ):
            continue
        raise ConfigError("ALLOWED_ORIGINS entries must use https:// (unless dev localhost override).")
    return origins


def _parse_port(name: str, raw: str) -> int:
    try:
        port = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer port.") from exc
    if not (1 <= port <= 65535):
        raise ConfigError(f"{name} must be between 1 and 65535.")
    return port


def _parse_cidrs(raw: str) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    networks = []
    for item in raw.split(","):
        token = item.strip()
        if not token:
            continue
        try:
            networks.append(ipaddress.ip_network(token, strict=True))
        except ValueError as exc:
            raise ConfigError(f"Invalid CIDR in PLATFORM_RESERVED_CIDRS: {token}") from exc
    if not networks:
        raise ConfigError("PLATFORM_RESERVED_CIDRS must not be empty.")
    return tuple(networks)


def _parse_bool(raw: str) -> bool:
    return raw.strip().lower() in {"1", "true", "yes"}


@dataclass(frozen=True, slots=True)
class Settings:
    env: str
    role: str
    allowed_origins: tuple[str, ...]
    dev_allow_insecure_localhost: bool
    postgres_host: str
    postgres_port: int
    postgres_db: str
    postgres_user: str
    postgres_password: str
    redis_host: str
    redis_port: int
    redis_username: str
    redis_password: str
    kek: bytes
    audit_hmac_key: bytes
    session_hash_salt: bytes
    platform_self_hosts: tuple[str, ...]
    platform_reserved_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    audit_checkpoint_export_dir: Path | None = None
    audit_checkpoint_interval_seconds: float = 3600.0
    evidence_storage_dir: Path = Path("/var/lib/breachlab/evidence")
    allow_single_approver_self_approval: bool = False
    proxy_listen_host: str = "127.0.0.1"
    proxy_listen_port: int = 8888
    proxy_control_tokens: tuple[str, ...] = ()
    history_storage_dir: Path = Path("/var/lib/breachlab/history")
    internal_api_port: int = 8001

    def __repr__(self) -> str:
        return f"Settings(env={self.env!r}, role={self.role!r}, secrets=<redacted>)"

    @classmethod
    def load(cls, environ: Mapping[str, str] | None = None) -> "Settings":
        env_map = os.environ if environ is None else environ

        env = env_map.get("BREACHLAB_ENV", "production").strip().lower()
        if env not in VALID_ENVS:
            raise ConfigError(f"Invalid BREACHLAB_ENV: {env!r}")

        role = env_map.get("BREACHLAB_ROLE", "api").strip().lower()
        if role not in VALID_ROLES:
            raise ConfigError(f"Invalid BREACHLAB_ROLE: {role!r}")

        allow_insecure_localhost = _parse_bool(env_map.get("DEV_ALLOW_INSECURE_LOCALHOST", "false"))
        if allow_insecure_localhost and env not in {"development", "test"}:
            raise ConfigError("DEV_ALLOW_INSECURE_LOCALHOST is permitted only in development/test.")

        allowed_origins = _parse_origins(
            env_map.get("ALLOWED_ORIGINS", "https://localhost,https://127.0.0.1"),
            allow_insecure_localhost,
        )

        secrets_dir = Path(env_map.get("SECRETS_DIR", "/run/secrets"))
        if not secrets_dir.is_dir():
            raise ConfigError(f"SECRETS_DIR does not exist or is not a directory: {secrets_dir}")

        kek = _load_b64_key(secrets_dir, "kek", min_bytes=32)
        audit_hmac_key = _load_b64_key(secrets_dir, "audit_hmac_key", min_bytes=32)
        session_hash_salt = _load_b64_key(secrets_dir, "session_hash_salt", min_bytes=32)

        if len({kek, audit_hmac_key, session_hash_salt}) != 3:
            raise ConfigError("kek, audit_hmac_key, and session_hash_salt must be distinct keys.")

        if role == "migrator":
            pg_pw = _load_password(secrets_dir, "pg_migrator_password")
            pg_user = env_map.get("POSTGRES_USER", "migrator").strip()
        elif role == "cli":
            pg_pw = _load_password(secrets_dir, "pg_audit_append_password")
            pg_user = env_map.get("POSTGRES_USER", "audit_append").strip()
        else:
            pg_pw = _load_password(secrets_dir, "pg_app_rw_password")
            pg_user = env_map.get("POSTGRES_USER", "app_rw").strip()

        if not pg_user:
            raise ConfigError("POSTGRES_USER must not be empty.")

        redis_pw = _load_password(secrets_dir, "redis_password")
        redis_user = env_map.get("REDIS_USERNAME", "breachlab_app").strip()
        if not redis_user:
            raise ConfigError("REDIS_USERNAME must not be empty.")

        postgres_db = env_map.get("POSTGRES_DB", "breachlab").strip()
        postgres_host = env_map.get("POSTGRES_HOST", "postgres").strip()
        redis_host = env_map.get("REDIS_HOST", "redis").strip()
        if not postgres_db or not postgres_host or not redis_host:
            raise ConfigError("POSTGRES_DB, POSTGRES_HOST, and REDIS_HOST must not be empty.")

        self_hosts = tuple(
            h.strip().lower().rstrip(".")
            for h in env_map.get("PLATFORM_SELF_HOSTS", "localhost,127.0.0.1").split(",")
            if h.strip()
        )
        if not self_hosts:
            raise ConfigError("PLATFORM_SELF_HOSTS must not be empty.")

        reserved_cidrs = _parse_cidrs(
            env_map.get(
                "PLATFORM_RESERVED_CIDRS",
                "172.30.10.0/24,172.30.11.0/24,172.30.12.0/24,172.30.13.0/24,172.30.15.0/24,172.30.16.0/24,172.30.17.0/24",
            )
        )

        raw_cp_dir = env_map.get("AUDIT_CHECKPOINT_EXPORT_DIR", "").strip()
        cp_dir: Path | None = None
        if raw_cp_dir:
            cand_dir = Path(raw_cp_dir)
            if not cand_dir.is_absolute():
                raise ConfigError("AUDIT_CHECKPOINT_EXPORT_DIR must be an absolute path.")
            cp_dir = cand_dir

        raw_cp_interval = env_map.get("AUDIT_CHECKPOINT_INTERVAL_SECONDS", "3600").strip()
        try:
            cp_interval = float(raw_cp_interval)
        except ValueError as exc:
            raise ConfigError("AUDIT_CHECKPOINT_INTERVAL_SECONDS must be numeric.") from exc
        if not (10.0 <= cp_interval <= 86400.0):
            raise ConfigError("AUDIT_CHECKPOINT_INTERVAL_SECONDS must be between 10 and 86400.")

        raw_ev_dir = env_map.get("EVIDENCE_STORAGE_DIR", "/var/lib/breachlab/evidence").strip()
        ev_dir = Path(raw_ev_dir)
        if not raw_ev_dir or not ev_dir.is_absolute():
            raise ConfigError("EVIDENCE_STORAGE_DIR must be an absolute path.")

        allow_single_self = _parse_bool(env_map.get("ALLOW_SINGLE_APPROVER_SELF_APPROVAL", "false"))

        proxy_host = env_map.get("PROXY_HOST", "127.0.0.1").strip()
        if not proxy_host:
            raise ConfigError("PROXY_HOST must not be empty.")
        try:
            ipaddress.ip_address(proxy_host)
        except ValueError:
            import re as _re

            if not _re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\Z", proxy_host):
                raise ConfigError("PROXY_HOST must be a valid IP address or ASCII hostname.")
        proxy_port = _parse_port("PROXY_PORT", env_map.get("PROXY_PORT", "8888"))

        raw_hist_dir = env_map.get("HISTORY_STORAGE_DIR", "/var/lib/breachlab/history").strip()
        hist_dir = Path(raw_hist_dir)
        if not raw_hist_dir or not hist_dir.is_absolute():
            raise ConfigError("HISTORY_STORAGE_DIR must be an absolute path.")

        internal_api_port = _parse_port("INTERNAL_API_PORT", env_map.get("INTERNAL_API_PORT", "8001"))

        proxy_control_tokens: tuple[str, ...] = ()
        if role == "internal_api":
            primary_bytes = _load_b64_key(secrets_dir, "proxy_control_token", min_bytes=32)
            if primary_bytes in {kek, audit_hmac_key, session_hash_salt}:
                raise ConfigError("proxy_control_token must be distinct from kek, audit_hmac_key, and session_hash_salt.")
            primary_raw = _validate_secret_file(secrets_dir / "proxy_control_token")
            tokens: list[str] = [primary_raw]
            prev_path = secrets_dir / "proxy_control_token_previous"
            if prev_path.exists():
                prev_bytes = _load_b64_key(secrets_dir, "proxy_control_token_previous", min_bytes=32)
                if prev_bytes in {kek, audit_hmac_key, session_hash_salt}:
                    raise ConfigError(
                        "proxy_control_token_previous must be distinct from kek, audit_hmac_key, and session_hash_salt."
                    )
                prev_raw = _validate_secret_file(prev_path)
                if prev_raw != primary_raw:
                    tokens.append(prev_raw)
            proxy_control_tokens = tuple(tokens)

        return cls(
            env=env,
            role=role,
            allowed_origins=allowed_origins,
            dev_allow_insecure_localhost=allow_insecure_localhost,
            postgres_host=postgres_host,
            postgres_port=_parse_port("POSTGRES_PORT", env_map.get("POSTGRES_PORT", "5432")),
            postgres_db=postgres_db,
            postgres_user=pg_user,
            postgres_password=pg_pw,
            redis_host=redis_host,
            redis_port=_parse_port("REDIS_PORT", env_map.get("REDIS_PORT", "6379")),
            redis_username=redis_user,
            redis_password=redis_pw,
            kek=kek,
            audit_hmac_key=audit_hmac_key,
            session_hash_salt=session_hash_salt,
            platform_self_hosts=self_hosts,
            platform_reserved_cidrs=reserved_cidrs,
            audit_checkpoint_export_dir=cp_dir,
            audit_checkpoint_interval_seconds=cp_interval,
            evidence_storage_dir=ev_dir,
            allow_single_approver_self_approval=allow_single_self,
            proxy_listen_host=proxy_host,
            proxy_listen_port=proxy_port,
            proxy_control_tokens=proxy_control_tokens,
            history_storage_dir=hist_dir,
            internal_api_port=internal_api_port,
        )
