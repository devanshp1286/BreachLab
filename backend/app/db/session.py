"""Database engine, session helpers, and least-privilege migrator config."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from sqlalchemy import Engine, URL, create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.config import ConfigError, _load_password, _parse_port


@dataclass(frozen=True, slots=True)
class DatabaseConfig:
    host: str
    port: int
    dbname: str
    user: str
    password: str

    def __repr__(self) -> str:
        return f"DatabaseConfig(host={self.host!r}, port={self.port!r}, db={self.dbname!r}, user={self.user!r}, password=<redacted>)"

    def to_sqlalchemy_url(self) -> URL:
        return URL.create(
            drivername="postgresql+psycopg",
            username=self.user,
            password=self.password,
            host=self.host,
            port=self.port,
            database=self.dbname,
        )

    @classmethod
    def load_for_role(cls, role: str, environ: Mapping[str, str] | None = None) -> "DatabaseConfig":
        env_map = os.environ if environ is None else environ
        secrets_dir = Path(env_map.get("SECRETS_DIR", "/run/secrets"))
        if not secrets_dir.is_dir():
            raise ConfigError(f"SECRETS_DIR does not exist or is not a directory: {secrets_dir}")
        if role == "migrator":
            pw = _load_password(secrets_dir, "pg_migrator_password")
            default_user = "migrator"
        elif role == "audit_append":
            pw = _load_password(secrets_dir, "pg_audit_append_password")
            default_user = "audit_append"
        elif role == "app_rw":
            pw = _load_password(secrets_dir, "pg_app_rw_password")
            default_user = "app_rw"
        else:
            raise ConfigError(f"Unsupported database role: {role!r}")

        host = env_map.get("POSTGRES_HOST", "postgres").strip()
        dbname = env_map.get("POSTGRES_DB", "breachlab").strip()
        user = env_map.get("POSTGRES_USER", default_user).strip()
        if not host or not dbname or not user:
            raise ConfigError("POSTGRES_HOST, POSTGRES_DB, and POSTGRES_USER must not be empty.")
        return cls(
            host=host,
            port=_parse_port("POSTGRES_PORT", env_map.get("POSTGRES_PORT", "5432")),
            dbname=dbname,
            user=user,
            password=pw,
        )


def build_engine(db_cfg: DatabaseConfig, *, pool_size: int = 5, max_overflow: int = 5) -> Engine:
    return create_engine(
        db_cfg.to_sqlalchemy_url(),
        pool_pre_ping=True,
        pool_size=pool_size,
        max_overflow=max_overflow,
        future=True,
    )


def build_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
