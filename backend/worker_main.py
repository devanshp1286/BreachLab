"""Minimal BreachLab worker process (Task 1: fail-fast config & dependency heartbeat)."""

from __future__ import annotations

import logging
import os
import signal
import time
from pathlib import Path

import psycopg
import redis

from app.config import Settings
from app.db.session import DatabaseConfig, build_engine
from app.workers.audit_checkpoint_exporter import AppendOnlyFileCheckpointSink, export_signed_checkpoint
from app.workers.audit_verifier import run_audit_integrity_check
from app.workers.authz_expiry import sweep_expired_authorizations
from app.workers.history_retention import run_history_retention_purge
from app.workers.intercept_expiry import sweep_expired_intercept_items

HEARTBEAT_PATH = Path("/tmp/worker.heartbeat")
POLL_SECONDS = 1.0
AUDIT_VERIFY_INTERVAL_SECONDS = 86400.0
RETENTION_PURGE_INTERVAL_SECONDS = 86400.0

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("breachlab.worker")


def _check_dependencies(settings: Settings, rclient: redis.Redis) -> bool:
    db_ok = False
    try:
        with psycopg.connect(
            host=settings.postgres_host,
            port=settings.postgres_port,
            dbname=settings.postgres_db,
            user=settings.postgres_user,
            password=settings.postgres_password,
            connect_timeout=2,
        ) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                db_ok = cur.fetchone() == (1,)
    except Exception:
        logger.warning("Worker database readiness check failed.")

    redis_ok = False
    try:
        redis_ok = bool(rclient.ping())
    except Exception:
        logger.warning("Worker redis readiness check failed.")

    return db_ok and redis_ok


def main() -> int:
    settings = Settings.load()
    rclient = redis.Redis(
        host=settings.redis_host,
        port=settings.redis_port,
        username=settings.redis_username,
        password=settings.redis_password,
        socket_connect_timeout=2.0,
        socket_timeout=2.0,
        decode_responses=True,
    )

    engine = build_engine(
        DatabaseConfig(
            host=settings.postgres_host,
            port=settings.postgres_port,
            dbname=settings.postgres_db,
            user=settings.postgres_user,
            password=settings.postgres_password,
        ),
        pool_size=2,
        max_overflow=2,
    )
    last_audit_verify: float | None = None
    last_retention_purge: float | None = None
    last_checkpoint_export: float | None = None
    checkpoint_sink = (
        AppendOnlyFileCheckpointSink(settings.audit_checkpoint_export_dir)
        if settings.audit_checkpoint_export_dir is not None
        else None
    )
    if checkpoint_sink is not None:
        logger.info(
            "External audit checkpoint exporter enabled (interval=%.0fs).",
            settings.audit_checkpoint_interval_seconds,
        )
    else:
        logger.info("External audit checkpoint exporter disabled (AUDIT_CHECKPOINT_EXPORT_DIR unset).")

    stop_requested = False

    def _handle_stop(_signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)

    logger.info("BreachLab worker started (env=%s)", settings.env)
    try:
        while not stop_requested:
            if _check_dependencies(settings, rclient):
                tmp = HEARTBEAT_PATH.with_suffix(".tmp")
                tmp.write_text(str(int(time.time())), encoding="utf-8")
                os.replace(tmp, HEARTBEAT_PATH)
                now = time.monotonic()
                try:
                    sweep_expired_authorizations(engine, rclient)
                except Exception:
                    logger.warning("Authorization expiry sweep encountered an error.")
                try:
                    sweep_expired_intercept_items(engine, rclient)
                except Exception:
                    logger.warning("Intercept expiry sweep encountered an error.")
                if last_audit_verify is None or (now - last_audit_verify >= AUDIT_VERIFY_INTERVAL_SECONDS):
                    try:
                        run_audit_integrity_check(engine, hmac_salt=settings.audit_hmac_key)
                    except Exception:
                        logger.warning("Scheduled audit integrity check encountered an error.")
                    last_audit_verify = now
                if last_retention_purge is None or (now - last_retention_purge >= RETENTION_PURGE_INTERVAL_SECONDS):
                    try:
                        run_history_retention_purge(engine, rclient, settings)
                    except Exception:
                        logger.warning("Scheduled history retention purge encountered an error.")
                    last_retention_purge = now
                if checkpoint_sink is not None and (
                    last_checkpoint_export is None
                    or (now - last_checkpoint_export >= settings.audit_checkpoint_interval_seconds)
                ):
                    try:
                        export_signed_checkpoint(
                            engine,
                            hmac_key=settings.audit_hmac_key,
                            sink=checkpoint_sink,
                            hmac_salt=settings.audit_hmac_key,
                        )
                    except Exception:
                        logger.warning("Scheduled external audit checkpoint export encountered an error.")
                    last_checkpoint_export = now
            else:
                if HEARTBEAT_PATH.exists():
                    HEARTBEAT_PATH.unlink()
            for _ in range(int(POLL_SECONDS * 10)):
                if stop_requested:
                    break
                time.sleep(0.1)
    finally:
        engine.dispose()
        rclient.close()
        logger.info("BreachLab worker stopped cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
