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

HEARTBEAT_PATH = Path("/tmp/worker.heartbeat")
POLL_SECONDS = 5.0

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
            else:
                if HEARTBEAT_PATH.exists():
                    HEARTBEAT_PATH.unlink()
            for _ in range(int(POLL_SECONDS * 10)):
                if stop_requested:
                    break
                time.sleep(0.1)
    finally:
        rclient.close()
        logger.info("BreachLab worker stopped cleanly.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
