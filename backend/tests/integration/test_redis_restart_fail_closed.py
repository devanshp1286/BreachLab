"""Service-stopping fail-closed test for Redis restart and data loss (Phase 2 Task 3).

Run this test strictly ALONE (not in parallel with other tests).
Tests:
  1. Stopping the real `redis` service causes `RedisBudgetClient` and HTTP API to fail closed (503).
  2. Restarting with an empty Redis (isolated temp container simulating AOF/data loss) fails closed
     on missing kill-switch and missing `bcfg:global` / `bcfg:proj:{pid}` keys until hydrated from PostgreSQL.
  3. Re-hydration restores PostgreSQL's authoritative Stop-All state (`stopped=true` stays blocked!).
"""

from __future__ import annotations

import subprocess
import time
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TEST_DB = "breachlab_p2t3_restart_test"
EMPTY_REDIS_NET = "breachlab_p2t3_empty_redis_net"
EMPTY_REDIS_NAME = "breachlab-p2t3-empty-redis"


def _run(cmd: list[str], *, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=str(ROOT), input=input_text, capture_output=True, text=True, check=False)
    if check and proc.returncode != 0:
        raise AssertionError(
            f"Command failed (rc={proc.returncode}): {cmd[:6]}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def _psql_super(sql: str, *, db: str = TEST_DB, check: bool = True) -> subprocess.CompletedProcess[str]:
    return _run(
        [
            "docker",
            "compose",
            "exec",
            "-T",
            "postgres",
            "sh",
            "-c",
            (
                f"PGPASSWORD=\"$(cat /run/secrets/pg_superuser_password)\" "
                f"psql -v ON_ERROR_STOP=1 -U postgres -d {db} -At -F '|'"
            ),
        ],
        input_text=sql,
        check=check,
    )


def _wait_healthy(container: str, timeout_s: int = 30) -> None:
    for _ in range(timeout_s):
        st = _run(["docker", "inspect", container, "--format", "{{.State.Health.Status}}"], check=False).stdout.strip()
        if st == "healthy":
            return
        time.sleep(1)
    raise AssertionError(f"Container {container} did not become healthy in {timeout_s}s")


class RedisRestartFailClosedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _psql_super(
            f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{TEST_DB}' AND pid <> pg_backend_pid();"
            f" DROP DATABASE IF EXISTS {TEST_DB};"
            f" CREATE DATABASE {TEST_DB};",
            db="postgres",
        )
        _psql_super(
            f"""
            REVOKE ALL ON DATABASE {TEST_DB} FROM PUBLIC;
            REVOKE ALL ON SCHEMA public FROM PUBLIC;
            GRANT CONNECT ON DATABASE {TEST_DB} TO migrator, app_rw, audit_append;
            GRANT USAGE, CREATE ON SCHEMA public TO migrator, audit_chain_owner;
            GRANT USAGE ON SCHEMA public TO app_rw, audit_append;
            """,
            db=TEST_DB,
        )
        _run(
            [
                "docker",
                "compose",
                "--profile",
                "migrate",
                "run",
                "--rm",
                "--no-deps",
                "-e",
                f"POSTGRES_DB={TEST_DB}",
                "migrator",
                "alembic",
                "upgrade",
                "head",
            ]
        )

    @classmethod
    def tearDownClass(cls) -> None:
        _run(["docker", "rm", "-f", EMPTY_REDIS_NAME], check=False)
        _run(["docker", "network", "rm", EMPTY_REDIS_NET], check=False)
        _run(["docker", "compose", "start", "redis"], check=False)
        _wait_healthy("breachlab-redis-1")
        _psql_super(
            f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{TEST_DB}' AND pid <> pg_backend_pid();"
            f" DROP DATABASE IF EXISTS {TEST_DB};",
            db="postgres",
            check=False,
        )

    def test_01_redis_stop_and_restart_fails_closed(self) -> None:
        try:
            _run(["docker", "compose", "stop", "redis"])
            code = """
import redis, urllib.error, urllib.request, json
from app.config import Settings
from app.services.budgets import RedisBudgetClient
from egress_guard.errors import StateUnavailableError

s = Settings.load()
r = redis.Redis(host=s.redis_host, port=s.redis_port, username=s.redis_username, password=s.redis_password, decode_responses=True, socket_connect_timeout=1.0, socket_timeout=1.0)
bc = RedisBudgetClient(r)
try:
    bc.reserve_http(project_id='p1', user_id='u1', host='a.example', port=443, byte_count=10)
    raise AssertionError('Expected StateUnavailableError when Redis is stopped')
except StateUnavailableError:
    pass
try:
    bc.acquire_lease(project_id='p1', user_id='u1', target_hp=('a.example', 443), kind='http')
    raise AssertionError('Expected StateUnavailableError when Redis is stopped')
except StateUnavailableError:
    pass
try:
    with urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health', timeout=3) as resp:
        raise AssertionError(f'Expected 503 health check, got {resp.status}')
except urllib.error.HTTPError as e:
    assert e.code == 503, e.code
print('STOP_FAIL_CLOSED_OK')
"""
            res = _run(["docker", "compose", "exec", "-T", "backend", "python", "-c", code])
            self.assertIn("STOP_FAIL_CLOSED_OK", res.stdout)
        finally:
            _run(["docker", "compose", "start", "redis"])
            _wait_healthy("breachlab-redis-1")

    def test_02_empty_redis_data_loss_fails_closed_until_hydrated_and_preserves_stop_all(self) -> None:
        # Spin up an isolated empty Redis container (simulates lost AOF/volume after restart)
        # sharing the exact entrypoint ACL script and attached ONLY to app_internal_net.
        redis_img = _run(["docker", "inspect", "breachlab-redis-1", "--format", "{{.Config.Image}}"]).stdout.strip()
        proxy_pw = (ROOT / "secrets" / "redis_proxy_password").read_text(encoding="utf-8").strip()
        app_pw = (ROOT / "secrets" / "redis_password").read_text(encoding="utf-8").strip()

        _run(["docker", "rm", "-f", EMPTY_REDIS_NAME], check=False)
        _run(
            [
                "docker",
                "run",
                "-d",
                "--name",
                EMPTY_REDIS_NAME,
                "--network",
                "breachlab_app_internal_net",
                "--read-only",
                "--cap-drop",
                "ALL",
                "--security-opt",
                "no-new-privileges:true",
                "--tmpfs",
                "/tmp:size=16m,mode=0700,uid=1000,gid=1000",
                "--tmpfs",
                "/data:size=16m,mode=0700,uid=1000,gid=1000",
                "--user",
                "1000:1000",
                "-v",
                f"{ROOT / 'docker/redis/entrypoint.sh'}:/usr/local/bin/redis-entrypoint.sh:ro",
                "-v",
                f"{ROOT / 'secrets/redis_password'}:/run/secrets/redis_password:ro",
                "-v",
                f"{ROOT / 'secrets/redis_proxy_password'}:/run/secrets/redis_proxy_password:ro",
                "--entrypoint",
                "/bin/sh",
                redis_img,
                "/usr/local/bin/redis-entrypoint.sh",
            ]
        )
        try:
            empty_ip = _run(
                [
                    "docker",
                    "inspect",
                    EMPTY_REDIS_NAME,
                    "--format",
                    "{{(index .NetworkSettings.Networks \"breachlab_app_internal_net\").IPAddress}}",
                ]
            ).stdout.strip()

            proj_id = str(uuid.uuid4())
            admin_id = str(uuid.uuid4())
            _psql_super(
                f"""
                INSERT INTO public.users (id, email, password_hash, platform_role, status)
                VALUES ('{admin_id}', 'empty-r@test.local', 'h', 'admin', 'active');
                INSERT INTO public.projects (id, slug, name, status, scope_hash, created_by)
                VALUES ('{proj_id}', 'empty-r-proj', 'Empty Redis Test', 'active', repeat('a', 64), '{admin_id}');
                """
            )

            code = f"""
import os, time, redis
from sqlalchemy import text
from app.config import Settings
from app.db.session import DatabaseConfig, build_engine
from app.services.budgets import RedisBudgetClient, hydrate_global_and_projects_to_redis
from egress_guard.errors import KillSwitchActiveError, StateUnavailableError

s = Settings.load()
engine = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, '{TEST_DB}', s.postgres_user, s.postgres_password))
for _ in range(20):
    try:
        r_app = redis.Redis(host='{empty_ip}', port=6379, username='breachlab_app', password=os.environ['APP_PW'], decode_responses=True, socket_timeout=2.0)
        if r_app.ping(): break
    except Exception:
        time.sleep(0.2)
r_proxy = redis.Redis(host='{empty_ip}', port=6379, username='breachlab_proxy', password=os.environ['PROXY_PW'], decode_responses=True, socket_timeout=2.0)
bc = RedisBudgetClient(r_proxy)

# 1. Completely empty Redis (data loss) -> fail closed!
for fn in (
    lambda: bc.reserve_http(project_id='{proj_id}', user_id='u1', host='a.example', port=443, byte_count=10),
    lambda: bc.acquire_lease(project_id='{proj_id}', user_id='u1', target_hp=('a.example', 443), kind='http'),
):
    try:
        fn()
        raise AssertionError('Expected fail-closed error on empty Redis')
    except (KillSwitchActiveError, StateUnavailableError):
        pass

# 2. Even if kill_switch exists as '0' without bcfg:global -> STILL fail closed!
r_app.set('global:kill_switch', '0')
r_app.set('proj:{proj_id}:kill_switch', '0')
try:
    bc.reserve_http(project_id='{proj_id}', user_id='u1', host='a.example', port=443, byte_count=10)
    raise AssertionError('Expected StateUnavailableError without bcfg:global')
except StateUnavailableError:
    pass

# 3. Hydrate from PostgreSQL -> requests resume cleanly!
hydrate_global_and_projects_to_redis(engine, r_app)
assert bc.reserve_http(project_id='{proj_id}', user_id='u1', host='a.example', port=443, byte_count=10).allowed is True

# 4. If Global Stop-All was engaged in PostgreSQL before Redis wiped, hydration restores STOP ('1')!
with engine.begin() as conn:
    conn.execute(text("UPDATE public.kill_switch_state SET stopped = true WHERE scope_key = 'global'"))
r_app.flushdb() if False else [r_app.delete(k) for k in list(r_app.scan_iter('*'))]
hydrate_global_and_projects_to_redis(engine, r_app)
assert r_app.get('global:kill_switch') == '1'
try:
    bc.reserve_http(project_id='{proj_id}', user_id='u1', host='a.example', port=443, byte_count=10)
    raise AssertionError('Expected KillSwitchActiveError after hydrating stopped DB')
except KillSwitchActiveError:
    pass
r_proxy.close(); r_app.close(); engine.dispose()
print('EMPTY_REDIS_FAIL_CLOSED_OK')
"""
            res = _run(
                [
                    "docker",
                    "compose",
                    "exec",
                    "-T",
                    "-e",
                    f"APP_PW={app_pw}",
                    "-e",
                    f"PROXY_PW={proxy_pw}",
                    "backend",
                    "python",
                    "-c",
                    code,
                ]
            )
            self.assertIn("EMPTY_REDIS_FAIL_CLOSED_OK", res.stdout)
        finally:
            _run(["docker", "rm", "-f", EMPTY_REDIS_NAME], check=False)


if __name__ == "__main__":
    unittest.main()
