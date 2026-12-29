"""Exact re-review failing tests for audit routes and external checkpoint exporter (findings 8, 9, 12)."""

from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TEST_DB = "breachlab_audit_rereview_test"


def _run(cmd: list[str], *, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=str(ROOT), input=input_text, capture_output=True, text=True, check=False)
    if check and proc.returncode != 0:
        raise AssertionError(
            f"Command failed (rc={proc.returncode}): {cmd[:8]}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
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


def _run_in_backend(python_code: str, *, db: str = TEST_DB) -> subprocess.CompletedProcess[str]:
    return _run(
        [
            "docker",
            "compose",
            "exec",
            "-T",
            "-e",
            f"POSTGRES_DB={db}",
            "backend",
            "python",
            "-c",
            python_code,
        ]
    )


def _harness(body: str) -> str:
    return f"""
import dataclasses
import http.client
import json
import tempfile
import threading
import time
import uuid
from pathlib import Path

import redis
import uvicorn
from sqlalchemy import text

from app.config import Settings
from app.crypto.passwords import hash_password
from app.crypto.totp import current_totp_step, totp_code_for_step
from app.db.rls import set_rls_context
from app.db.session import DatabaseConfig, build_engine
from app.main import create_app
from app.services.audit import (
    AuditEventInput,
    append_audit_event,
    verify_against_external_checkpoint,
    verify_audit_chain,
)
from app.services.sessions import SESSION_COOKIE_HTTPS
from app.workers.audit_checkpoint_exporter import AppendOnlyFileCheckpointSink, export_signed_checkpoint

settings = Settings.load()
allowed_origin = settings.allowed_origins[0]
db_cfg = DatabaseConfig(
    host=settings.postgres_host,
    port=settings.postgres_port,
    dbname='{TEST_DB}',
    user=settings.postgres_user,
    password=settings.postgres_password,
)
engine = build_engine(db_cfg, pool_size=8, max_overflow=4)
rclient = redis.Redis(
    host=settings.redis_host,
    port=settings.redis_port,
    username=settings.redis_username,
    password=settings.redis_password,
    decode_responses=True,
)
test_settings = dataclasses.replace(settings, postgres_db='{TEST_DB}')

def start_srv(port_num=18111):
    app_obj = create_app(settings_override=test_settings)
    srv = uvicorn.Server(uvicorn.Config(app_obj, host='127.0.0.1', port=port_num, log_level='critical', ws='websockets'))
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    for _ in range(50):
        if srv.started:
            break
        time.sleep(0.05)
    assert srv.started
    return srv, th

def stop_srv(srv, th):
    srv.should_exit = True
    th.join(timeout=5)

def req(port_num, method, path, *, headers=None, payload=None):
    hdrs = {{'Origin': allowed_origin}}
    if headers:
        hdrs.update(headers)
    body = json.dumps(payload).encode('utf-8') if payload is not None else None
    if body is not None:
        hdrs.setdefault('Content-Type', 'application/json')
    c = http.client.HTTPConnection('127.0.0.1', port_num, timeout=15)
    c.request(method, path, body=body, headers=hdrs)
    r = c.getresponse()
    raw = r.read().decode('utf-8')
    sc = r.getheader('Set-Cookie') or ''
    c.close()
    tok = sc.split(f'{{SESSION_COOKIE_HTTPS}}=', 1)[1].split(';', 1)[0] if f'{{SESSION_COOKIE_HTTPS}}=' in sc else None
    return r.status, json.loads(raw), tok

def clear_auth_rl():
    for k in rclient.scan_iter('auth_rl:*'):
        rclient.delete(k)

try:
{body}
finally:
    engine.dispose()
    rclient.close()
"""


class AuditReReviewFindingsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _psql_super(f"DROP DATABASE IF EXISTS {TEST_DB};", db="postgres")
        _psql_super(f"CREATE DATABASE {TEST_DB};", db="postgres")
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
        _psql_super(
            f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{TEST_DB}' AND pid <> pg_backend_pid();",
            db="postgres",
            check=False,
        )
        _psql_super(f"DROP DATABASE IF EXISTS {TEST_DB};", db="postgres", check=False)

    def test_a1_verify_against_external_checkpoint_fails_on_genesis_seq0_checkpoint(self) -> None:
        code = _harness(
            """
    with tempfile.TemporaryDirectory() as td:
        cp0 = export_signed_checkpoint(
            engine,
            hmac_key=settings.audit_hmac_key,
            sink=AppendOnlyFileCheckpointSink(Path(td) / "cp"),
            hmac_salt=settings.audit_hmac_key,
        )
    with engine.begin() as conn:
        set_rls_context(conn, platform_role="admin")
        res = verify_against_external_checkpoint(conn, cp0, hmac_key=settings.audit_hmac_key)
        assert res.integrity_status == "OK", f"Expected OK for valid genesis checkpoint, got {res}"
    print("PASS")
"""
        )
        self.assertIn("PASS", _run_in_backend(code).stdout)

    def test_a2_failed_external_export_leaves_committed_checkpoint_and_breaks_retry(self) -> None:
        code = _harness(
            """
    with engine.begin() as conn:
        append_audit_event(conn, AuditEventInput(actor_role="admin", action="test.seed", target_resource_type="audit", outcome="success"))
        set_rls_context(conn, platform_role="admin")
        head_seq = verify_audit_chain(conn).head_seq_no

    class _FailSink:
        def write_checkpoint(self, cp):
            raise OSError("transient sink failure")

    try:
        export_signed_checkpoint(engine, hmac_key=settings.audit_hmac_key, sink=_FailSink(), hmac_salt=settings.audit_hmac_key)
    except OSError:
        pass
    with engine.begin() as conn:
        committed = conn.execute(text("SELECT count(*) FROM public.audit_checkpoints WHERE seq_no = :s"), {"s": head_seq}).scalar_one()
    assert committed == 0, f"audit_checkpoints committed seq_no={head_seq} even though external sink failed"
    print("PASS")
"""
        )
        self.assertIn("PASS", _run_in_backend(code).stdout)

    def test_a3_audit_export_mixed_naive_and_aware_datetimes_returns_422_not_500(self) -> None:
        code = _harness(
            """
    srv, th = start_srv(18111)
    try:
        pw = 'ValidPass-123456!'
        uid = uuid.uuid4()
        email = f'adm-{uid}@rereview.local'
        with engine.begin() as conn:
            conn.execute(
                text("INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES (:id, :email, :ph, 'admin', 'active')"),
                {'id': str(uid), 'email': email, 'ph': hash_password(pw)},
            )
        clear_auth_rl()
        st, d, tok = req(18111, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': pw})
        assert st == 200 and d['state'] == 'enrollment_only', (st, d)
        h = {'Cookie': f'{SESSION_COOKIE_HTTPS}={tok}', 'X-CSRF-Token': d['csrf_token']}
        st, b, _ = req(18111, 'POST', '/api/v1/auth/mfa/enroll/begin', headers=h)
        assert st == 200
        code_totp = totp_code_for_step(b['secret'], current_totp_step(time.time()))
        st, c, new_tok = req(18111, 'POST', '/api/v1/auth/mfa/enroll/confirm', headers=h, payload={'code': code_totp})
        assert st == 200 and c['state'] == 'active', (st, c)
        admin_headers = {'Cookie': f'{SESSION_COOKIE_HTTPS}={new_tok}', 'X-CSRF-Token': c['csrf_token']}

        st, body, _ = req(
            18111,
            "POST",
            "/api/v1/audit/export",
            headers=admin_headers,
            payload={"since": "2026-12-28T00:00:00", "until": "2026-12-28T01:00:00Z"},
        )
        assert st == 422, f"Expected 422 VALIDATION_ERROR, got status={st}, body={body}"
        print("PASS")
    finally:
        stop_srv(srv, th)
"""
        )
        self.assertIn("PASS", _run_in_backend(code).stdout)


if __name__ == "__main__":
    unittest.main()
