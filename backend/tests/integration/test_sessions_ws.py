"""Integration tests for Task 4: HTTP/WS CSRF & Origin, session rotation/TTLs/eviction,
<= 5 s WS revocation close, generic error contract, and fail-closed DB/Redis outage.

Uses an isolated temp database (`breachlab_task4_test`) and launches the real unmodified
`create_app()` over local uvicorn inside the backend container — ZERO test-only login routes.
"""

from __future__ import annotations

import json
import subprocess
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TEST_DB = "breachlab_task4_test"


def _run(cmd: list[str], *, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        cwd=str(ROOT),
        input=input_text,
        capture_output=True,
        text=True,
        check=False,
    )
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


class Task4SessionsAndWebSocketTests(unittest.TestCase):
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
                "-e",
                f"POSTGRES_DB={TEST_DB}",
                "migrator",
                "alembic",
                "upgrade",
                "head",
            ]
        )

        cls.user_a = str(uuid.uuid4())
        cls.user_b = str(uuid.uuid4())
        cls.admin_id = str(uuid.uuid4())
        cls.proj_a = str(uuid.uuid4())
        cls.proj_b = str(uuid.uuid4())
        _psql_super(
            f"""
            INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES
                ('{cls.admin_id}', 'admin@t4.local', 'h', 'admin', 'active'),
                ('{cls.user_a}', 'alice@t4.local', 'h', 'standard', 'active'),
                ('{cls.user_b}', 'bob@t4.local', 'h', 'standard', 'active');

            INSERT INTO public.projects (id, slug, name, status, scope_hash, created_by) VALUES
                ('{cls.proj_a}', 't4-alpha', 'T4 Alpha', 'active', repeat('a', 64), '{cls.admin_id}'),
                ('{cls.proj_b}', 't4-bravo', 'T4 Bravo', 'active', repeat('b', 64), '{cls.admin_id}');

            INSERT INTO public.project_members (project_id, user_id, role) VALUES
                ('{cls.proj_a}', '{cls.user_a}', 'project_owner'),
                ('{cls.proj_b}', '{cls.user_b}', 'project_owner');
            """
        )

    @classmethod
    def tearDownClass(cls) -> None:
        _psql_super(
            f"""
            SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{TEST_DB}' AND pid <> pg_backend_pid();
            DROP DATABASE IF EXISTS {TEST_DB};
            """,
            db="postgres",
            check=False,
        )

    def test_no_test_login_route_on_running_app(self) -> None:
        code = """
import json
from app.main import app
paths = sorted({getattr(r, 'path', '') for r in app.routes})
forbidden = [p for p in paths if 'test' in p.lower() or 'debug' in p.lower() or 'login' in p.lower()]
assert not forbidden, f'Unexpected route(s): {forbidden}'
print(json.dumps(paths))
"""
        res = _run_in_backend(code)
        paths = json.loads(res.stdout.strip().splitlines()[-1])
        self.assertIn("/api/v1/health", paths)
        self.assertIn("/api/v1/me/sessions", paths)
        self.assertIn("/ws", paths)

    def test_http_csrf_origin_rotation_expiry_eviction_ws_and_fail_closed(self) -> None:
        # Runs inside backend container against isolated TEST_DB and real Redis + uvicorn on 127.0.0.1.
        code = f"""
import asyncio
import dataclasses
import http.client
import json
import threading
import time
import uuid
from datetime import timedelta

import redis
import uvicorn
import websockets
from websockets.exceptions import InvalidHandshake
from sqlalchemy import text

from app.config import Settings
from app.db.rls import set_rls_context
from app.db.session import DatabaseConfig, build_engine
from app.main import create_app
from app.schemas.errors import AppError
from app.services.sessions import (
    SESSION_COOKIE_HTTPS,
    create_session,
    require_fresh_step_up,
    revoke_all_user_sessions,
    rotate_session,
    utc_now,
    validate_session,
)

settings = Settings.load()
allowed_origin = settings.allowed_origins[0]
db_cfg = DatabaseConfig(
    host=settings.postgres_host,
    port=settings.postgres_port,
    dbname='{TEST_DB}',
    user=settings.postgres_user,
    password=settings.postgres_password,
)
engine = build_engine(db_cfg, pool_size=6, max_overflow=4)
rclient = redis.Redis(
    host=settings.redis_host,
    port=settings.redis_port,
    username=settings.redis_username,
    password=settings.redis_password,
    decode_responses=True,
)
test_settings = dataclasses.replace(settings, postgres_db='{TEST_DB}')
app = create_app(settings_override=test_settings)

port = 18081
config = uvicorn.Config(app, host='127.0.0.1', port=port, log_level='error', ws='websockets')
server = uvicorn.Server(config)
t = threading.Thread(target=server.run, daemon=True)
t.start()
for _ in range(50):
    if server.started:
        break
    time.sleep(0.1)
assert server.started, 'Test uvicorn server failed to start'

def http_req(method, path, headers=None):
    c = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    c.request(method, path, headers=headers or {{}})
    r = c.getresponse()
    body = r.read().decode('utf-8')
    c.close()
    return r.status, json.loads(body)

try:
    user_a = uuid.UUID('{self.user_a}')
    user_b = uuid.UUID('{self.user_b}')
    proj_a = '{self.proj_a}'
    proj_b = '{self.proj_b}'

    # 1. Unauthenticated access -> 401 ErrorResponse.
    st, data = http_req('GET', '/api/v1/me/sessions')
    assert st == 401 and data['error_code'] == 'UNAUTHENTICATED' and 'request_id' in data, (st, data)

    # 2. Issue real session for Alice (and verify raw token is NEVER stored in DB or Redis).
    with engine.begin() as conn:
        s1 = create_session(conn, rclient, user_id=user_a, platform_role='standard', state='active', salt=settings.session_hash_salt)
        s_b = create_session(conn, rclient, user_id=user_b, platform_role='standard', state='active', salt=settings.session_hash_salt)
        raw_db_hash = conn.execute(
            text('SELECT token_hash FROM public.sessions WHERE id = :sid'),
            {{'sid': str(s1.session_id)}},
        ).scalar_one().strip()
    assert raw_db_hash != s1.session_token and len(raw_db_hash) == 64
    assert rclient.get('sess:' + s1.session_token) is None
    assert rclient.get('sess:' + raw_db_hash) is not None

    cookie_hdr = f'{{SESSION_COOKIE_HTTPS}}={{s1.session_token}}'
    st, data = http_req('GET', '/api/v1/me/sessions', {{'Cookie': cookie_hdr}})
    assert st == 200 and len(data['sessions']) == 1

    # 3. HTTP CSRF & Origin enforcement.
    # Missing CSRF token -> 403 CSRF_INVALID.
    st, d = http_req('DELETE', f'/api/v1/me/sessions/{{s1.session_id}}', {{'Cookie': cookie_hdr, 'Origin': allowed_origin}})
    assert st == 403 and d['error_code'] == 'CSRF_INVALID', (st, d)
    # Wrong CSRF token -> 403 CSRF_INVALID.
    st, d = http_req('DELETE', f'/api/v1/me/sessions/{{s1.session_id}}', {{'Cookie': cookie_hdr, 'Origin': allowed_origin, 'X-CSRF-Token': 'wrong'}})
    assert st == 403 and d['error_code'] == 'CSRF_INVALID', (st, d)
    # Missing Origin/Referer -> 403 CSRF_INVALID.
    st, d = http_req('DELETE', f'/api/v1/me/sessions/{{s1.session_id}}', {{'Cookie': cookie_hdr, 'X-CSRF-Token': s1.csrf_token}})
    assert st == 403 and d['error_code'] == 'CSRF_INVALID', (st, d)
    # Wrong Origin -> 403 CSRF_INVALID.
    st, d = http_req('DELETE', f'/api/v1/me/sessions/{{s1.session_id}}', {{'Cookie': cookie_hdr, 'Origin': 'https://evil.example', 'X-CSRF-Token': s1.csrf_token}})
    assert st == 403 and d['error_code'] == 'CSRF_INVALID', (st, d)
    # Cross-user session ID -> 404 NOT_FOUND (no enumeration).
    st, d = http_req('DELETE', f'/api/v1/me/sessions/{{s_b.session_id}}', {{'Cookie': cookie_hdr, 'Origin': allowed_origin, 'X-CSRF-Token': s1.csrf_token}})
    assert st == 404 and d['error_code'] == 'NOT_FOUND', (st, d)
    # Malformed UUID -> 422 VALIDATION_ERROR (no traceback, no raw input echoed).
    st, d = http_req('DELETE', '/api/v1/me/sessions/not-a-valid-uuid-secret', {{'Cookie': cookie_hdr, 'Origin': allowed_origin, 'X-CSRF-Token': s1.csrf_token}})
    assert st == 422 and d['error_code'] == 'VALIDATION_ERROR'
    assert 'Traceback' not in json.dumps(d) and 'not-a-valid-uuid-secret' not in json.dumps(d)

    # 4. Session ID rotation + old token immediately invalid.
    with engine.begin() as conn:
        active_s1 = validate_session(conn, rclient, session_token=s1.session_token, salt=settings.session_hash_salt)
        s_rot = rotate_session(conn, rclient, current_session=active_s1, salt=settings.session_hash_salt, mark_mfa_verified=True, mark_step_up=True)
    assert s_rot.session_id != s1.session_id and s_rot.session_token != s1.session_token and s_rot.csrf_token != s1.csrf_token
    st, _ = http_req('GET', '/api/v1/me/sessions', {{'Cookie': cookie_hdr}})
    assert st == 401
    rot_cookie = f'{{SESSION_COOKIE_HTTPS}}={{s_rot.session_token}}'
    st, _ = http_req('GET', '/api/v1/me/sessions', {{'Cookie': rot_cookie}})
    assert st == 200

    # 5. Idle (30 min), absolute (12 h), step-up (10 min), and enrollment_only checks.
    now = utc_now()
    with engine.begin() as conn:
        s_idle = create_session(conn, rclient, user_id=user_a, platform_role='standard', state='active', salt=settings.session_hash_salt, step_up_at=now - timedelta(minutes=11))
        # Stale step-up -> 403 STEP_UP_REQUIRED.
        a_idle = validate_session(conn, rclient, session_token=s_idle.session_token, salt=settings.session_hash_salt, now=now)
        try:
            require_fresh_step_up(a_idle, now=now)
            raise AssertionError('Expected STEP_UP_REQUIRED')
        except AppError as e:
            assert e.status_code == 403 and e.error_code == 'STEP_UP_REQUIRED'
        # Idle timeout (31 min).
        try:
            validate_session(conn, rclient, session_token=s_idle.session_token, salt=settings.session_hash_salt, now=now + timedelta(minutes=31))
            raise AssertionError('Expected idle timeout')
        except AppError as e:
            assert e.status_code == 401 and e.error_code == 'SESSION_EXPIRED'

        # Absolute timeout (12 h).
        s_abs = create_session(conn, rclient, user_id=user_a, platform_role='standard', state='active', salt=settings.session_hash_salt, now=now)
        try:
            validate_session(conn, rclient, session_token=s_abs.session_token, salt=settings.session_hash_salt, now=now + timedelta(hours=12, seconds=1))
            raise AssertionError('Expected absolute timeout')
        except AppError as e:
            assert e.status_code == 401 and e.error_code == 'SESSION_EXPIRED'

        # Enrollment-only gate -> 403 MFA_REQUIRED.
        s_enr = create_session(conn, rclient, user_id=user_a, platform_role='standard', state='enrollment_only', salt=settings.session_hash_salt)
    st, d = http_req('GET', '/api/v1/me/sessions', {{'Cookie': f'{{SESSION_COOKIE_HTTPS}}={{s_enr.session_token}}'}})
    assert st == 403 and d['error_code'] == 'MFA_REQUIRED', (st, d)

    # 6. Max 5 concurrent sessions: 6th evicts oldest (with audit event).
    with engine.begin() as conn:
        revoke_all_user_sessions(conn, rclient, target_user_id=user_a, actor_user_id=user_a, actor_role='standard', reason='test_reset')
        issued = []
        for _ in range(6):
            issued.append(create_session(conn, rclient, user_id=user_a, platform_role='standard', state='active', salt=settings.session_hash_salt))
    assert issued[5].evicted_session_ids == (issued[0].session_id,)
    # Oldest (#0) rejected with 401; #1..#5 active.
    st, _ = http_req('GET', '/api/v1/me/sessions', {{'Cookie': f'{{SESSION_COOKIE_HTTPS}}={{issued[0].session_token}}'}})
    assert st == 401
    for s in issued[1:]:
        st, _ = http_req('GET', '/api/v1/me/sessions', {{'Cookie': f'{{SESSION_COOKIE_HTTPS}}={{s.session_token}}'}})
        assert st == 200
    with engine.begin() as conn:
        set_rls_context(conn, platform_role='admin')
        ev_cnt = conn.execute(
            text("SELECT count(*) FROM public.audit_events WHERE action = 'session.evicted' AND target_resource_id = :sid"),
            {{'sid': str(issued[0].session_id)}},
        ).scalar_one()
    assert ev_cnt == 1

    # 7. WebSocket tests (query-string CSRF rejected, Origin checked, first-frame CSRF, 4403 rooms, <= 5 s revoke close).
    ws_sess = issued[5]
    ws_headers = {{'Cookie': f'{{SESSION_COOKIE_HTTPS}}={{ws_sess.session_token}}'}}

    async def run_ws_checks():
        base_url = f'ws://127.0.0.1:{{port}}/ws'
        # (a) Query-string CSRF forbidden.
        for qs in ('?csrf=abc', '?csrf_token=' + ws_sess.csrf_token, '?token=xyz'):
            try:
                async with websockets.connect(base_url + qs, additional_headers={{**ws_headers, 'Origin': allowed_origin}}) as ws:
                    raise AssertionError(f'WS query string {{qs}} must be rejected')
            except InvalidHandshake:
                pass
        # (b) Missing Origin rejected.
        try:
            async with websockets.connect(base_url, additional_headers=ws_headers) as ws:
                raise AssertionError('WS missing Origin must be rejected')
        except InvalidHandshake:
            pass
        # (c) Wrong Origin rejected.
        try:
            async with websockets.connect(base_url, additional_headers={{**ws_headers, 'Origin': 'https://evil.example'}}) as ws:
                raise AssertionError('WS wrong Origin must be rejected')
        except InvalidHandshake:
            pass
        # (d) Wrong first-frame CSRF -> closed 4403.
        async with websockets.connect(base_url, additional_headers={{**ws_headers, 'Origin': allowed_origin}}) as ws:
            await ws.send(json.dumps({{'action': 'auth', 'csrf_token': 'bad'}}))
            try:
                await asyncio.wait_for(ws.recv(), timeout=2.0)
                raise AssertionError('Expected 4403 close on bad CSRF')
            except websockets.ConnectionClosed as cc:
                assert cc.code == 4403, cc.code
        # (e) Unauthorized room (project_b & admin:audit) -> closed 4403.
        for bad_room in (f'project:{{proj_b}}', 'admin:audit'):
            async with websockets.connect(base_url, additional_headers={{**ws_headers, 'Origin': allowed_origin}}) as ws:
                await ws.send(json.dumps({{'action': 'auth', 'csrf_token': ws_sess.csrf_token}}))
                ack = json.loads(await asyncio.wait_for(ws.recv(), timeout=2.0))
                assert ack['type'] == 'auth.ok'
                await ws.send(json.dumps({{'action': 'subscribe', 'channel': bad_room}}))
                try:
                    await asyncio.wait_for(ws.recv(), timeout=2.0)
                    raise AssertionError(f'Expected 4403 close on {{bad_room}}')
                except websockets.ConnectionClosed as cc:
                    assert cc.code == 4403, cc.code
        # (f) Authorized room + HTTP revoke closes WS in <= 5 s (code 4401).
        async with websockets.connect(base_url, additional_headers={{**ws_headers, 'Origin': allowed_origin}}) as ws:
            await ws.send(json.dumps({{'action': 'auth', 'csrf_token': ws_sess.csrf_token}}))
            ack = json.loads(await asyncio.wait_for(ws.recv(), timeout=2.0))
            assert ack['type'] == 'auth.ok'
            await ws.send(json.dumps({{'action': 'subscribe', 'channel': f'project:{{proj_a}}'}}))
            sub = json.loads(await asyncio.wait_for(ws.recv(), timeout=2.0))
            assert sub == {{'type': 'subscribed', 'channel': f'project:{{proj_a}}'}}

            t0 = time.monotonic()
            st, _ = await asyncio.to_thread(
                http_req,
                'DELETE',
                f'/api/v1/me/sessions/{{ws_sess.session_id}}',
                {{'Cookie': ws_headers['Cookie'], 'Origin': allowed_origin, 'X-CSRF-Token': ws_sess.csrf_token}},
            )
            assert st == 200
            try:
                await asyncio.wait_for(ws.recv(), timeout=5.0)
                raise AssertionError('Expected WS close after revocation')
            except websockets.ConnectionClosed as cc:
                elapsed = time.monotonic() - t0
                assert cc.code == 4401, cc.code
                assert elapsed <= 5.0, f'Revocation close took {{elapsed:.2f}}s (> 5s)'

        # (g) Oversized WS frame (> 256 KB) -> closed 1009.
        big_sess = issued[4]
        async with websockets.connect(
            base_url,
            additional_headers={{'Cookie': f'{{SESSION_COOKIE_HTTPS}}={{big_sess.session_token}}', 'Origin': allowed_origin}},
            max_size=1024 * 1024,
        ) as ws:
            await ws.send(json.dumps({{'action': 'auth', 'csrf_token': big_sess.csrf_token}}))
            await asyncio.wait_for(ws.recv(), timeout=2.0)
            await ws.send('x' * 300_000)
            try:
                await asyncio.wait_for(ws.recv(), timeout=2.0)
                raise AssertionError('Expected 1009 close on oversized frame')
            except websockets.ConnectionClosed as cc:
                assert cc.code == 1009, cc.code

    asyncio.run(run_ws_checks())

    # 8. Fail-closed when Redis or PostgreSQL is unreachable (isolated uvicorn instances).
    def check_outage(override_settings, port_num, cookie_val):
        bad_app = create_app(settings_override=override_settings)
        srv = uvicorn.Server(uvicorn.Config(bad_app, host='127.0.0.1', port=port_num, log_level='error', ws='websockets'))
        th = threading.Thread(target=srv.run, daemon=True)
        th.start()
        for _ in range(40):
            if srv.started:
                break
            time.sleep(0.1)
        try:
            c = http.client.HTTPConnection('127.0.0.1', port_num, timeout=5)
            c.request('GET', '/api/v1/me/sessions', headers={{'Cookie': f'{{SESSION_COOKIE_HTTPS}}={{cookie_val}}'}})
            r = c.getresponse()
            body = json.loads(r.read().decode('utf-8'))
            c.close()
            assert r.status == 503 and body['error_code'] == 'SERVICE_UNAVAILABLE', (r.status, body)
            assert 'Traceback' not in json.dumps(body) and '127.0.0.1' not in json.dumps(body)
        finally:
            srv.should_exit = True
            th.join(timeout=5)

    valid_tok = issued[3].session_token
    check_outage(dataclasses.replace(test_settings, redis_port=1), 18082, valid_tok)
    check_outage(dataclasses.replace(test_settings, postgres_port=1), 18083, valid_tok)

    # 9. Unhandled exception never leaks internals or stack traces.
    from fastapi import APIRouter
    boom_app = create_app(settings_override=test_settings)
    boom_router = APIRouter()
    @boom_router.get('/_boom')
    def _boom():
        raise RuntimeError('SECRET_DSN=postgres://admin:pw@172.30.13.5/db')
    boom_app.include_router(boom_router)
    bsrv = uvicorn.Server(uvicorn.Config(boom_app, host='127.0.0.1', port=18084, log_level='critical'))
    bt = threading.Thread(target=bsrv.run, daemon=True)
    bt.start()
    for _ in range(40):
        if bsrv.started:
            break
        time.sleep(0.1)
    try:
        c = http.client.HTTPConnection('127.0.0.1', 18084, timeout=5)
        c.request('GET', '/_boom')
        r = c.getresponse()
        body = r.read().decode('utf-8')
        c.close()
        parsed = json.loads(body)
        assert r.status == 500 and parsed['error_code'] == 'INTERNAL_ERROR'
        assert 'SECRET_DSN' not in body and '172.30.13.5' not in body and 'Traceback' not in body
    finally:
        bsrv.should_exit = True
        bt.join(timeout=5)

    print('TASK4_ALL_CHECKS_PASSED')
finally:
    server.should_exit = True
    t.join(timeout=5)
    rclient.close()
    engine.dispose()
"""
        res = _run_in_backend(code)
        self.assertIn("TASK4_ALL_CHECKS_PASSED", res.stdout)


if __name__ == "__main__":
    unittest.main()
