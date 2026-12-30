"""Integration tests for Task 4: separate named tests covering HTTP/WS CSRF & Origin,
session rotation, idle/absolute/step-up expiry over HTTP, max-5 eviction, <= 5 s WS close
on single and revoke-all revocation, generic errors (incl. forced unhandled 500), and
fail-closed behavior when Redis or PostgreSQL is down.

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


def _backend_harness(body: str) -> str:
    """Wrap a focused test snippet with a clean test DB + live unmodified create_app() uvicorn server."""
    return f"""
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

def start_server(app_obj, port_num=18081):
    srv = uvicorn.Server(uvicorn.Config(app_obj, host='127.0.0.1', port=port_num, log_level='critical', ws='websockets'))
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    for _ in range(50):
        if srv.started:
            break
        time.sleep(0.05)
    assert srv.started, f'Test uvicorn failed on port {{port_num}}'
    return srv, th

def stop_server(srv, th):
    srv.should_exit = True
    th.join(timeout=5)

def http_req(port_num, method, path, headers=None, body=None):
    c = http.client.HTTPConnection('127.0.0.1', port_num, timeout=5)
    c.request(method, path, body=body, headers=headers or {{}})
    r = c.getresponse()
    raw = r.read().decode('utf-8')
    c.close()
    return r.status, raw, json.loads(raw)

def fresh_user(role='standard'):
    uid = uuid.uuid4()
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO public.users (id, email, password_hash, platform_role, status) "
                "VALUES (:id, :email, 'h', :role, 'active')"
            ),
            {{'id': str(uid), 'email': f'{{uid}}@t4.local', 'role': role}},
        )
    return uid

try:
{body}
finally:
    rclient.close()
    engine.dispose()
"""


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

        cls.admin_id = str(uuid.uuid4())
        cls.proj_a = str(uuid.uuid4())
        cls.proj_b = str(uuid.uuid4())
        _psql_super(
            f"""
            INSERT INTO public.users (id, email, password_hash, platform_role, status)
            VALUES ('{cls.admin_id}', 'admin@t4.local', 'h', 'admin', 'active');

            INSERT INTO public.projects (id, slug, name, status, scope_hash, created_by) VALUES
                ('{cls.proj_a}', 't4-alpha', 'T4 Alpha', 'active', repeat('a', 64), '{cls.admin_id}'),
                ('{cls.proj_b}', 't4-bravo', 'T4 Bravo', 'active', repeat('b', 64), '{cls.admin_id}');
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

    def test_no_test_or_debug_routes_on_running_app(self) -> None:
        code = """
import json
from app.main import app
paths = sorted({getattr(r, 'path', '') for r in app.routes})
forbidden = [p for p in paths if 'test' in p.lower() or 'debug' in p.lower() or 'mock' in p.lower()]
assert not forbidden, f'Unexpected route(s): {forbidden}'
print(json.dumps(paths))
"""
        res = _run_in_backend(code)
        paths = json.loads(res.stdout.strip().splitlines()[-1])
        self.assertIn("/api/v1/health", paths)
        self.assertIn("/api/v1/me/sessions", paths)
        self.assertIn("/ws", paths)

    def test_unauthenticated_and_raw_token_never_stored(self) -> None:
        body = """
    srv, th = start_server(create_app(settings_override=test_settings), 18081)
    try:
        st, _, data = http_req(18081, 'GET', '/api/v1/me/sessions')
        assert st == 401 and data['error_code'] == 'UNAUTHENTICATED' and 'request_id' in data, (st, data)

        uid = fresh_user()
        with engine.begin() as conn:
            s = create_session(conn, rclient, user_id=uid, platform_role='standard', state='active', salt=settings.session_hash_salt)
            db_hash = conn.execute(text('SELECT token_hash FROM public.sessions WHERE id = :sid'), {'sid': str(s.session_id)}).scalar_one().strip()
        assert db_hash != s.session_token and len(db_hash) == 64
        assert rclient.get('sess:' + s.session_token) is None
        assert rclient.get('sess:' + db_hash) is not None
        print('PASS')
    finally:
        stop_server(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_backend_harness(body)).stdout)

    def test_http_csrf_and_origin_enforcement(self) -> None:
        body = """
    srv, th = start_server(create_app(settings_override=test_settings), 18081)
    try:
        uid = fresh_user()
        with engine.begin() as conn:
            s = create_session(conn, rclient, user_id=uid, platform_role='standard', state='active', salt=settings.session_hash_salt)
        ck = f'{SESSION_COOKIE_HTTPS}={s.session_token}'
        for hdrs in (
            {'Cookie': ck, 'Origin': allowed_origin},
            {'Cookie': ck, 'Origin': allowed_origin, 'X-CSRF-Token': 'wrong'},
            {'Cookie': ck, 'X-CSRF-Token': s.csrf_token},
            {'Cookie': ck, 'Origin': 'https://evil.example', 'X-CSRF-Token': s.csrf_token},
        ):
            st, _, d = http_req(18081, 'DELETE', f'/api/v1/me/sessions/{s.session_id}', hdrs)
            assert st == 403 and d['error_code'] == 'CSRF_INVALID', (hdrs, st, d)
        st, _, d = http_req(18081, 'DELETE', f'/api/v1/me/sessions/{s.session_id}', {'Cookie': ck, 'Origin': allowed_origin, 'X-CSRF-Token': s.csrf_token})
        assert st == 200 and d['revoked'] is True
        print('PASS')
    finally:
        stop_server(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_backend_harness(body)).stdout)

    def test_cross_user_revoke_404_and_validation_sanitized(self) -> None:
        body = """
    srv, th = start_server(create_app(settings_override=test_settings), 18081)
    try:
        ua, ub = fresh_user(), fresh_user()
        with engine.begin() as conn:
            sa = create_session(conn, rclient, user_id=ua, platform_role='standard', state='active', salt=settings.session_hash_salt)
            sb = create_session(conn, rclient, user_id=ub, platform_role='standard', state='active', salt=settings.session_hash_salt)
        hdrs = {'Cookie': f'{SESSION_COOKIE_HTTPS}={sa.session_token}', 'Origin': allowed_origin, 'X-CSRF-Token': sa.csrf_token}
        st, _, d = http_req(18081, 'DELETE', f'/api/v1/me/sessions/{sb.session_id}', hdrs)
        assert st == 404 and d['error_code'] == 'NOT_FOUND', (st, d)
        st, raw, d = http_req(18081, 'DELETE', '/api/v1/me/sessions/not-a-valid-uuid-secret', hdrs)
        assert st == 422 and d['error_code'] == 'VALIDATION_ERROR'
        assert 'Traceback' not in raw and 'not-a-valid-uuid-secret' not in raw
        print('PASS')
    finally:
        stop_server(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_backend_harness(body)).stdout)

    def test_session_id_rotation_invalidates_old_cookie(self) -> None:
        body = """
    srv, th = start_server(create_app(settings_override=test_settings), 18081)
    try:
        uid = fresh_user()
        with engine.begin() as conn:
            s1 = create_session(conn, rclient, user_id=uid, platform_role='standard', state='active', salt=settings.session_hash_salt)
            active = validate_session(conn, rclient, session_token=s1.session_token, salt=settings.session_hash_salt)
            s2 = rotate_session(conn, rclient, current_session=active, salt=settings.session_hash_salt, mark_mfa_verified=True, mark_step_up=True)
        assert s2.session_id != s1.session_id and s2.session_token != s1.session_token and s2.csrf_token != s1.csrf_token
        st1, _, _ = http_req(18081, 'GET', '/api/v1/me/sessions', {'Cookie': f'{SESSION_COOKIE_HTTPS}={s1.session_token}'})
        st2, _, _ = http_req(18081, 'GET', '/api/v1/me/sessions', {'Cookie': f'{SESSION_COOKIE_HTTPS}={s2.session_token}'})
        assert st1 == 401 and st2 == 200
        print('PASS')
    finally:
        stop_server(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_backend_harness(body)).stdout)

    def test_idle_expiry_30min_over_http(self) -> None:
        body = """
    srv, th = start_server(create_app(settings_override=test_settings), 18081)
    try:
        uid = fresh_user()
        with engine.begin() as conn:
            s = create_session(conn, rclient, user_id=uid, platform_role='standard', state='active', salt=settings.session_hash_salt)
            # Backdate last_seen_at in PostgreSQL by 31 min to test real HTTP idle timeout enforcement.
            conn.execute(
                text("UPDATE public.sessions SET last_seen_at = now() - interval '31 minutes' WHERE id = :sid"),
                {'sid': str(s.session_id)},
            )
        st, _, d = http_req(18081, 'GET', '/api/v1/me/sessions', {'Cookie': f'{SESSION_COOKIE_HTTPS}={s.session_token}'})
        assert st == 401 and d['error_code'] == 'SESSION_EXPIRED', (st, d)
        with engine.begin() as conn:
            reason = conn.execute(text('SELECT revoke_reason FROM public.sessions WHERE id = :sid'), {'sid': str(s.session_id)}).scalar_one()
        assert reason == 'idle_timeout', reason
        print('PASS')
    finally:
        stop_server(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_backend_harness(body)).stdout)

    def test_absolute_expiry_12h_over_http(self) -> None:
        body = """
    srv, th = start_server(create_app(settings_override=test_settings), 18081)
    try:
        uid = fresh_user()
        with engine.begin() as conn:
            s = create_session(conn, rclient, user_id=uid, platform_role='standard', state='active', salt=settings.session_hash_salt)
            # Backdate expires_at past now to test real HTTP absolute timeout enforcement.
            conn.execute(
                text("UPDATE public.sessions SET expires_at = now() - interval '1 second' WHERE id = :sid"),
                {'sid': str(s.session_id)},
            )
        st, _, d = http_req(18081, 'GET', '/api/v1/me/sessions', {'Cookie': f'{SESSION_COOKIE_HTTPS}={s.session_token}'})
        assert st == 401 and d['error_code'] == 'SESSION_EXPIRED', (st, d)
        with engine.begin() as conn:
            reason = conn.execute(text('SELECT revoke_reason FROM public.sessions WHERE id = :sid'), {'sid': str(s.session_id)}).scalar_one()
        assert reason == 'absolute_timeout', reason
        print('PASS')
    finally:
        stop_server(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_backend_harness(body)).stdout)

    def test_step_up_expiry_10min_and_enrollment_only_gate(self) -> None:
        body = """
    srv, th = start_server(create_app(settings_override=test_settings), 18081)
    try:
        uid = fresh_user()
        now = utc_now()
        with engine.begin() as conn:
            s_stale = create_session(conn, rclient, user_id=uid, platform_role='standard', state='active', salt=settings.session_hash_salt, step_up_at=now - timedelta(minutes=11))
            active = validate_session(conn, rclient, session_token=s_stale.session_token, salt=settings.session_hash_salt, now=now)
            try:
                require_fresh_step_up(active, now=now)
                raise AssertionError('Expected STEP_UP_REQUIRED')
            except AppError as e:
                assert e.status_code == 403 and e.error_code == 'STEP_UP_REQUIRED'

            s_enr = create_session(conn, rclient, user_id=uid, platform_role='standard', state='enrollment_only', salt=settings.session_hash_salt)
        st, _, d = http_req(18081, 'GET', '/api/v1/me/sessions', {'Cookie': f'{SESSION_COOKIE_HTTPS}={s_enr.session_token}'})
        assert st == 403 and d['error_code'] == 'MFA_REQUIRED', (st, d)
        print('PASS')
    finally:
        stop_server(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_backend_harness(body)).stdout)

    def test_max_5_concurrent_sessions_evicts_oldest_with_audit(self) -> None:
        body = """
    srv, th = start_server(create_app(settings_override=test_settings), 18081)
    try:
        uid = fresh_user()
        with engine.begin() as conn:
            issued = [
                create_session(conn, rclient, user_id=uid, platform_role='standard', state='active', salt=settings.session_hash_salt)
                for _ in range(6)
            ]
        assert issued[5].evicted_session_ids == (issued[0].session_id,)
        st0, _, _ = http_req(18081, 'GET', '/api/v1/me/sessions', {'Cookie': f'{SESSION_COOKIE_HTTPS}={issued[0].session_token}'})
        assert st0 == 401
        for s in issued[1:]:
            st, _, _ = http_req(18081, 'GET', '/api/v1/me/sessions', {'Cookie': f'{SESSION_COOKIE_HTTPS}={s.session_token}'})
            assert st == 200
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            cnt = conn.execute(
                text("SELECT count(*) FROM public.audit_events WHERE action = 'session.evicted' AND target_resource_id = :sid"),
                {'sid': str(issued[0].session_id)},
            ).scalar_one()
        assert cnt == 1
        print('PASS')
    finally:
        stop_server(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_backend_harness(body)).stdout)

    def test_ws_rejects_query_string_csrf_and_bad_origin(self) -> None:
        body = """
    srv, th = start_server(create_app(settings_override=test_settings), 18081)
    try:
        uid = fresh_user()
        with engine.begin() as conn:
            s = create_session(conn, rclient, user_id=uid, platform_role='standard', state='active', salt=settings.session_hash_salt)
        ws_hdr = {'Cookie': f'{SESSION_COOKIE_HTTPS}={s.session_token}'}

        async def run():
            url = 'ws://127.0.0.1:18081/ws'
            for qs in ('?csrf=abc', '?csrf_token=' + s.csrf_token, '?token=xyz'):
                try:
                    async with websockets.connect(url + qs, additional_headers={**ws_hdr, 'Origin': allowed_origin}):
                        raise AssertionError(f'query param {qs} must be rejected')
                except InvalidHandshake:
                    pass
            for bad_hdrs in (ws_hdr, {**ws_hdr, 'Origin': 'https://evil.example'}):
                try:
                    async with websockets.connect(url, additional_headers=bad_hdrs):
                        raise AssertionError('missing/wrong Origin must be rejected')
                except InvalidHandshake:
                    pass

        asyncio.run(run())
        print('PASS')
    finally:
        stop_server(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_backend_harness(body)).stdout)

    def test_ws_first_frame_csrf_room_auth_and_oversized_frame(self) -> None:
        body = f"""
    srv, th = start_server(create_app(settings_override=test_settings), 18081)
    try:
        uid = fresh_user()
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            conn.execute(
                text("INSERT INTO public.project_members (project_id, user_id, role) VALUES ('{self.proj_a}', :uid, 'project_owner')"),
                {{'uid': str(uid)}},
            )
            s = create_session(conn, rclient, user_id=uid, platform_role='standard', state='active', salt=settings.session_hash_salt)
        hdrs = {{'Cookie': f'{{SESSION_COOKIE_HTTPS}}={{s.session_token}}', 'Origin': allowed_origin}}

        async def run():
            url = 'ws://127.0.0.1:18081/ws'
            # Wrong first-frame CSRF -> 4403.
            async with websockets.connect(url, additional_headers=hdrs) as ws:
                await ws.send(json.dumps({{'action': 'auth', 'csrf_token': 'bad'}}))
                try:
                    await asyncio.wait_for(ws.recv(), timeout=2.0)
                    raise AssertionError('expected 4403')
                except websockets.ConnectionClosed as cc:
                    assert cc.code == 4403, cc.code
            # Unauthorized room -> 4403.
            for room in ('project:{self.proj_b}', 'admin:audit'):
                async with websockets.connect(url, additional_headers=hdrs) as ws:
                    await ws.send(json.dumps({{'action': 'auth', 'csrf_token': s.csrf_token}}))
                    assert json.loads(await asyncio.wait_for(ws.recv(), timeout=2.0))['type'] == 'auth.ok'
                    await ws.send(json.dumps({{'action': 'subscribe', 'channel': room}}))
                    try:
                        await asyncio.wait_for(ws.recv(), timeout=2.0)
                        raise AssertionError(f'expected 4403 for {{room}}')
                    except websockets.ConnectionClosed as cc:
                        assert cc.code == 4403, cc.code
            # Oversized frame (> 256 KB) -> 1009.
            async with websockets.connect(url, additional_headers=hdrs, max_size=1024 * 1024) as ws:
                await ws.send(json.dumps({{'action': 'auth', 'csrf_token': s.csrf_token}}))
                await asyncio.wait_for(ws.recv(), timeout=2.0)
                await ws.send('x' * 300_000)
                try:
                    await asyncio.wait_for(ws.recv(), timeout=2.0)
                    raise AssertionError('expected 1009')
                except websockets.ConnectionClosed as cc:
                    assert cc.code == 1009, cc.code

        asyncio.run(run())
        print('PASS')
    finally:
        stop_server(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_backend_harness(body)).stdout)

    def test_ws_closes_within_5s_on_single_and_revoke_all(self) -> None:
        body = f"""
    srv, th = start_server(create_app(settings_override=test_settings), 18081)
    try:
        uid = fresh_user()
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            conn.execute(
                text("INSERT INTO public.project_members (project_id, user_id, role) VALUES ('{self.proj_a}', :uid, 'project_owner')"),
                {{'uid': str(uid)}},
            )
            s1 = create_session(conn, rclient, user_id=uid, platform_role='standard', state='active', salt=settings.session_hash_salt)
            s2 = create_session(conn, rclient, user_id=uid, platform_role='standard', state='active', salt=settings.session_hash_salt)

        async def run():
            url = 'ws://127.0.0.1:18081/ws'
            # Single-session revoke closes WS <= 5 s.
            h1 = {{'Cookie': f'{{SESSION_COOKIE_HTTPS}}={{s1.session_token}}', 'Origin': allowed_origin}}
            async with websockets.connect(url, additional_headers=h1) as ws1:
                await ws1.send(json.dumps({{'action': 'auth', 'csrf_token': s1.csrf_token}}))
                await asyncio.wait_for(ws1.recv(), timeout=2.0)
                await ws1.send(json.dumps({{'action': 'subscribe', 'channel': 'project:{self.proj_a}'}}))
                assert json.loads(await asyncio.wait_for(ws1.recv(), timeout=2.0))['type'] == 'subscribed'

                t0 = time.monotonic()
                st, _, _ = await asyncio.to_thread(
                    http_req, 18081, 'DELETE', f'/api/v1/me/sessions/{{s1.session_id}}',
                    {{**h1, 'X-CSRF-Token': s1.csrf_token}},
                )
                assert st == 200
                try:
                    await asyncio.wait_for(ws1.recv(), timeout=5.0)
                    raise AssertionError('expected ws1 close')
                except websockets.ConnectionClosed as cc:
                    elapsed1 = time.monotonic() - t0
                    assert cc.code == 4401 and elapsed1 <= 5.0, (cc.code, elapsed1)

            # Revoke-all closes active WS <= 5 s.
            h2 = {{'Cookie': f'{{SESSION_COOKIE_HTTPS}}={{s2.session_token}}', 'Origin': allowed_origin}}
            async with websockets.connect(url, additional_headers=h2) as ws2:
                await ws2.send(json.dumps({{'action': 'auth', 'csrf_token': s2.csrf_token}}))
                await asyncio.wait_for(ws2.recv(), timeout=2.0)
                t0 = time.monotonic()
                st, _, _ = await asyncio.to_thread(
                    http_req, 18081, 'POST', '/api/v1/me/sessions/revoke-all',
                    {{**h2, 'X-CSRF-Token': s2.csrf_token}},
                )
                assert st == 200
                try:
                    await asyncio.wait_for(ws2.recv(), timeout=5.0)
                    raise AssertionError('expected ws2 close')
                except websockets.ConnectionClosed as cc:
                    elapsed2 = time.monotonic() - t0
                    assert cc.code == 4401 and elapsed2 <= 5.0, (cc.code, elapsed2)
            print(f'PASS elapsed1={{elapsed1:.3f}}s elapsed2={{elapsed2:.3f}}s')

        asyncio.run(run())
    finally:
        stop_server(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_backend_harness(body)).stdout)

    def test_fail_closed_503_when_redis_or_db_down(self) -> None:
        body = """
    uid = fresh_user()
    with engine.begin() as conn:
        s = create_session(conn, rclient, user_id=uid, platform_role='standard', state='active', salt=settings.session_hash_salt)
    hdrs = {'Cookie': f'{SESSION_COOKIE_HTTPS}={s.session_token}'}

    for override, p in (
        (dataclasses.replace(test_settings, redis_port=1), 18082),
        (dataclasses.replace(test_settings, postgres_port=1), 18083),
    ):
        srv, th = start_server(create_app(settings_override=override), p)
        try:
            st, raw, d = http_req(p, 'GET', '/api/v1/me/sessions', hdrs)
            assert st == 503 and d['error_code'] == 'SERVICE_UNAVAILABLE', (st, d)
            assert 'Traceback' not in raw and '127.0.0.1' not in raw
            # WebSocket must also refuse when Redis/DB is unreachable.
            async def check_ws():
                try:
                    async with websockets.connect(f'ws://127.0.0.1:{p}/ws', additional_headers={**hdrs, 'Origin': allowed_origin}):
                        raise AssertionError('WS must fail closed during outage')
                except (InvalidHandshake, websockets.ConnectionClosed):
                    pass
            asyncio.run(check_ws())
        finally:
            stop_server(srv, th)
    print('PASS')
"""
        self.assertIn("PASS", _run_in_backend(_backend_harness(body)).stdout)

    def test_csrf_derivation_uses_server_only_secret_not_in_db_or_redis(self) -> None:
        body = """
    import base64
    from app.services.sessions import derive_session_csrf_token, verify_csrf_token

    uid = fresh_user()
    with engine.begin() as conn:
        s = create_session(conn, rclient, user_id=uid, platform_role='standard', state='active', salt=settings.session_hash_salt)
        cols = conn.execute(text(
            "SELECT table_name, column_name FROM information_schema.columns "
            "WHERE table_schema = 'public' AND (column_name ILIKE '%salt%' OR column_name = 'csrf_token')"
        )).all()
        assert cols == [], f'Unexpected DB column storing salt or raw csrf_token: {cols}'

        row = conn.execute(text(
            "SELECT id::text, token_hash, csrf_token_hash FROM public.sessions WHERE id = CAST(:sid AS pg_catalog.uuid)"
        ), {'sid': str(s.session_id)}).one()
        key_rows = conn.execute(text("SELECT wrapped_dek FROM public.encryption_keys")).all()

    salt_b64 = base64.b64encode(settings.session_hash_salt).decode('ascii')
    salt_hex = settings.session_hash_salt.hex()
    row_dump = '|'.join(str(x) for x in row)
    for forbidden in (s.csrf_token, salt_b64, salt_hex):
        assert forbidden not in row_dump, 'Secret or raw CSRF leaked in sessions row'
    for kr in key_rows:
        assert settings.session_hash_salt not in bytes(kr.wrapped_dek), 'Salt found in encryption_keys'

    cached = rclient.get(f'sess:{s.token_hash}')
    assert cached is not None
    assert s.csrf_token_hash in cached
    for forbidden in (s.csrf_token, salt_b64, salt_hex):
        assert forbidden not in cached, 'Secret or raw CSRF leaked in Redis session cache'

    # Knowing the full DB row cannot reproduce or validate CSRF without the server-only secret.
    wrong_salt = bytes([b ^ 0xFF for b in settings.session_hash_salt])
    forged = derive_session_csrf_token(s.session_id, s.token_hash, wrong_salt)
    assert forged != s.csrf_token
    try:
        verify_csrf_token(presented_token=forged, expected_csrf_hash=s.csrf_token_hash, salt=settings.session_hash_salt)
        raise AssertionError('Forged CSRF derived with wrong salt must fail')
    except AppError as exc:
        assert exc.status_code == 403 and exc.error_code == 'CSRF_INVALID'

    # Same server-only secret deterministically reproduces the session-bound token (for multi-tab reload).
    rederived = derive_session_csrf_token(s.session_id, s.token_hash, settings.session_hash_salt)
    assert rederived == s.csrf_token
    verify_csrf_token(presented_token=rederived, expected_csrf_hash=s.csrf_token_hash, salt=settings.session_hash_salt)
    print('PASS')
"""
        self.assertIn("PASS", _run_in_backend(_backend_harness(body)).stdout)

    def test_ws_10_connection_limit_and_30s_ping(self) -> None:
        body = """
    from app.api.v1 import ws as ws_mod
    from app.services.ws_hub import MAX_WS_CONNS_PER_USER, WS_PING_INTERVAL_SECONDS

    assert MAX_WS_CONNS_PER_USER == 10
    assert WS_PING_INTERVAL_SECONDS == 30.0

    uid = fresh_user()
    # Issue 3 sessions (max 5 concurrent sessions/user) to open 10+ WS connections (limit is per user).
    sessions = []
    with engine.begin() as conn:
        for _ in range(3):
            sessions.append(create_session(conn, rclient, user_id=uid, platform_role='standard', state='active', salt=settings.session_hash_salt))

    orig_ping = ws_mod.WS_PING_INTERVAL_SECONDS
    ws_mod.WS_PING_INTERVAL_SECONDS = 0.25
    srv, th = start_server(create_app(settings_override=test_settings), 18085)
    try:
        async def run():
            url = 'ws://127.0.0.1:18085/ws'
            conns = []
            try:
                # 1. Open exactly 10 authenticated WebSockets across multiple sessions for the same user.
                for i in range(10):
                    s = sessions[i % len(sessions)]
                    hdrs = {'Cookie': f'{SESSION_COOKIE_HTTPS}={s.session_token}', 'Origin': allowed_origin}
                    ws = await websockets.connect(url, additional_headers=hdrs)
                    await ws.send(json.dumps({'action': 'auth', 'csrf_token': s.csrf_token}))
                    reply = json.loads(await asyncio.wait_for(ws.recv(), timeout=2.0))
                    assert reply['type'] == 'auth.ok', (i, reply)
                    conns.append(ws)

                # 2. The 11th connection for the same user must be rejected with 4429 WS_CONN_LIMIT.
                s_extra = sessions[0]
                hdrs_extra = {'Cookie': f'{SESSION_COOKIE_HTTPS}={s_extra.session_token}', 'Origin': allowed_origin}
                ws_11 = await websockets.connect(url, additional_headers=hdrs_extra)
                try:
                    await asyncio.wait_for(ws_11.recv(), timeout=2.0)
                    raise AssertionError('11th WS connection must be rejected with 4429')
                except websockets.ConnectionClosed as cc:
                    assert cc.code == 4429, (cc.code, cc.reason)
                    assert cc.reason == 'WS_CONN_LIMIT', cc.reason

                # 3. Verify server-initiated ping frame fires on idle timeout (configured default=30.0s, patched=0.25s here).
                ping1 = json.loads(await asyncio.wait_for(conns[0].recv(), timeout=1.5))
                assert ping1 == {'type': 'ping'}, ping1
                await conns[0].send(json.dumps({'action': 'pong'}))
                ping2 = json.loads(await asyncio.wait_for(conns[0].recv(), timeout=1.5))
                assert ping2 == {'type': 'ping'}, ping2

                # 4. Closing 1 connection frees a slot so a new connection succeeds.
                await conns.pop().close()
                await asyncio.sleep(0.15)
                ws_new = await websockets.connect(url, additional_headers=hdrs_extra)
                await ws_new.send(json.dumps({'action': 'auth', 'csrf_token': s_extra.csrf_token}))
                reply_new = json.loads(await asyncio.wait_for(ws_new.recv(), timeout=2.0))
                assert reply_new['type'] == 'auth.ok', reply_new
                conns.append(ws_new)
            finally:
                for ws in conns:
                    try:
                        await ws.close()
                    except Exception:
                        pass
            print('PASS')

        asyncio.run(run())
    finally:
        ws_mod.WS_PING_INTERVAL_SECONDS = orig_ping
        stop_server(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_backend_harness(body)).stdout)

    def test_forced_unhandled_error_exposes_no_stack_trace_or_internals(self) -> None:
        body = """
    from fastapi import APIRouter
    boom_app = create_app(settings_override=test_settings)
    boom_router = APIRouter()
    @boom_router.get('/_forced_boom')
    def _forced_boom():
        raise RuntimeError('SECRET_DSN=postgres://admin:pw@172.30.13.5/breachlab')
    boom_app.include_router(boom_router)

    srv, th = start_server(boom_app, 18084)
    try:
        st, raw, d = http_req(18084, 'GET', '/_forced_boom')
        assert st == 500 and d['error_code'] == 'INTERNAL_ERROR' and 'request_id' in d
        for leaked in ('SECRET_DSN', '172.30.13.5', 'Traceback', '/app/', 'RuntimeError'):
            assert leaked not in raw, f'Leaked {leaked} in {raw}'
        print('PASS')
    finally:
        stop_server(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_backend_harness(body)).stdout)


if __name__ == "__main__":
    unittest.main()
