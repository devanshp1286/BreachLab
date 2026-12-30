"""Integration tests for Task 5: login, generic 401 + timing mitigation, lockout & doubling,
parallel login lockout race, mandatory MFA enrollment/pending gates, simultaneous TOTP replay,
single-use recovery codes, step-up/password change/logout, zero secret logging, and first-Admin CLI.

Runs against isolated temp DB `breachlab_task5_test` and live unmodified `create_app()`.
"""

from __future__ import annotations

import json
import subprocess
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TEST_DB = "breachlab_task5_test"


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


def _harness(body: str) -> str:
    return f"""
import asyncio
import dataclasses
import http.client
import json
import statistics
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import redis
import uvicorn
import websockets
from websockets.exceptions import InvalidHandshake
from sqlalchemy import text

from app.config import Settings
from app.crypto.passwords import hash_password
from app.crypto.totp import current_totp_step, totp_code_for_step
from app.db.rls import set_rls_context
from app.db.session import DatabaseConfig, build_engine
from app.main import create_app
from app.services.sessions import SESSION_COOKIE_HTTPS, utc_now

settings = Settings.load()
allowed_origin = settings.allowed_origins[0]
db_cfg = DatabaseConfig(
    host=settings.postgres_host,
    port=settings.postgres_port,
    dbname='{TEST_DB}',
    user=settings.postgres_user,
    password=settings.postgres_password,
)
engine = build_engine(db_cfg, pool_size=16, max_overflow=8)
rclient = redis.Redis(
    host=settings.redis_host,
    port=settings.redis_port,
    username=settings.redis_username,
    password=settings.redis_password,
    decode_responses=True,
)
test_settings = dataclasses.replace(settings, postgres_db='{TEST_DB}')

def start_srv(port_num=18091):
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

def req(port_num, method, path, *, headers=None, payload=None, client_ip=None):
    hdrs = {{'Origin': allowed_origin}}
    if headers:
        hdrs.update(headers)
    body = None
    if payload is not None:
        body = json.dumps(payload).encode('utf-8')
        hdrs.setdefault('Content-Type', 'application/json')
    c = http.client.HTTPConnection('127.0.0.1', port_num, timeout=10)
    c.request(method, path, body=body, headers=hdrs)
    r = c.getresponse()
    raw = r.read().decode('utf-8')
    set_cookie = r.getheader('Set-Cookie') or ''
    c.close()
    tok = None
    if f'{{SESSION_COOKIE_HTTPS}}=' in set_cookie:
        tok = set_cookie.split(f'{{SESSION_COOKIE_HTTPS}}=', 1)[1].split(';', 1)[0]
    return r.status, json.loads(raw), tok, set_cookie

def clear_auth_rl():
    for k in rclient.scan_iter('auth_rl:*'):
        rclient.delete(k)

def mk_user(pw='ValidPass-123456!', role='standard'):
    uid = uuid.uuid4()
    email = f'u-{{uid}}@t5.local'
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO public.users (id, email, password_hash, platform_role, status) "
                "VALUES (:id, :email, :ph, :role, 'active')"
            ),
            {{'id': str(uid), 'email': email, 'ph': hash_password(pw), 'role': role}},
        )
    return uid, email, pw

def enroll_user(port_num, email, pw):
    clear_auth_rl()
    st, d, tok, _ = req(port_num, 'POST', '/api/v1/auth/login', payload={{'email': email, 'password': pw}})
    assert st == 200 and d['state'] == 'enrollment_only', (st, d)
    csrf = d['csrf_token']
    hdrs = {{'Cookie': f'{{SESSION_COOKIE_HTTPS}}={{tok}}', 'X-CSRF-Token': csrf}}
    st, b, _, _ = req(port_num, 'POST', '/api/v1/auth/mfa/enroll/begin', headers=hdrs)
    assert st == 200
    secret = b['secret']
    step = current_totp_step(time.time())
    code = totp_code_for_step(secret, step)
    st, c, new_tok, _ = req(port_num, 'POST', '/api/v1/auth/mfa/enroll/confirm', headers=hdrs, payload={{'code': code}})
    assert st == 200 and c['state'] == 'active' and len(c['recovery_codes']) == 10, (st, c)
    return secret, step, c['recovery_codes'], new_tok, c['csrf_token']

try:
{body}
finally:
    clear_auth_rl()
    rclient.close()
    engine.dispose()
"""


class Task5AuthAndMFATests(unittest.TestCase):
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

    def test_create_first_admin_cli_no_default_and_refuses_second(self) -> None:
        # Empty password rejected (no default password).
        empty = _run(
            [
                "docker", "compose", "exec", "-T", "-e", f"POSTGRES_DB={TEST_DB}",
                "backend", "python", "-m", "app.cli.create_admin",
                "--email", "first-admin@t5.local", "--password-stdin",
            ],
            input_text="\n",
            check=False,
        )
        self.assertNotEqual(empty.returncode, 0)

        # Short password rejected.
        short = _run(
            [
                "docker", "compose", "exec", "-T", "-e", f"POSTGRES_DB={TEST_DB}",
                "backend", "python", "-m", "app.cli.create_admin",
                "--email", "first-admin@t5.local", "--password-stdin",
            ],
            input_text="short\n",
            check=False,
        )
        self.assertNotEqual(short.returncode, 0)

        # Valid first Admin succeeds (and no MFA enrolled yet).
        pw = "BootstrapAdmin-StrongPw-99!"
        ok = _run(
            [
                "docker", "compose", "exec", "-T", "-e", f"POSTGRES_DB={TEST_DB}",
                "backend", "python", "-m", "app.cli.create_admin",
                "--email", "first-admin@t5.local", "--password-stdin",
            ],
            input_text=pw + "\n",
        )
        self.assertIn("Created initial Admin account", ok.stdout)
        self.assertNotIn(pw, ok.stdout + ok.stderr)

        # Second call refused because active Admin already exists.
        second = _run(
            [
                "docker", "compose", "exec", "-T", "-e", f"POSTGRES_DB={TEST_DB}",
                "backend", "python", "-m", "app.cli.create_admin",
                "--email", "second-admin@t5.local", "--password-stdin",
            ],
            input_text="AnotherStrongPassword-999!\n",
            check=False,
        )
        self.assertNotEqual(second.returncode, 0)
        self.assertIn("already exists", second.stderr)

        # Audit event logged without password.
        ev = _psql_super("SELECT action, metadata::text FROM public.audit_events WHERE action = 'auth.bootstrap_admin_created';")
        self.assertIn("auth.bootstrap_admin_created", ev.stdout)
        self.assertNotIn(pw, ev.stdout)

    def test_generic_error_and_timing_equalization(self) -> None:
        body = """
    srv, th = start_srv(18091)
    try:
        uid, email, pw = mk_user()
        clear_auth_rl()
        st1, d1, _, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': 'nobody@t5.local', 'password': 'WrongPassword-12345!'})
        st2, d2, _, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': 'WrongPassword-12345!'})
        assert st1 == st2 == 401
        assert d1['error_code'] == d2['error_code'] == 'INVALID_CREDENTIALS'
        assert d1['message'] == d2['message']

        # Sample median timing difference across 25 interleaved trials per side (after warmups).
        # Reset failed_attempts after each known-user wrong password so every sample runs Argon2id
        # verify_password rather than short-circuiting on lockout after 5 failures.
        for _ in range(2):
            clear_auth_rl()
            req(18091, 'POST', '/api/v1/auth/login', payload={'email': 'warmup-missing@t5.local', 'password': 'WrongPassword-12345!'})
            req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': 'WrongPassword-12345!'})
            with engine.begin() as conn:
                conn.execute(text("UPDATE public.users SET failed_attempts = 0, lockout_level = 0, locked_until = NULL WHERE id = :uid"), {'uid': str(uid)})

        unknown_times = []
        known_times = []
        n_samples = 25
        for i in range(n_samples):
            clear_auth_rl()
            if i % 2 == 0:
                t0 = time.monotonic()
                st_u, _, _, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': f'missing-{i}@t5.local', 'password': 'WrongPassword-12345!'})
                unknown_times.append((time.monotonic() - t0) * 1000.0)
                t1 = time.monotonic()
                st_k, _, _, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': 'WrongPassword-12345!'})
                known_times.append((time.monotonic() - t1) * 1000.0)
            else:
                t1 = time.monotonic()
                st_k, _, _, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': 'WrongPassword-12345!'})
                known_times.append((time.monotonic() - t1) * 1000.0)
                t0 = time.monotonic()
                st_u, _, _, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': f'missing-{i}@t5.local', 'password': 'WrongPassword-12345!'})
                unknown_times.append((time.monotonic() - t0) * 1000.0)
            assert st_u == 401 and st_k == 401
            with engine.begin() as conn:
                fa = conn.execute(text("SELECT failed_attempts FROM public.users WHERE id = :uid"), {'uid': str(uid)}).scalar_one()
                assert fa == 1, f'Sample {i}: expected Argon2id failure count=1, got {fa}'
                conn.execute(text("UPDATE public.users SET failed_attempts = 0, lockout_level = 0, locked_until = NULL WHERE id = :uid"), {'uid': str(uid)})

        unknown_med = statistics.median(unknown_times)
        known_med = statistics.median(known_times)
        diff_ms = abs(unknown_med - known_med)
        assert diff_ms <= 100.0, (
            f'Timing delta too large (n={n_samples}): unknown_med={unknown_med:.1f}ms '
            f'known_med={known_med:.1f}ms diff={diff_ms:.1f}ms'
        )
        print(f'PASS n={n_samples} unknown_med={unknown_med:.1f}ms known_med={known_med:.1f}ms diff_ms={diff_ms:.1f}ms')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_lockout_and_doubling_plus_parallel_attempts_cannot_bypass(self) -> None:
        body = """
    srv, th = start_srv(18091)
    try:
        # Part A: Progressive doubling (15 min -> 30 min -> 60 min).
        uid, email, pw = mk_user()
        for expected_lvl, expected_min in ((1, 15), (2, 30), (3, 60)):
            clear_auth_rl()
            for _ in range(5):
                st, d, _, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': 'WrongPassword-999!'})
                assert st == 401 and d['error_code'] == 'INVALID_CREDENTIALS'
            with engine.begin() as conn:
                lvl, lu = conn.execute(text('SELECT lockout_level, locked_until FROM public.users WHERE id = :uid'), {'uid': str(uid)}).one()
                delta_min = round((lu - utc_now()).total_seconds() / 60.0)
            assert lvl == expected_lvl, (lvl, expected_lvl)
            assert abs(delta_min - expected_min) <= 1, (delta_min, expected_min)
            # Even CORRECT password returns identical generic 401 while locked!
            st_ok, d_ok, _, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': pw})
            assert st_ok == 401 and d_ok['error_code'] == 'INVALID_CREDENTIALS' and d_ok['message'] == d['message']
            # Expire lockout window to test next doubling level.
            with engine.begin() as conn:
                conn.execute(text("UPDATE public.users SET locked_until = now() - interval '1 second' WHERE id = :uid"), {'uid': str(uid)})

        # Part B: 12 parallel wrong-password login requests cannot bypass lockout!
        uid2, email2, pw2 = mk_user()
        clear_auth_rl()
        def bad_login(_i):
            return req(18091, 'POST', '/api/v1/auth/login', payload={'email': email2, 'password': 'WrongPassword-999!'})[0]
        with ThreadPoolExecutor(max_workers=12) as pool:
            statuses = list(pool.map(bad_login, range(12)))
        assert all(s == 401 for s in statuses), statuses
        with engine.begin() as conn:
            lvl2, fa2, lu2 = conn.execute(
                text('SELECT lockout_level, failed_attempts, locked_until FROM public.users WHERE id = :uid'),
                {'uid': str(uid2)},
            ).one()
            set_rls_context(conn, platform_role='admin')
            lock_events = conn.execute(
                text("SELECT count(*) FROM public.audit_events WHERE action = 'auth.account_locked' AND target_resource_id = :uid"),
                {'uid': str(uid2)},
            ).scalar_one()
        assert lvl2 == 1 and fa2 == 0 and lu2 is not None and lock_events == 1, (lvl2, fa2, lu2, lock_events)
        # Correct password immediately after parallel burst is blocked while locked.
        st_blk, _, _, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email2, 'password': pw2})
        assert st_blk == 401
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_mfa_pending_and_enrollment_only_blocked_from_all_other_routes(self) -> None:
        body = """
    srv, th = start_srv(18091)
    try:
        # 1. enrollment_only session.
        uid1, email1, pw1 = mk_user()
        clear_auth_rl()
        st, d, tok_e, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email1, 'password': pw1})
        assert st == 200 and d['state'] == 'enrollment_only'
        h_e = {'Cookie': f'{SESSION_COOKIE_HTTPS}={tok_e}', 'X-CSRF-Token': d['csrf_token']}

        for method, path, body_p in (
            ('GET', '/api/v1/me', None),
            ('GET', '/api/v1/me/sessions', None),
            ('POST', '/api/v1/me/sessions/revoke-all', None),
            ('POST', '/api/v1/auth/mfa/verify', {'code': '123456'}),
            ('POST', '/api/v1/auth/step-up', {'code': '123456'}),
            ('POST', '/api/v1/auth/password/change', {'current_password': pw1, 'new_password': 'NewPassword-123456!'}),
            ('POST', '/api/v1/auth/recovery-codes/regenerate', None),
        ):
            st_b, d_b, _, _ = req(18091, method, path, headers=h_e, payload=body_p)
            assert st_b == 403 and d_b['error_code'] == 'MFA_REQUIRED', (method, path, st_b, d_b)

        # 2. mfa_pending session.
        uid2, email2, pw2 = mk_user()
        enroll_user(18091, email2, pw2)
        clear_auth_rl()
        st, d, tok_p, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email2, 'password': pw2})
        assert st == 200 and d['state'] == 'mfa_pending'
        h_p = {'Cookie': f'{SESSION_COOKIE_HTTPS}={tok_p}', 'X-CSRF-Token': d['csrf_token']}

        for method, path, body_p in (
            ('GET', '/api/v1/me', None),
            ('GET', '/api/v1/me/sessions', None),
            ('POST', '/api/v1/me/sessions/revoke-all', None),
            ('POST', '/api/v1/auth/mfa/enroll/begin', None),
            ('POST', '/api/v1/auth/mfa/enroll/confirm', {'code': '123456'}),
            ('POST', '/api/v1/auth/step-up', {'code': '123456'}),
            ('POST', '/api/v1/auth/password/change', {'current_password': pw2, 'new_password': 'NewPassword-123456!'}),
            ('POST', '/api/v1/auth/recovery-codes/regenerate', None),
        ):
            st_b, d_b, _, _ = req(18091, method, path, headers=h_p, payload=body_p)
            assert st_b == 403 and d_b['error_code'] == 'MFA_REQUIRED', (method, path, st_b, d_b)

        # Both states rejected from /ws.
        async def check_ws(tok):
            try:
                async with websockets.connect('ws://127.0.0.1:18091/ws', additional_headers={'Cookie': f'{SESSION_COOKIE_HTTPS}={tok}', 'Origin': allowed_origin}):
                    raise AssertionError('WS must reject non-active session')
            except InvalidHandshake:
                pass
        asyncio.run(check_ws(tok_e))
        asyncio.run(check_ws(tok_p))
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_totp_replay_blocked_including_two_simultaneous_requests(self) -> None:
        body = """
    srv, th = start_srv(18091)
    try:
        uid, email, pw = mk_user()
        secret, enroll_step, _, _, _ = enroll_user(18091, email, pw)

        # Sequential replay: re-using enrollment step code fails with 401 + audit event.
        clear_auth_rl()
        st, d, tok, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': pw})
        assert st == 200 and d['state'] == 'mfa_pending'
        hdr = {'Cookie': f'{SESSION_COOKIE_HTTPS}={tok}', 'X-CSRF-Token': d['csrf_token']}
        replayed_code = totp_code_for_step(secret, enroll_step)
        st_r, d_r, _, _ = req(18091, 'POST', '/api/v1/auth/mfa/verify', headers=hdr, payload={'code': replayed_code})
        assert st_r == 401 and d_r['error_code'] == 'INVALID_CREDENTIALS', (st_r, d_r)

        # Simultaneous replay: advance last_used_step back by 1 in test DB so next step (+1) is valid,
        # then fire TWO simultaneous HTTP requests with the exact same TOTP code!
        with engine.begin() as conn:
            conn.execute(text('UPDATE public.user_mfa SET last_used_step = :st WHERE user_id = :uid'), {'st': enroll_step - 2, 'uid': str(uid)})
        fresh_code = totp_code_for_step(secret, enroll_step)

        st_a, d_a, tok_a, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': pw})
        st_b, d_b, tok_b, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': pw})
        assert st_a == st_b == 200
        hdr_a = {'Cookie': f'{SESSION_COOKIE_HTTPS}={tok_a}', 'X-CSRF-Token': d_a['csrf_token']}
        hdr_b = {'Cookie': f'{SESSION_COOKIE_HTTPS}={tok_b}', 'X-CSRF-Token': d_b['csrf_token']}

        barrier = threading.Barrier(2)
        def fire(hdrs):
            barrier.wait()
            return req(18091, 'POST', '/api/v1/auth/mfa/verify', headers=hdrs, payload={'code': fresh_code})[0]
        with ThreadPoolExecutor(max_workers=2) as pool:
            pair = sorted(pool.map(fire, [hdr_a, hdr_b]))
        assert pair == [200, 401], f'Expected exactly one 200 and one 401, got {pair}'

        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            cnt = conn.execute(
                text("SELECT count(*) FROM public.audit_events WHERE action = 'auth.totp_replay_blocked' AND target_resource_id = :uid"),
                {'uid': str(uid)},
            ).scalar_one()
        assert cnt >= 2, cnt
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_single_use_recovery_codes_simultaneous_low_warn_and_regenerate(self) -> None:
        body = """
    srv, th = start_srv(18091)
    try:
        uid, email, pw = mk_user()
        secret, enroll_step, codes, active_tok, active_csrf = enroll_user(18091, email, pw)
        # Verify recovery codes are stored hashed only.
        with engine.begin() as conn:
            stored = [r[0] for r in conn.execute(text('SELECT code_hash FROM public.recovery_codes WHERE user_id = :uid'), {'uid': str(uid)}).all()]
        assert len(stored) == 10
        for c in codes:
            assert c not in stored

        # Simultaneous consumption of codes[0]: exactly one 200 and one 401!
        clear_auth_rl()
        _, da, ta, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': pw})
        _, db, tb, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': pw})
        ha = {'Cookie': f'{SESSION_COOKIE_HTTPS}={ta}', 'X-CSRF-Token': da['csrf_token']}
        hb = {'Cookie': f'{SESSION_COOKIE_HTTPS}={tb}', 'X-CSRF-Token': db['csrf_token']}
        barrier = threading.Barrier(2)
        def use_rc(hdrs):
            barrier.wait()
            return req(18091, 'POST', '/api/v1/auth/mfa/verify', headers=hdrs, payload={'code': codes[0], 'use_recovery_code': True})[0]
        with ThreadPoolExecutor(max_workers=2) as pool:
            pair = sorted(pool.map(use_rc, [ha, hb]))
        assert pair == [200, 401], pair
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            rc_fail_rows = conn.execute(
                text(
                    "SELECT outcome, reason_code, metadata::text FROM public.audit_events "
                    "WHERE action = 'auth.recovery_code_failed' AND target_resource_id = :uid"
                ),
                {'uid': str(uid)},
            ).all()
        assert len(rc_fail_rows) == 1, rc_fail_rows
        assert rc_fail_rows[0].outcome == 'failure'
        assert rc_fail_rows[0].reason_code == 'INVALID_OR_REUSED_RECOVERY_CODE'
        assert codes[0] not in (rc_fail_rows[0].metadata or '')

        # Consume 7 more codes (8 used total -> 2 remain -> low_recovery_codes_warning must be True).
        last_tok, last_csrf = None, None
        for idx in range(1, 8):
            clear_auth_rl()
            _, dl, tl, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': pw})
            hl = {'Cookie': f'{SESSION_COOKIE_HTTPS}={tl}', 'X-CSRF-Token': dl['csrf_token']}
            st, dr, last_tok, _ = req(18091, 'POST', '/api/v1/auth/mfa/verify', headers=hl, payload={'code': codes[idx], 'use_recovery_code': True})
            assert st == 200, (idx, st, dr)
            last_csrf = dr['csrf_token']
            if idx == 7:
                assert dr['remaining_recovery_codes'] == 2 and dr['low_recovery_codes_warning'] is True

        # Regenerate (requires fresh step-up, which last MFA login gave us): old codes invalidated!
        h_act = {'Cookie': f'{SESSION_COOKIE_HTTPS}={last_tok}', 'X-CSRF-Token': last_csrf}
        st_reg, d_reg, _, _ = req(18091, 'POST', '/api/v1/auth/recovery-codes/regenerate', headers=h_act)
        assert st_reg == 200 and len(d_reg['recovery_codes']) == 10
        clear_auth_rl()
        _, dl, tl, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': pw})
        hl = {'Cookie': f'{SESSION_COOKIE_HTTPS}={tl}', 'X-CSRF-Token': dl['csrf_token']}
        st_old, _, _, _ = req(18091, 'POST', '/api/v1/auth/mfa/verify', headers=hl, payload={'code': codes[8], 'use_recovery_code': True})
        assert st_old == 401
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            rc_fail_cnt = conn.execute(
                text(
                    "SELECT count(*) FROM public.audit_events "
                    "WHERE action = 'auth.recovery_code_failed' AND reason_code = 'INVALID_OR_REUSED_RECOVERY_CODE' "
                    "AND outcome = 'failure' AND target_resource_id = :uid"
                ),
                {'uid': str(uid)},
            ).scalar_one()
        assert rc_fail_cnt == 2, rc_fail_cnt
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_no_passwords_codes_or_totp_secrets_in_audit_or_logs(self) -> None:
        body = """
    import io, logging
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    root_log = logging.getLogger()
    root_log.addHandler(handler)

    srv, th = start_srv(18091)
    try:
        uid, email, pw = mk_user('SuperSecretLoginPw-2026!')
        secret, step, codes, tok, csrf = enroll_user(18091, email, pw)
        totp_val = totp_code_for_step(secret, step)

        # Replay + recovery code use + password change + logout.
        clear_auth_rl()
        _, d1, t1, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': pw})
        req(18091, 'POST', '/api/v1/auth/mfa/verify', headers={'Cookie': f'{SESSION_COOKIE_HTTPS}={t1}', 'X-CSRF-Token': d1['csrf_token']}, payload={'code': totp_val})
        st_rc, d_rc, t_rc, _ = req(18091, 'POST', '/api/v1/auth/mfa/verify', headers={'Cookie': f'{SESSION_COOKIE_HTTPS}={t1}', 'X-CSRF-Token': d1['csrf_token']}, payload={'code': codes[0], 'use_recovery_code': True})
        assert st_rc == 200
        new_pw = 'BrandNewSecretPw-2026!'
        st_cp, d_cp, t_cp, _ = req(18091, 'POST', '/api/v1/auth/password/change', headers={'Cookie': f'{SESSION_COOKIE_HTTPS}={t_rc}', 'X-CSRF-Token': d_rc['csrf_token']}, payload={'current_password': pw, 'new_password': new_pw})
        assert st_cp == 200
        st_lo, _, _, _ = req(18091, 'POST', '/api/v1/auth/logout', headers={'Cookie': f'{SESSION_COOKIE_HTTPS}={t_cp}', 'X-CSRF-Token': d_cp['csrf_token']})
        assert st_lo == 200

        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            audit_dump = '\\n'.join(
                f'{r[0]}|{r[1]}|{r[2]}'
                for r in conn.execute(text('SELECT action, reason_code, metadata::text FROM public.audit_events')).all()
            )
        log_dump = buf.getvalue()
        combined = audit_dump + '\\n' + log_dump
        for forbidden in [pw, new_pw, secret, totp_val, *codes]:
            assert forbidden not in combined, f'Secret leaked into audit/logs: {forbidden}'
        print('PASS')
    finally:
        root_log.removeHandler(handler)
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_mfa_verify_wrong_totp_lockout_across_logins_and_parallel(self) -> None:
        body = """
    srv, th = start_srv(18091)
    try:
        # Part A: Wrong TOTP across fresh password logins (correct password MUST NOT reset failed_attempts!).
        uid, email, pw = mk_user()
        secret, enroll_step, _, _, _ = enroll_user(18091, email, pw)
        valid_codes = {totp_code_for_step(secret, enroll_step + d) for d in (-2, -1, 0, 1, 2)}
        wrong_totp = next(f'{i:06d}' for i in range(100000, 100100) if f'{i:06d}' not in valid_codes)

        clear_auth_rl()
        _, d1, t1, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': pw})
        h1 = {'Cookie': f'{SESSION_COOKIE_HTTPS}={t1}', 'X-CSRF-Token': d1['csrf_token']}
        for _ in range(3):
            st, dm, _, _ = req(18091, 'POST', '/api/v1/auth/mfa/verify', headers=h1, payload={'code': wrong_totp})
            assert st == 401 and dm['error_code'] == 'INVALID_CREDENTIALS'

        with engine.begin() as conn:
            fa, lvl, lu = conn.execute(text('SELECT failed_attempts, lockout_level, locked_until FROM public.users WHERE id = :uid'), {'uid': str(uid)}).one()
        assert fa == 3 and lvl == 0 and lu is None, (fa, lvl, lu)

        # Fresh login with CORRECT password must NOT reset failed_attempts before MFA succeeds!
        clear_auth_rl()
        st_l2, d2, t2, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': pw})
        assert st_l2 == 200 and d2['state'] == 'mfa_pending'
        with engine.begin() as conn:
            fa_after_pw = conn.execute(text('SELECT failed_attempts FROM public.users WHERE id = :uid'), {'uid': str(uid)}).scalar_one()
        assert fa_after_pw == 3, f'Correct password unexpectedly reset failed_attempts to {fa_after_pw}'

        h2 = {'Cookie': f'{SESSION_COOKIE_HTTPS}={t2}', 'X-CSRF-Token': d2['csrf_token']}
        for _ in range(2):
            st, dm, _, _ = req(18091, 'POST', '/api/v1/auth/mfa/verify', headers=h2, payload={'code': wrong_totp})
            assert st == 401 and dm['error_code'] == 'INVALID_CREDENTIALS'

        with engine.begin() as conn:
            fa2, lvl2, lu2 = conn.execute(text('SELECT failed_attempts, lockout_level, locked_until FROM public.users WHERE id = :uid'), {'uid': str(uid)}).one()
            delta_min = round((lu2 - utc_now()).total_seconds() / 60.0)
        assert fa2 == 0 and lvl2 == 1 and abs(delta_min - 15) <= 1, (fa2, lvl2, delta_min)

        # While locked: even a valid future-step TOTP and fresh password login are blocked!
        with engine.begin() as conn:
            conn.execute(text('UPDATE public.user_mfa SET last_used_step = :st WHERE user_id = :uid'), {'st': enroll_step - 2, 'uid': str(uid)})
        valid_totp = totp_code_for_step(secret, enroll_step)
        st_v, _, _, _ = req(18091, 'POST', '/api/v1/auth/mfa/verify', headers=h2, payload={'code': valid_totp})
        st_lp, _, _, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': pw})
        assert st_v == 401 and st_lp == 401, (st_v, st_lp)

        # Part B: Parallel wrong-TOTP burst across multiple mfa_pending sessions cannot bypass lockout.
        uid2, email2, pw2 = mk_user()
        secret2, step2, _, _, _ = enroll_user(18091, email2, pw2)
        valid2 = {totp_code_for_step(secret2, step2 + d) for d in (-2, -1, 0, 1, 2)}
        wrong2 = next(f'{i:06d}' for i in range(200000, 200100) if f'{i:06d}' not in valid2)
        clear_auth_rl()
        sessions = []
        for _ in range(3):
            _, ds, ts, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email2, 'password': pw2})
            sessions.append({'Cookie': f'{SESSION_COOKIE_HTTPS}={ts}', 'X-CSRF-Token': ds['csrf_token']})
        barrier = threading.Barrier(10)
        def fire(i):
            barrier.wait()
            return req(18091, 'POST', '/api/v1/auth/mfa/verify', headers=sessions[i % len(sessions)], payload={'code': wrong2})[0]
        with ThreadPoolExecutor(max_workers=10) as pool:
            statuses = list(pool.map(fire, range(10)))
        assert all(s == 401 for s in statuses), statuses
        with engine.begin() as conn:
            fa_p, lvl_p, lu_p = conn.execute(text('SELECT failed_attempts, lockout_level, locked_until FROM public.users WHERE id = :uid'), {'uid': str(uid2)}).one()
            set_rls_context(conn, platform_role='admin')
            lock_cnt = conn.execute(text("SELECT count(*) FROM public.audit_events WHERE action = 'auth.account_locked' AND target_resource_id = :uid"), {'uid': str(uid2)}).scalar_one()
        assert fa_p == 0 and lvl_p == 1 and lu_p is not None and lock_cnt == 1, (fa_p, lvl_p, lu_p, lock_cnt)
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_mfa_verify_wrong_and_reused_recovery_code_lockout(self) -> None:
        body = """
    srv, th = start_srv(18091)
    try:
        # Part A: Wrong recovery codes across fresh password logins lock out without password resetting count.
        uid, email, pw = mk_user()
        secret, enroll_step, codes, _, _ = enroll_user(18091, email, pw)

        clear_auth_rl()
        _, d1, t1, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': pw})
        h1 = {'Cookie': f'{SESSION_COOKIE_HTTPS}={t1}', 'X-CSRF-Token': d1['csrf_token']}
        for i in range(3):
            st, _, _, _ = req(18091, 'POST', '/api/v1/auth/mfa/verify', headers=h1, payload={'code': f'BADCODE-{i:04d}', 'use_recovery_code': True})
            assert st == 401

        clear_auth_rl()
        _, d2, t2, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': pw})
        with engine.begin() as conn:
            fa_mid = conn.execute(text('SELECT failed_attempts FROM public.users WHERE id = :uid'), {'uid': str(uid)}).scalar_one()
        assert fa_mid == 3, fa_mid

        h2 = {'Cookie': f'{SESSION_COOKIE_HTTPS}={t2}', 'X-CSRF-Token': d2['csrf_token']}
        for i in range(2):
            st, _, _, _ = req(18091, 'POST', '/api/v1/auth/mfa/verify', headers=h2, payload={'code': f'BADCODE-X{i}', 'use_recovery_code': True})
            assert st == 401

        with engine.begin() as conn:
            fa, lvl, lu = conn.execute(text('SELECT failed_attempts, lockout_level, locked_until FROM public.users WHERE id = :uid'), {'uid': str(uid)}).one()
        assert fa == 0 and lvl == 1 and lu is not None
        # Valid recovery code AND fresh login blocked while locked!
        st_rc, _, _, _ = req(18091, 'POST', '/api/v1/auth/mfa/verify', headers=h2, payload={'code': codes[0], 'use_recovery_code': True})
        st_lg, _, _, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': pw})
        assert st_rc == 401 and st_lg == 401

        # Part B: Reused recovery code across fresh logins also locks out.
        with engine.begin() as conn:
            conn.execute(text("UPDATE public.users SET locked_until = now() - interval '1 second', lockout_level = 0, failed_attempts = 0 WHERE id = :uid"), {'uid': str(uid)})
        clear_auth_rl()
        _, d_ok, t_ok, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': pw})
        h_ok = {'Cookie': f'{SESSION_COOKIE_HTTPS}={t_ok}', 'X-CSRF-Token': d_ok['csrf_token']}
        st_use, _, _, _ = req(18091, 'POST', '/api/v1/auth/mfa/verify', headers=h_ok, payload={'code': codes[0], 'use_recovery_code': True})
        assert st_use == 200

        for attempt in range(5):
            clear_auth_rl()
            _, dr, tr, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': pw})
            hr = {'Cookie': f'{SESSION_COOKIE_HTTPS}={tr}', 'X-CSRF-Token': dr['csrf_token']}
            st_rep, _, _, _ = req(18091, 'POST', '/api/v1/auth/mfa/verify', headers=hr, payload={'code': codes[0], 'use_recovery_code': True})
            assert st_rep == 401, attempt
        with engine.begin() as conn:
            lvl_rep, lu_rep = conn.execute(text('SELECT lockout_level, locked_until FROM public.users WHERE id = :uid'), {'uid': str(uid)}).one()
            set_rls_context(conn, platform_role='admin')
            rep_audit = conn.execute(
                text(
                    "SELECT outcome, reason_code, metadata::text FROM public.audit_events "
                    "WHERE action = 'auth.recovery_code_failed' AND target_resource_id = :uid"
                ),
                {'uid': str(uid)},
            ).all()
        assert lvl_rep == 1 and lu_rep is not None
        # 5 wrong attempts in Part A + 5 reused-code attempts in Part B = 10 audited failures.
        assert len(rep_audit) == 10, len(rep_audit)
        for row in rep_audit:
            assert row.outcome == 'failure'
            assert row.reason_code == 'INVALID_OR_REUSED_RECOVERY_CODE'
            assert codes[0] not in (row.metadata or '')

        # Part C: Parallel wrong recovery codes cannot bypass lockout.
        uid2, email2, pw2 = mk_user()
        _, _, codes2, _, _ = enroll_user(18091, email2, pw2)
        clear_auth_rl()
        sess2 = []
        for _ in range(3):
            _, ds, ts, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email2, 'password': pw2})
            sess2.append({'Cookie': f'{SESSION_COOKIE_HTTPS}={ts}', 'X-CSRF-Token': ds['csrf_token']})
        barrier = threading.Barrier(10)
        def fire(i):
            barrier.wait()
            return req(18091, 'POST', '/api/v1/auth/mfa/verify', headers=sess2[i % len(sess2)], payload={'code': f'WRONG-{i:05d}', 'use_recovery_code': True})[0]
        with ThreadPoolExecutor(max_workers=10) as pool:
            statuses = list(pool.map(fire, range(10)))
        assert all(s == 401 for s in statuses), statuses
        with engine.begin() as conn:
            fa2, lvl2, lu2 = conn.execute(text('SELECT failed_attempts, lockout_level, locked_until FROM public.users WHERE id = :uid'), {'uid': str(uid2)}).one()
            set_rls_context(conn, platform_role='admin')
            lock_cnt = conn.execute(text("SELECT count(*) FROM public.audit_events WHERE action = 'auth.account_locked' AND target_resource_id = :uid"), {'uid': str(uid2)}).scalar_one()
        assert fa2 == 0 and lvl2 == 1 and lu2 is not None and lock_cnt == 1
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_step_up_wrong_totp_lockout_across_logins_and_parallel(self) -> None:
        body = """
    srv, th = start_srv(18091)
    try:
        # Part A: Wrong TOTP at step-up accumulates, survives fresh password login, and locks out.
        uid, email, pw = mk_user()
        secret, step, _, act_tok, act_csrf = enroll_user(18091, email, pw)
        valid_codes = {totp_code_for_step(secret, step + d) for d in (-2, -1, 0, 1, 2)}
        wrong_totp = next(f'{i:06d}' for i in range(300000, 300100) if f'{i:06d}' not in valid_codes)
        h_act = {'Cookie': f'{SESSION_COOKIE_HTTPS}={act_tok}', 'X-CSRF-Token': act_csrf}

        clear_auth_rl()
        for _ in range(3):
            st, dm, _, _ = req(18091, 'POST', '/api/v1/auth/step-up', headers=h_act, payload={'code': wrong_totp})
            assert st == 401 and dm['error_code'] == 'INVALID_CREDENTIALS'

        # Fresh login with CORRECT password must NOT reset failed_attempts!
        clear_auth_rl()
        st_l, d_l, _, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': pw})
        assert st_l == 200 and d_l['state'] == 'mfa_pending'
        with engine.begin() as conn:
            fa_mid = conn.execute(text('SELECT failed_attempts FROM public.users WHERE id = :uid'), {'uid': str(uid)}).scalar_one()
        assert fa_mid == 3, fa_mid

        for _ in range(2):
            st, _, _, _ = req(18091, 'POST', '/api/v1/auth/step-up', headers=h_act, payload={'code': wrong_totp})
            assert st == 401

        with engine.begin() as conn:
            fa, lvl, lu = conn.execute(text('SELECT failed_attempts, lockout_level, locked_until FROM public.users WHERE id = :uid'), {'uid': str(uid)}).one()
            delta_min = round((lu - utc_now()).total_seconds() / 60.0)
        assert fa == 0 and lvl == 1 and abs(delta_min - 15) <= 1

        # Valid TOTP step-up AND fresh login blocked while locked; audit event emitted!
        with engine.begin() as conn:
            conn.execute(text('UPDATE public.user_mfa SET last_used_step = :st WHERE user_id = :uid'), {'st': step - 2, 'uid': str(uid)})
        valid_totp = totp_code_for_step(secret, step)
        st_su, _, _, _ = req(18091, 'POST', '/api/v1/auth/step-up', headers=h_act, payload={'code': valid_totp})
        st_lg, _, _, _ = req(18091, 'POST', '/api/v1/auth/login', payload={'email': email, 'password': pw})
        assert st_su == 401 and st_lg == 401
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            blk_cnt = conn.execute(text("SELECT count(*) FROM public.audit_events WHERE action = 'auth.step_up_blocked_locked' AND target_resource_id = :uid"), {'uid': str(uid)}).scalar_one()
        assert blk_cnt >= 1, blk_cnt

        # Part B: Parallel wrong-TOTP step-up requests cannot bypass lockout.
        uid2, email2, pw2 = mk_user()
        secret2, step2, _, act_tok2, act_csrf2 = enroll_user(18091, email2, pw2)
        valid2 = {totp_code_for_step(secret2, step2 + d) for d in (-2, -1, 0, 1, 2)}
        wrong2 = next(f'{i:06d}' for i in range(400000, 400100) if f'{i:06d}' not in valid2)
        h_act2 = {'Cookie': f'{SESSION_COOKIE_HTTPS}={act_tok2}', 'X-CSRF-Token': act_csrf2}
        clear_auth_rl()
        barrier = threading.Barrier(10)
        def fire(_i):
            barrier.wait()
            return req(18091, 'POST', '/api/v1/auth/step-up', headers=h_act2, payload={'code': wrong2})[0]
        with ThreadPoolExecutor(max_workers=10) as pool:
            statuses = list(pool.map(fire, range(10)))
        assert all(s == 401 for s in statuses), statuses
        with engine.begin() as conn:
            fa2, lvl2, lu2 = conn.execute(text('SELECT failed_attempts, lockout_level, locked_until FROM public.users WHERE id = :uid'), {'uid': str(uid2)}).one()
            set_rls_context(conn, platform_role='admin')
            lock_cnt = conn.execute(text("SELECT count(*) FROM public.audit_events WHERE action = 'auth.account_locked' AND target_resource_id = :uid"), {'uid': str(uid2)}).scalar_one()
        assert fa2 == 0 and lvl2 == 1 and lu2 is not None and lock_cnt == 1
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)


if __name__ == "__main__":
    unittest.main()
