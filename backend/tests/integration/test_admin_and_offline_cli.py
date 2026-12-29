"""Integration tests for Task 6: Admin user management, step-up enforcement,
non-admin refusal, no self-approval/self-reset, racing dual-control approvals,
expired reset requests, last-active-Admin protection, <=5s session/proxy-cred/WS
revocation, and console-only offline MFA reset CLI (1 Admin, 2+ with/without
--break-glass, and audit failure rollback).

Runs against isolated temp DB `breachlab_task6_test` and live unmodified `create_app()`.
"""

from __future__ import annotations

import json
import subprocess
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TEST_DB = "breachlab_task6_test"


def _run(
    cmd: list[str],
    *,
    check: bool = True,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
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


def _backend_image_and_data_net() -> tuple[str, str]:
    backend_cid = _run(["docker", "compose", "ps", "-q", "backend"]).stdout.strip()
    pg_cid = _run(["docker", "compose", "ps", "-q", "postgres"]).stdout.strip()
    image = _run(["docker", "inspect", "-f", "{{.Config.Image}}", backend_cid]).stdout.strip()
    data_net = _run(
        ["docker", "inspect", "-f", "{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}", pg_cid]
    ).stdout.strip()
    return image, data_net


def _run_offline_cli(
    args: list[str],
    *,
    input_text: str | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    """Run offline_mfa_reset with ONLY pg_audit_append_password mounted (no app_rw, no Redis)."""
    image, data_net = _backend_image_and_data_net()
    secret_path = ROOT / "secrets" / "pg_audit_append_password"
    cmd = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--network",
        data_net,
        "-u",
        "1000:1000",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "-e",
        "SECRETS_DIR=/run/secrets",
        "-e",
        "POSTGRES_HOST=postgres",
        "-e",
        "POSTGRES_PORT=5432",
        "-e",
        f"POSTGRES_DB={TEST_DB}",
        "-v",
        f"{secret_path}:/run/secrets/pg_audit_append_password:ro",
        image,
        "python",
        "-m",
        "app.cli.offline_mfa_reset",
        *args,
    ]
    return _run(cmd, input_text=input_text, check=check)


def _harness(body: str) -> str:
    return f"""
import asyncio
import dataclasses
import http.client
import json
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

import redis
import uvicorn
import websockets
from websockets.exceptions import ConnectionClosed
from sqlalchemy import text

from app.config import Settings
from app.crypto.passwords import hash_password
from app.crypto.totp import current_totp_step, totp_code_for_step
from app.db.rls import set_rls_context
from app.db.session import DatabaseConfig, build_engine
from app.main import create_app
from app.services.sessions import SESSION_COOKIE_HTTPS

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

def start_srv(port_num=18096):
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

def mk_user(role='standard', pw='ValidPass-123456!', status='active', prefix='u'):
    uid = uuid.uuid4()
    email = f'{{prefix}}-{{uid}}@t6.local'
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO public.users (id, email, password_hash, platform_role, status) "
                "VALUES (:id, :email, :ph, :role, :status)"
            ),
            {{'id': str(uid), 'email': email, 'ph': hash_password(pw), 'role': role, 'status': status}},
        )
    return uid, email, pw

def enroll_user(port_num, email, pw):
    clear_auth_rl()
    st, d, tok, _ = req(port_num, 'POST', '/api/v1/auth/login', payload={{'email': email, 'password': pw}})
    assert st == 200 and d['state'] == 'enrollment_only', (st, d)
    hdrs = {{'Cookie': f'{{SESSION_COOKIE_HTTPS}}={{tok}}', 'X-CSRF-Token': d['csrf_token']}}
    st, b, _, _ = req(port_num, 'POST', '/api/v1/auth/mfa/enroll/begin', headers=hdrs)
    assert st == 200
    secret = b['secret']
    step = current_totp_step(time.time())
    code = totp_code_for_step(secret, step)
    st, c, new_tok, _ = req(port_num, 'POST', '/api/v1/auth/mfa/enroll/confirm', headers=hdrs, payload={{'code': code}})
    assert st == 200 and c['state'] == 'active', (st, c)
    return new_tok, c['csrf_token'], secret, c['recovery_codes']

def hdr_for(tok, csrf):
    return {{'Cookie': f'{{SESSION_COOKIE_HTTPS}}={{tok}}', 'X-CSRF-Token': csrf}}

def mk_project(conn, creator_id):
    pid = uuid.uuid4()
    slug = f'p-{{pid.hex[:12]}}'
    set_rls_context(conn, platform_role='admin')
    conn.execute(
        text(
            "INSERT INTO public.projects (id, slug, name, scope_hash, created_by) "
            "VALUES (:id, :slug, :name, :sh, :cb)"
        ),
        {{'id': str(pid), 'slug': slug, 'name': slug, 'sh': '0' * 64, 'cb': str(creator_id)}},
    )
    return pid

def reset_other_admins_inactive(keep_ids):
    with engine.begin() as conn:
        if keep_ids:
            conn.execute(
                text("UPDATE public.users SET status = 'disabled' WHERE platform_role = 'admin' AND status = 'active' AND id <> ALL(CAST(:ids AS pg_catalog.uuid[]))"),
                {{'ids': [str(x) for x in keep_ids]}},
            )
        else:
            conn.execute(
                text("UPDATE public.users SET status = 'disabled' WHERE platform_role = 'admin' AND status = 'active'")
            )

try:
{body}
finally:
    clear_auth_rl()
    rclient.close()
    engine.dispose()
"""


class Task6AdminAndOfflineCLITests(unittest.TestCase):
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

    def test_no_offline_or_break_glass_routes_exposed_on_api(self) -> None:
        body = """
    app_obj = create_app(settings_override=test_settings)
    paths = [getattr(r, 'path', '') for r in app_obj.routes]
    for p in paths:
        low = p.lower()
        assert 'offline' not in low and 'break-glass' not in low and 'break_glass' not in low, f'Forbidden CLI route exposed: {p}'
    assert '/api/v1/admin/users' in paths
    assert '/api/v1/admin/mfa-reset-requests' in paths
    print('PASS')
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_non_admins_refused_on_all_admin_routes(self) -> None:
        body = """
    srv, th = start_srv(18096)
    try:
        dummy_id = str(uuid.uuid4())
        for role in ('standard', 'auditor'):
            uid, email, pw = mk_user(role=role)
            tok, csrf, _, _ = enroll_user(18096, email, pw)
            h = hdr_for(tok, csrf)
            for method, path, payload in (
                ('GET', '/api/v1/admin/users', None),
                ('POST', '/api/v1/admin/users', {'email': f'x-{uuid.uuid4()}@t6.local', 'password': 'ValidPassword-12345!', 'platform_role': 'standard'}),
                ('PATCH', f'/api/v1/admin/users/{dummy_id}', {'status': 'disabled'}),
                ('DELETE', f'/api/v1/admin/users/{dummy_id}/sessions', None),
                ('POST', f'/api/v1/admin/users/{dummy_id}/mfa-reset', {'ticket_ref': 'INC-1', 'reason': 'Lost phone'}),
                ('GET', '/api/v1/admin/mfa-reset-requests', None),
                ('POST', f'/api/v1/admin/mfa-reset-requests/{dummy_id}/approve', None),
                ('POST', f'/api/v1/admin/mfa-reset-requests/{dummy_id}/reject', None),
            ):
                st, d, _, _ = req(18096, method, path, headers=h, payload=payload)
                assert st == 403 and d['error_code'] == 'FORBIDDEN', (role, method, path, st, d)
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_step_up_required_on_every_admin_mutation(self) -> None:
        body = """
    srv, th = start_srv(18096)
    try:
        aid, a_email, a_pw = mk_user(role='admin')
        tok, csrf, _, _ = enroll_user(18096, a_email, a_pw)
        h = hdr_for(tok, csrf)
        uid, _, _ = mk_user(role='standard')
        dummy_req = str(uuid.uuid4())

        # Make step_up_at stale (> 10 min).
        with engine.begin() as conn:
            conn.execute(text("UPDATE public.sessions SET step_up_at = now() - interval '11 minutes' WHERE user_id = :uid"), {'uid': str(aid)})

        # Read-only endpoints still succeed without fresh step-up.
        assert req(18096, 'GET', '/api/v1/admin/users', headers=h)[0] == 200
        assert req(18096, 'GET', '/api/v1/admin/mfa-reset-requests', headers=h)[0] == 200

        # Every mutating admin endpoint MUST return 403 STEP_UP_REQUIRED.
        for method, path, payload in (
            ('POST', '/api/v1/admin/users', {'email': f'new-{uuid.uuid4()}@t6.local', 'password': 'ValidPassword-12345!', 'platform_role': 'standard'}),
            ('PATCH', f'/api/v1/admin/users/{uid}', {'status': 'disabled'}),
            ('DELETE', f'/api/v1/admin/users/{uid}/sessions', None),
            ('POST', f'/api/v1/admin/users/{uid}/mfa-reset', {'ticket_ref': 'INC-2', 'reason': 'Lost device'}),
            ('POST', f'/api/v1/admin/mfa-reset-requests/{dummy_req}/approve', None),
            ('POST', f'/api/v1/admin/mfa-reset-requests/{dummy_req}/reject', None),
        ):
            st, d, _, _ = req(18096, method, path, headers=h, payload=payload)
            assert st == 403 and d['error_code'] == 'STEP_UP_REQUIRED', (method, path, st, d)
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_create_update_unlock_user_and_duplicate_conflict(self) -> None:
        body = """
    srv, th = start_srv(18096)
    try:
        aid, a_email, a_pw = mk_user(role='admin')
        tok, csrf, _, _ = enroll_user(18096, a_email, a_pw)
        h = hdr_for(tok, csrf)

        new_email = f'created-{uuid.uuid4()}@t6.local'
        new_pw = 'CreatedUserStrongPw-2026!'
        st, u, _, _ = req(18096, 'POST', '/api/v1/admin/users', headers=h, payload={'email': new_email, 'password': new_pw, 'platform_role': 'standard'})
        assert st == 201 and u['email'] == new_email and u['mfa_enrolled'] is False, (st, u)
        assert new_pw not in json.dumps(u)

        # Duplicate email rejected with 409.
        st_dup, d_dup, _, _ = req(18096, 'POST', '/api/v1/admin/users', headers=h, payload={'email': new_email, 'password': new_pw, 'platform_role': 'standard'})
        assert st_dup == 409 and d_dup['error_code'] == 'CONFLICT', (st_dup, d_dup)

        # First login of newly created user forces enrollment_only.
        clear_auth_rl()
        st_l, d_l, _, _ = req(18096, 'POST', '/api/v1/auth/login', payload={'email': new_email, 'password': new_pw})
        assert st_l == 200 and d_l['state'] == 'enrollment_only'

        # Lock user out, verify login blocked, then Admin unlock restores login.
        with engine.begin() as conn:
            conn.execute(text("UPDATE public.users SET failed_attempts = 0, lockout_level = 2, locked_until = now() + interval '30 minutes' WHERE id = :uid"), {'uid': u['user_id']})
        assert req(18096, 'POST', '/api/v1/auth/login', payload={'email': new_email, 'password': new_pw})[0] == 401

        st_u, d_u, _, _ = req(18096, 'PATCH', f"/api/v1/admin/users/{u['user_id']}", headers=h, payload={'unlock': True})
        assert st_u == 200 and d_u['lockout_level'] == 0 and d_u['locked_until'] is None, (st_u, d_u)
        assert req(18096, 'POST', '/api/v1/auth/login', payload={'email': new_email, 'password': new_pw})[0] == 200

        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            audit_dump = '\\n'.join(r[0] for r in conn.execute(text('SELECT metadata::text FROM public.audit_events')).all())
            unlock_cnt = conn.execute(text("SELECT count(*) FROM public.audit_events WHERE action = 'admin.user_unlocked' AND target_resource_id = :uid"), {'uid': u['user_id']}).scalar_one()
        assert new_pw not in audit_dump
        assert unlock_cnt == 1
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_no_self_reset_no_self_approval_and_target_cannot_approve(self) -> None:
        body = """
    srv, th = start_srv(18096)
    try:
        a1_id, a1_email, a1_pw = mk_user(role='admin')
        a2_id, a2_email, a2_pw = mk_user(role='admin')
        t1, c1, _, _ = enroll_user(18096, a1_email, a1_pw)
        t2, c2, _, _ = enroll_user(18096, a2_email, a2_pw)
        h1, h2 = hdr_for(t1, c1), hdr_for(t2, c2)

        # Self-reset blocked.
        st_sr, d_sr, _, _ = req(18096, 'POST', f'/api/v1/admin/users/{a1_id}/mfa-reset', headers=h1, payload={'ticket_ref': 'INC-SELF', 'reason': 'Self reset attempt'})
        assert st_sr == 403 and d_sr['error_code'] == 'FORBIDDEN', (st_sr, d_sr)

        # Admin 1 initiates dual-control reset for Admin 2.
        st_req, d_req, _, _ = req(18096, 'POST', f'/api/v1/admin/users/{a2_id}/mfa-reset', headers=h1, payload={'ticket_ref': 'INC-DC-1', 'reason': 'Admin 2 lost authenticator'})
        assert st_req == 200 and d_req['mode'] == 'pending_dual_control' and d_req['status'] == 'pending', (st_req, d_req)
        rid = d_req['request_id']

        # Self-approval AND self-rejection blocked for requester (Admin 1).
        st_sa, _, _, _ = req(18096, 'POST', f'/api/v1/admin/mfa-reset-requests/{rid}/approve', headers=h1)
        st_sj, _, _, _ = req(18096, 'POST', f'/api/v1/admin/mfa-reset-requests/{rid}/reject', headers=h1)
        assert st_sa == 403 and st_sj == 403, (st_sa, st_sj)

        # Target Admin (Admin 2) cannot approve or reject own reset request.
        st_ta, _, _, _ = req(18096, 'POST', f'/api/v1/admin/mfa-reset-requests/{rid}/approve', headers=h2)
        st_tj, _, _, _ = req(18096, 'POST', f'/api/v1/admin/mfa-reset-requests/{rid}/reject', headers=h2)
        assert st_ta == 403 and st_tj == 403, (st_ta, st_tj)

        # Verify Admin 2 still has MFA enrolled and request remains pending.
        with engine.begin() as conn:
            mfa_cnt = conn.execute(text('SELECT count(*) FROM public.user_mfa WHERE user_id = :uid'), {'uid': str(a2_id)}).scalar_one()
            req_st = conn.execute(text('SELECT status FROM public.mfa_reset_requests WHERE id = :rid'), {'rid': rid}).scalar_one()
        assert mfa_cnt == 1 and req_st == 'pending'
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_two_approvals_racing_execute_reset_once(self) -> None:
        body = """
    srv, th = start_srv(18096)
    try:
        req_id_u, req_email, req_pw = mk_user(role='admin')
        tgt_id, tgt_email, tgt_pw = mk_user(role='admin')
        ap1_id, ap1_email, ap1_pw = mk_user(role='admin')
        ap2_id, ap2_email, ap2_pw = mk_user(role='admin')

        t_req, c_req, _, _ = enroll_user(18096, req_email, req_pw)
        enroll_user(18096, tgt_email, tgt_pw)
        t_ap1, c_ap1, _, _ = enroll_user(18096, ap1_email, ap1_pw)
        t_ap2, c_ap2, _, _ = enroll_user(18096, ap2_email, ap2_pw)

        st, d, _, _ = req(18096, 'POST', f'/api/v1/admin/users/{tgt_id}/mfa-reset', headers=hdr_for(t_req, c_req), payload={'ticket_ref': 'INC-RACE', 'reason': 'Concurrent approval race test'})
        assert st == 200 and d['mode'] == 'pending_dual_control'
        rid = d['request_id']

        barrier = threading.Barrier(2)
        def approve(hdrs):
            barrier.wait()
            return req(18096, 'POST', f'/api/v1/admin/mfa-reset-requests/{rid}/approve', headers=hdrs)[0]
        with ThreadPoolExecutor(max_workers=2) as pool:
            statuses = sorted(pool.map(approve, [hdr_for(t_ap1, c_ap1), hdr_for(t_ap2, c_ap2)]))
        assert statuses == [200, 409], f'Expected [200, 409], got {statuses}'

        with engine.begin() as conn:
            mfa_cnt = conn.execute(text('SELECT count(*) FROM public.user_mfa WHERE user_id = :uid'), {'uid': str(tgt_id)}).scalar_one()
            rc_cnt = conn.execute(text('SELECT count(*) FROM public.recovery_codes WHERE user_id = :uid'), {'uid': str(tgt_id)}).scalar_one()
            banner = conn.execute(text('SELECT mfa_reset_banner FROM public.users WHERE id = :uid'), {'uid': str(tgt_id)}).scalar_one()
            r_status = conn.execute(text('SELECT status FROM public.mfa_reset_requests WHERE id = :rid'), {'rid': rid}).scalar_one()
            set_rls_context(conn, platform_role='admin')
            exec_cnt = conn.execute(
                text("SELECT count(*) FROM public.audit_events WHERE action = 'auth.mfa_reset' AND target_resource_id = :uid AND metadata->>'request_id' = :rid"),
                {'uid': str(tgt_id), 'rid': rid},
            ).scalar_one()
            app_cnt = conn.execute(
                text("SELECT count(*) FROM public.audit_events WHERE action = 'auth.mfa_reset_approved' AND target_resource_id = :rid"),
                {'rid': rid},
            ).scalar_one()
        assert mfa_cnt == 0 and rc_cnt == 0 and banner is True and r_status == 'executed'
        assert exec_cnt == 1 and app_cnt == 1, (exec_cnt, app_cnt)
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_expired_reset_request_refused_and_persisted_expired(self) -> None:
        body = """
    srv, th = start_srv(18096)
    try:
        a1_id, a1_email, a1_pw = mk_user(role='admin')
        a2_id, a2_email, a2_pw = mk_user(role='admin')
        tgt_id, tgt_email, tgt_pw = mk_user(role='admin')
        t1, c1, _, _ = enroll_user(18096, a1_email, a1_pw)
        t2, c2, _, _ = enroll_user(18096, a2_email, a2_pw)
        enroll_user(18096, tgt_email, tgt_pw)

        # Request 1: approve after expiry -> 409 REQUEST_EXPIRED and persisted status='expired'.
        st1, d1, _, _ = req(18096, 'POST', f'/api/v1/admin/users/{tgt_id}/mfa-reset', headers=hdr_for(t1, c1), payload={'ticket_ref': 'INC-EXP-1', 'reason': 'Expired approve test'})
        assert st1 == 200
        rid1 = d1['request_id']
        with engine.begin() as conn:
            conn.execute(text("UPDATE public.mfa_reset_requests SET expires_at = now() - interval '1 second' WHERE id = :rid"), {'rid': rid1})
        st_ap, d_ap, _, _ = req(18096, 'POST', f'/api/v1/admin/mfa-reset-requests/{rid1}/approve', headers=hdr_for(t2, c2))
        assert st_ap == 409 and d_ap['error_code'] == 'REQUEST_EXPIRED', (st_ap, d_ap)

        # Request 2: reject after expiry -> 409 REQUEST_EXPIRED and persisted status='expired'.
        st2, d2, _, _ = req(18096, 'POST', f'/api/v1/admin/users/{tgt_id}/mfa-reset', headers=hdr_for(t1, c1), payload={'ticket_ref': 'INC-EXP-2', 'reason': 'Expired reject test'})
        assert st2 == 200
        rid2 = d2['request_id']
        with engine.begin() as conn:
            conn.execute(text("UPDATE public.mfa_reset_requests SET expires_at = now() - interval '1 second' WHERE id = :rid"), {'rid': rid2})
        st_rj, d_rj, _, _ = req(18096, 'POST', f'/api/v1/admin/mfa-reset-requests/{rid2}/reject', headers=hdr_for(t2, c2))
        assert st_rj == 409 and d_rj['error_code'] == 'REQUEST_EXPIRED', (st_rj, d_rj)

        with engine.begin() as conn:
            st_db1 = conn.execute(text('SELECT status FROM public.mfa_reset_requests WHERE id = :rid'), {'rid': rid1}).scalar_one()
            st_db2 = conn.execute(text('SELECT status FROM public.mfa_reset_requests WHERE id = :rid'), {'rid': rid2}).scalar_one()
            mfa_cnt = conn.execute(text('SELECT count(*) FROM public.user_mfa WHERE user_id = :uid'), {'uid': str(tgt_id)}).scalar_one()
        assert st_db1 == 'expired' and st_db2 == 'expired' and mfa_cnt == 1, (st_db1, st_db2, mfa_cnt)
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_last_active_admin_cannot_be_disabled_deactivated_or_demoted(self) -> None:
        body = """
    srv, th = start_srv(18096)
    try:
        # Ensure sole active Admin scenario inside test DB.
        a1_id, a1_email, a1_pw = mk_user(role='admin')
        reset_other_admins_inactive([a1_id])
        t1, c1, _, _ = enroll_user(18096, a1_email, a1_pw)
        h1 = hdr_for(t1, c1)

        for payload in (
            {'status': 'disabled'},
            {'status': 'deactivated'},
            {'platform_role': 'standard'},
            {'platform_role': 'auditor'},
        ):
            st, d, _, _ = req(18096, 'PATCH', f'/api/v1/admin/users/{a1_id}', headers=h1, payload=payload)
            assert st == 409 and d['error_code'] == 'LAST_ADMIN', (payload, st, d)

        # Simultaneous mutual-demotion race between exactly 2 active Admins:
        # strictly one succeeds, one fails with 409, active Admin count stays 1!
        a2_id, a2_email, a2_pw = mk_user(role='admin')
        t2, c2, _, _ = enroll_user(18096, a2_email, a2_pw)
        h2 = hdr_for(t2, c2)

        barrier = threading.Barrier(2)
        def demote(hdrs, target_id):
            barrier.wait()
            return req(18096, 'PATCH', f'/api/v1/admin/users/{target_id}', headers=hdrs, payload={'platform_role': 'standard'})[0]
        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(demote, h1, a2_id)
            f2 = pool.submit(demote, h2, a1_id)
            pair = sorted([f1.result(), f2.result()])
        assert pair in ([200, 409], [200, 401]), f'Expected [200, 409] or [200, 401], got {pair}'

        with engine.begin() as conn:
            cnt = conn.execute(text("SELECT count(*) FROM public.users WHERE platform_role = 'admin' AND status = 'active'")).scalar_one()
        assert cnt == 1, cnt
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_sessions_proxy_creds_and_websockets_revoked_within_5s(self) -> None:
        body = """
    srv, th = start_srv(18096)
    try:
        a1_id, a1_email, a1_pw = mk_user(role='admin')
        a2_id, a2_email, a2_pw = mk_user(role='admin')
        t1, c1, _, _ = enroll_user(18096, a1_email, a1_pw)
        t2, c2, _, _ = enroll_user(18096, a2_email, a2_pw)
        h1, h2 = hdr_for(t1, c1), hdr_for(t2, c2)

        def create_proxy_cred(uid):
            with engine.begin() as conn:
                sid = conn.execute(text('SELECT id FROM public.sessions WHERE user_id = :uid AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1'), {'uid': str(uid)}).scalar_one()
                pid = mk_project(conn, uid)
                cid = uuid.uuid4()
                set_rls_context(conn, platform_role='admin')
                conn.execute(
                    text(
                        "INSERT INTO public.proxy_credentials (id, user_id, project_id, session_id, token_hash, expires_at) "
                        "VALUES (:id, :uid, :pid, :sid, :th, now() + interval '12 hours')"
                    ),
                    {'id': str(cid), 'uid': str(uid), 'pid': str(pid), 'sid': str(sid), 'th': uuid.uuid4().hex * 2},
                )
            return cid

        def assert_revoked_ws_and_http(target_tok, target_csrf, cred_id, trigger_fn):
            async def run_check():
                ws_hdrs = {'Cookie': f'{SESSION_COOKIE_HTTPS}={target_tok}', 'Origin': allowed_origin}
                async with websockets.connect('ws://127.0.0.1:18096/ws', additional_headers=ws_hdrs) as ws:
                    await ws.send(json.dumps({'action': 'auth', 'csrf_token': target_csrf}))
                    ack = json.loads(await asyncio.wait_for(ws.recv(), timeout=3))
                    assert ack.get('type') == 'auth.ok', ack
                    t0 = time.monotonic()
                    trigger_fn()
                    try:
                        await asyncio.wait_for(ws.recv(), timeout=5.0)
                        raise AssertionError('Expected WS closure on revocation')
                    except ConnectionClosed as cc:
                        elapsed = time.monotonic() - t0
                        assert elapsed <= 5.0, f'WS took too long to close: {elapsed:.2f}s'
                        assert cc.code == 4401, (cc.code, cc.reason)
            asyncio.run(run_check())
            st_after, _, _, _ = req(18096, 'GET', '/api/v1/me', headers=hdr_for(target_tok, target_csrf))
            assert st_after == 401, st_after
            with engine.begin() as conn:
                set_rls_context(conn, platform_role='admin')
                rev_at = conn.execute(text('SELECT revoked_at FROM public.proxy_credentials WHERE id = :cid'), {'cid': str(cred_id)}).scalar_one()
            assert rev_at is not None, 'proxy_credential was not revoked'

        # Case A: Non-Admin immediate MFA reset.
        u1, u1_e, u1_pw = mk_user(role='standard')
        ut1, uc1, _, _ = enroll_user(18096, u1_e, u1_pw)
        pc1 = create_proxy_cred(u1)
        assert_revoked_ws_and_http(ut1, uc1, pc1, lambda: assert_ok(req(18096, 'POST', f'/api/v1/admin/users/{u1}/mfa-reset', headers=h1, payload={'ticket_ref': 'INC-REV-1', 'reason': 'Phone lost'})))

        # Case B: Admin disable user.
        u2, u2_e, u2_pw = mk_user(role='standard')
        ut2, uc2, _, _ = enroll_user(18096, u2_e, u2_pw)
        pc2 = create_proxy_cred(u2)
        assert_revoked_ws_and_http(ut2, uc2, pc2, lambda: assert_ok(req(18096, 'PATCH', f'/api/v1/admin/users/{u2}', headers=h1, payload={'status': 'disabled'})))

        # Case C: Admin force-revoke sessions.
        u3, u3_e, u3_pw = mk_user(role='standard')
        ut3, uc3, _, _ = enroll_user(18096, u3_e, u3_pw)
        pc3 = create_proxy_cred(u3)
        assert_revoked_ws_and_http(ut3, uc3, pc3, lambda: assert_ok(req(18096, 'DELETE', f'/api/v1/admin/users/{u3}/sessions', headers=h1)))

        # Case D: Admin dual-control MFA reset approval.
        a3, a3_e, a3_pw = mk_user(role='admin')
        at3, ac3, _, _ = enroll_user(18096, a3_e, a3_pw)
        pc4 = create_proxy_cred(a3)
        st_r, d_r, _, _ = req(18096, 'POST', f'/api/v1/admin/users/{a3}/mfa-reset', headers=h1, payload={'ticket_ref': 'INC-REV-4', 'reason': 'Admin phone lost'})
        assert st_r == 200
        assert_revoked_ws_and_http(at3, ac3, pc4, lambda: assert_ok(req(18096, 'POST', f"/api/v1/admin/mfa-reset-requests/{d_r['request_id']}/approve", headers=h2)))
        print('PASS')
    finally:
        stop_srv(srv, th)

def assert_ok(resp):
    assert resp[0] == 200, resp
"""
        # Put assert_ok before try block cleanly.
        patched = _harness(body).replace("def assert_ok(resp):\n    assert resp[0] == 200, resp", "")
        patched = "def assert_ok(resp):\n    assert resp[0] == 200, resp\n" + patched
        self.assertIn("PASS", _run_in_backend(patched).stdout)

    def test_offline_cli_matrix_and_audit_failure_rollback(self) -> None:
        # Prepare sole active Admin with MFA enrolled, active session, and proxy credential.
        setup_sole = """
    srv, th = start_srv(18096)
    try:
        a1_id, a1_email, a1_pw = mk_user(role='admin', prefix='cli1')
        reset_other_admins_inactive([a1_id])
        tok1, csrf1, _, _ = enroll_user(18096, a1_email, a1_pw)
        with engine.begin() as conn:
            sid1 = conn.execute(text('SELECT id FROM public.sessions WHERE user_id = :uid AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1'), {'uid': str(a1_id)}).scalar_one()
            pid1 = mk_project(conn, a1_id)
            pc1 = uuid.uuid4()
            set_rls_context(conn, platform_role='admin')
            conn.execute(
                text(
                    "INSERT INTO public.proxy_credentials (id, user_id, project_id, session_id, token_hash, expires_at) "
                    "VALUES (:id, :uid, :pid, :sid, :th, now() + interval '12 hours')"
                ),
                {'id': str(pc1), 'uid': str(a1_id), 'pid': str(pid1), 'sid': str(sid1), 'th': uuid.uuid4().hex * 2},
            )
        print(json.dumps({'id': str(a1_id), 'email': a1_email, 'pw': a1_pw, 'tok': tok1, 'csrf': csrf1, 'pc': str(pc1)}))
    finally:
        stop_srv(srv, th)
"""
        sole = json.loads(_run_in_backend(_harness(setup_sole)).stdout.strip().splitlines()[-1])

        # 1a. Sole Admin: wrong confirmation email aborts.
        bad_confirm = _run_offline_cli(
            ["--email", sole["email"], "--reason", "INC-CLI-1 lost device"],
            input_text="wrong@t6.local\n",
            check=False,
        )
        self.assertNotEqual(bad_confirm.returncode, 0)

        # 1a-bis. Least privilege: audit_append still CANNOT read encrypted_totp_secret or code_hash.
        denied_mfa = _psql_super(
            "SET ROLE audit_append; SELECT encrypted_totp_secret FROM public.user_mfa LIMIT 1;",
            check=False,
        )
        self.assertNotEqual(denied_mfa.returncode, 0)
        self.assertIn("permission denied", denied_mfa.stderr.lower())
        denied_rc = _psql_super(
            "SET ROLE audit_append; SELECT code_hash FROM public.recovery_codes LIMIT 1;",
            check=False,
        )
        self.assertNotEqual(denied_rc.returncode, 0)
        self.assertIn("permission denied", denied_rc.stderr.lower())

        # 1b. Sole Admin without --break-glass succeeds via audit_append role only.
        ok_sole = _run_offline_cli(
            ["--email", sole["email"], "--reason", "INC-CLI-1 sole admin lost device"],
            input_text=sole["email"] + "\n",
        )
        self.assertIn("break_glass=false", ok_sole.stdout)
        self.assertIn("active_admin_count=1", ok_sole.stdout)

        # Verify DB effects + HTTP session immediately dead (401) + re-enroll forced!
        verify_sole = f"""
    srv, th = start_srv(18096)
    try:
        uid = '{sole["id"]}'
        st_me, _, _, _ = req(18096, 'GET', '/api/v1/me', headers=hdr_for('{sole["tok"]}', '{sole["csrf"]}'))
        assert st_me == 401, st_me
        clear_auth_rl()
        st_l, d_l, _, _ = req(18096, 'POST', '/api/v1/auth/login', payload={{'email': '{sole["email"]}', 'password': '{sole["pw"]}'}})
        assert st_l == 200 and d_l['state'] == 'enrollment_only', (st_l, d_l)
        with engine.begin() as conn:
            mfa = conn.execute(text('SELECT count(*) FROM public.user_mfa WHERE user_id = :u'), {{'u': uid}}).scalar_one()
            rc = conn.execute(text('SELECT count(*) FROM public.recovery_codes WHERE user_id = :u'), {{'u': uid}}).scalar_one()
            banner = conn.execute(text('SELECT mfa_reset_banner FROM public.users WHERE id = :u'), {{'u': uid}}).scalar_one()
            set_rls_context(conn, platform_role='admin')
            pc_rev = conn.execute(text("SELECT revoked_at FROM public.proxy_credentials WHERE id = '{sole['pc']}'")).scalar_one()
            meta = conn.execute(
                text("SELECT metadata::text FROM public.audit_events WHERE action = 'auth.offline_mfa_reset' AND target_resource_id = :u ORDER BY seq_no DESC LIMIT 1"),
                {{'u': uid}},
            ).scalar_one()
        parsed = json.loads(meta)
        assert mfa == 0 and rc == 0 and banner is True and pc_rev is not None
        assert parsed['break_glass'] is False and parsed['active_admin_count'] == 1, parsed
        assert parsed['reason'] == 'INC-CLI-1 sole admin lost device' and parsed.get('hostname') and parsed.get('os_user')
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(verify_sole)).stdout)

        # 2. Setup 2 active Admins (both enrolled, with sessions & proxy creds).
        setup_two = """
    srv, th = start_srv(18096)
    try:
        a1_id, a1_email, a1_pw = mk_user(role='admin', prefix='cli2a')
        a2_id, a2_email, a2_pw = mk_user(role='admin', prefix='cli2b')
        reset_other_admins_inactive([a1_id, a2_id])
        tok1, csrf1, _, _ = enroll_user(18096, a1_email, a1_pw)
        enroll_user(18096, a2_email, a2_pw)
        with engine.begin() as conn:
            sid1 = conn.execute(text('SELECT id FROM public.sessions WHERE user_id = :uid AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1'), {'uid': str(a1_id)}).scalar_one()
            pid1 = mk_project(conn, a1_id)
            pc1 = uuid.uuid4()
            set_rls_context(conn, platform_role='admin')
            conn.execute(
                text(
                    "INSERT INTO public.proxy_credentials (id, user_id, project_id, session_id, token_hash, expires_at) "
                    "VALUES (:id, :uid, :pid, :sid, :th, now() + interval '12 hours')"
                ),
                {'id': str(pc1), 'uid': str(a1_id), 'pid': str(pid1), 'sid': str(sid1), 'th': uuid.uuid4().hex * 2},
            )
        print(json.dumps({'id': str(a1_id), 'email': a1_email, 'pw': a1_pw, 'tok': tok1, 'csrf': csrf1, 'pc': str(pc1)}))
    finally:
        stop_srv(srv, th)
"""
        two = json.loads(_run_in_backend(_harness(setup_two)).stdout.strip().splitlines()[-1])

        # 2a. 2 active Admins WITHOUT --break-glass MUST be refused.
        refused = _run_offline_cli(
            ["--email", two["email"], "--reason", "INC-CLI-2 missing flag"],
            input_text=two["email"] + "\n",
            check=False,
        )
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("--break-glass", refused.stderr)

        # 2b. 2 active Admins WITH --break-glass and wrong confirmation phrase MUST abort.
        bad_bg = _run_offline_cli(
            ["--email", two["email"], "--reason", "INC-CLI-2 bad phrase", "--break-glass"],
            input_text=two["email"] + "\nWRONG\n",
            check=False,
        )
        self.assertNotEqual(bad_bg.returncode, 0)

        # 2c. Audit-write failure rollback test (install failing BEFORE INSERT trigger temporarily).
        _psql_super(
            """
            CREATE OR REPLACE FUNCTION public.test_fail_offline_audit()
            RETURNS TRIGGER LANGUAGE plpgsql AS $$
            BEGIN
                IF NEW.action = 'auth.offline_mfa_reset' THEN
                    RAISE EXCEPTION 'simulated audit write failure';
                END IF;
                RETURN NEW;
            END;
            $$;
            CREATE TRIGGER trg_test_fail_offline_audit
                BEFORE INSERT ON public.audit_events
                FOR EACH ROW EXECUTE FUNCTION public.test_fail_offline_audit();
            """
        )
        try:
            rb = _run_offline_cli(
                ["--email", two["email"], "--reason", "INC-CLI-2 rollback test", "--break-glass"],
                input_text=two["email"] + "\nBREAK-GLASS\n",
                check=False,
            )
            self.assertNotEqual(rb.returncode, 0)
            # Confirm complete rollback of MFA, recovery codes, banner, sessions, proxy creds!
            check_rb = _psql_super(
                f"""
                SELECT
                    (SELECT count(*) FROM public.user_mfa WHERE user_id = '{two["id"]}'),
                    (SELECT count(*) FROM public.recovery_codes WHERE user_id = '{two["id"]}'),
                    (SELECT mfa_reset_banner FROM public.users WHERE id = '{two["id"]}'),
                    (SELECT count(*) FROM public.sessions WHERE user_id = '{two["id"]}' AND revoked_at IS NULL),
                    (SELECT count(*) FROM public.proxy_credentials WHERE id = '{two["pc"]}' AND revoked_at IS NULL);
                """
            ).stdout.strip()
            self.assertEqual(check_rb, "1|10|f|1|1", check_rb)
        finally:
            _psql_super(
                """
                DROP TRIGGER IF EXISTS trg_test_fail_offline_audit ON public.audit_events;
                DROP FUNCTION IF EXISTS public.test_fail_offline_audit();
                """
            )

        # 2d. 2 active Admins WITH --break-glass and valid confirmations succeeds!
        ok_bg = _run_offline_cli(
            ["--user-id", two["id"], "--reason", "INC-CLI-2 both admins locked", "--break-glass"],
            input_text=two["email"] + "\nBREAK-GLASS\n",
        )
        self.assertIn("break_glass=true", ok_bg.stdout)
        self.assertIn("active_admin_count=2", ok_bg.stdout)
        self.assertIn("Alert remaining active Admin", ok_bg.stdout)

        verify_bg = f"""
    uid = '{two["id"]}'
    with engine.begin() as conn:
        mfa = conn.execute(text('SELECT count(*) FROM public.user_mfa WHERE user_id = :u'), {{'u': uid}}).scalar_one()
        rc = conn.execute(text('SELECT count(*) FROM public.recovery_codes WHERE user_id = :u'), {{'u': uid}}).scalar_one()
        banner = conn.execute(text('SELECT mfa_reset_banner FROM public.users WHERE id = :u'), {{'u': uid}}).scalar_one()
        sess_open = conn.execute(text('SELECT count(*) FROM public.sessions WHERE user_id = :u AND revoked_at IS NULL'), {{'u': uid}}).scalar_one()
        set_rls_context(conn, platform_role='admin')
        pc_rev = conn.execute(text("SELECT revoked_at FROM public.proxy_credentials WHERE id = '{two['pc']}'")).scalar_one()
        meta = conn.execute(
            text("SELECT metadata::text FROM public.audit_events WHERE action = 'auth.offline_mfa_reset' AND target_resource_id = :u ORDER BY seq_no DESC LIMIT 1"),
            {{'u': uid}},
        ).scalar_one()
        v = conn.execute(text('SELECT integrity_status FROM public.verify_audit_chain()')).scalar_one()
    parsed = json.loads(meta)
    assert mfa == 0 and rc == 0 and banner is True and sess_open == 0 and pc_rev is not None
    assert parsed['break_glass'] is True and parsed['active_admin_count'] == 2, parsed
    assert v == 'OK', v
    print('PASS')
"""
        self.assertIn("PASS", _run_in_backend(_harness(verify_bg)).stdout)


if __name__ == "__main__":
    unittest.main()
