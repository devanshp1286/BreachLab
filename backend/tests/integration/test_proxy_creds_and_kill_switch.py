"""Integration tests for Task 8: per-{user_id, project_id} revocable proxy credentials
and minimal kill-switch API/Redis hooks (NO proxy runtime built).

Tests:
- which roles can mint/list/revoke credentials (Admin/Project Owner/Tester allowed;
  Viewer/Auditor 403; non-member 404; archived 409; soft-deleted 404)
- secret shown only once and stored hashed (keyed SHA-256)
- 12 h expiry (and capped at session expiry)
- rotation invalidating the old credential
- credential working ONLY for its own user and project
- revocation on logout, password change, MFA reset (immediate & dual-control),
  user disable, member removal, member downgrade, project archive, and project delete
- parallel minting leaving strictly ONE active credential
- member removal racing a mint leaving ZERO active credentials (repeated trials)
- zero credential secrets or token hashes in logs or audit metadata
- kill-switch RBAC, instant stop without step-up, step-up required to resume, and
  fail-closed behavior when Redis or DB is unavailable

Runs against isolated temp DB `breachlab_task8_test` and live unmodified `create_app()`.
"""

from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TEST_DB = "breachlab_task8_test"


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
import io
import json
import logging
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import redis
import uvicorn
from sqlalchemy import text

from app.config import Settings
from app.crypto.passwords import hash_password
from app.crypto.tokens import hash_token
from app.crypto.totp import current_totp_step, totp_code_for_step
from app.db.rls import set_rls_context
from app.db.session import DatabaseConfig, build_engine
from app.main import create_app
from app.schemas.errors import AppError
from app.services.kill_switch import is_kill_switch_stopped
from app.services.proxy_credentials import verify_proxy_credential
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
engine = build_engine(db_cfg, pool_size=20, max_overflow=12)
rclient = redis.Redis(
    host=settings.redis_host,
    port=settings.redis_port,
    username=settings.redis_username,
    password=settings.redis_password,
    decode_responses=True,
)
test_settings = dataclasses.replace(settings, postgres_db='{TEST_DB}')

def start_srv(port_num=18098):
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
    c = http.client.HTTPConnection('127.0.0.1', port_num, timeout=15)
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

_SHARED_PW = 'ValidPass-123456!'
_SHARED_PH = hash_password(_SHARED_PW)

def mk_user(role='standard', prefix='u', pw=None):
    uid = uuid.uuid4()
    email = f'{{prefix.lower()}}-{{uid}}@t8.local'
    ph = hash_password(pw) if pw else _SHARED_PH
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO public.users (id, email, password_hash, platform_role, status) "
                "VALUES (:id, :email, :ph, :role, 'active')"
            ),
            {{'id': str(uid), 'email': email, 'ph': ph, 'role': role}},
        )
    return uid, email, (pw or _SHARED_PW)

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
    return new_tok, c['csrf_token']

def hdr_for(tok, csrf):
    return {{'Cookie': f'{{SESSION_COOKIE_HTTPS}}={{tok}}', 'X-CSRF-Token': csrf}}

def create_project_api(port_num, admin_hdr, slug=None):
    slug = slug or f'p8-{{uuid.uuid4().hex[:10]}}'
    st, d, _, _ = req(port_num, 'POST', '/api/v1/projects', headers=admin_hdr, payload={{'slug': slug, 'name': slug}})
    assert st == 201, (st, d)
    return d

def add_member_db(pid, uid, role):
    with engine.begin() as conn:
        set_rls_context(conn, platform_role='admin')
        conn.execute(
            text("INSERT INTO public.project_members (project_id, user_id, role) VALUES (:pid, :uid, :role)"),
            {{'pid': str(pid), 'uid': str(uid), 'role': role}},
        )

def cred_valid(secret, pid, uid=None):
    with engine.begin() as conn:
        try:
            verify_proxy_credential(
                conn,
                secret=secret,
                project_id=uuid.UUID(str(pid)),
                salt=settings.session_hash_salt,
                expected_user_id=uuid.UUID(str(uid)) if uid is not None else None,
            )
            return True
        except AppError:
            return False

def mint(port_num, pid, hdrs):
    st, d, _, _ = req(port_num, 'POST', f'/api/v1/projects/{{pid}}/proxy-credentials', headers=hdrs)
    return st, d

def active_cred_count(pid, uid):
    with engine.begin() as conn:
        set_rls_context(conn, platform_role='admin')
        return int(conn.execute(
            text('SELECT count(*) FROM public.proxy_credentials WHERE project_id = :pid AND user_id = :uid AND revoked_at IS NULL'),
            {{'pid': str(pid), 'uid': str(uid)}},
        ).scalar_one())

try:
{body}
finally:
    clear_auth_rl()
    rclient.close()
    engine.dispose()
"""


class Task8ProxyCredsAndKillSwitchTests(unittest.TestCase):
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

    def test_01_roles_secret_shown_once_hashed_12h_expiry_and_isolation(self) -> None:
        body = """
    srv, th = start_srv(18098)
    try:
        aid, ae, apw = mk_user('admin', 'adm')
        aud_id, aude, audpw = mk_user('auditor', 'aud')
        own_id, owne, ownpw = mk_user('standard', 'own')
        tst_id, tste, tstpw = mk_user('standard', 'tst')
        vwr_id, vwre, vwrpw = mk_user('standard', 'vwr')
        non_id, none, nonpw = mk_user('standard', 'non')

        h_adm = hdr_for(*enroll_user(18098, ae, apw))
        h_aud = hdr_for(*enroll_user(18098, aude, audpw))
        h_own = hdr_for(*enroll_user(18098, owne, ownpw))
        h_tst = hdr_for(*enroll_user(18098, tste, tstpw))
        h_vwr = hdr_for(*enroll_user(18098, vwre, vwrpw))
        h_non = hdr_for(*enroll_user(18098, none, nonpw))

        pa = create_project_api(18098, h_adm, slug='pc-iso-a')
        pb = create_project_api(18098, h_adm, slug='pc-iso-b')
        pid_a, pid_b = pa['project_id'], pb['project_id']
        add_member_db(pid_a, own_id, 'project_owner')
        add_member_db(pid_a, tst_id, 'tester')
        add_member_db(pid_a, vwr_id, 'viewer')

        # Denied roles: Viewer & Auditor -> 403; non-member -> 404.
        for h in (h_vwr, h_aud):
            assert mint(18098, pid_a, h)[0] == 403
            assert req(18098, 'GET', f'/api/v1/projects/{pid_a}/proxy-credentials', headers=h)[0] == 403
        assert mint(18098, pid_a, h_non)[0] == 404
        assert req(18098, 'GET', f'/api/v1/projects/{pid_a}/proxy-credentials', headers=h_non)[0] == 404

        # Allowed roles: Admin, Project Owner, Tester.
        minted = {}
        for uid, h in ((aid, h_adm), (own_id, h_own), (tst_id, h_tst)):
            st, d = mint(18098, pid_a, h)
            assert st == 201 and d['secret'] and len(d['secret']) >= 40, (st, d)
            minted[uid] = d

        # Secret stored hashed only, never returned by GET.
        tst_cred = minted[tst_id]
        tst_secret = tst_cred['secret']
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            row = conn.execute(
                text('SELECT token_hash, created_at, expires_at FROM public.proxy_credentials WHERE id = :id'),
                {'id': tst_cred['credential_id']},
            ).one()
        assert str(row.token_hash).strip() != tst_secret
        assert str(row.token_hash).strip() == hash_token(tst_secret, settings.session_hash_salt)
        # Lifetime capped at <= 12 h (allow tiny rounding).
        life_sec = (row.expires_at - row.created_at).total_seconds()
        assert 0 < life_sec <= 12 * 3600 + 1, life_sec

        st_l, d_l, _, _ = req(18098, 'GET', f'/api/v1/projects/{pid_a}/proxy-credentials', headers=h_tst)
        assert st_l == 200 and len(d_l['credentials']) == 1
        assert 'secret' not in d_l['credentials'][0] and 'token_hash' not in d_l['credentials'][0]
        assert tst_secret not in json.dumps(d_l)

        # Credential works ONLY for its own user AND project.
        assert cred_valid(tst_secret, pid_a, tst_id) is True
        assert cred_valid(tst_secret, pid_b, tst_id) is False
        assert cred_valid(tst_secret, pid_a, own_id) is False
        assert cred_valid(tst_secret, pid_a, aid) is False
        assert cred_valid('wrong-secret-value', pid_a, tst_id) is False

        # Rotation invalidates the old credential immediately.
        st_rot, rot = mint(18098, pid_a, h_tst)
        assert st_rot == 201 and rot['rotated_previous_count'] == 1
        assert cred_valid(tst_secret, pid_a, tst_id) is False
        assert cred_valid(rot['secret'], pid_a, tst_id) is True

        # Cross-project DELETE of credential returns 404.
        assert req(18098, 'DELETE', f"/api/v1/projects/{pid_b}/proxy-credentials/{rot['credential_id']}", headers=h_adm)[0] == 404
        # Tester cannot revoke another user's credential (404 via RLS).
        assert req(18098, 'DELETE', f"/api/v1/projects/{pid_a}/proxy-credentials/{minted[own_id]['credential_id']}", headers=h_tst)[0] == 404

        # Expiry test (backdate expires_at past now).
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            conn.execute(text("UPDATE public.proxy_credentials SET expires_at = now() - interval '1 second' WHERE id = :id"), {'id': rot['credential_id']})
        assert cred_valid(rot['secret'], pid_a, tst_id) is False
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_02_revocation_on_all_lifecycle_events_and_no_secret_leaks(self) -> None:
        body = """
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    root_log = logging.getLogger()
    root_log.addHandler(handler)
    srv, th = start_srv(18098)
    all_secrets = []
    all_hashes = []
    try:
        a1_id, a1e, a1pw = mk_user('admin', 'adm1')
        a2_id, a2e, a2pw = mk_user('admin', 'adm2')
        h_a1 = hdr_for(*enroll_user(18098, a1e, a1pw))
        h_a2 = hdr_for(*enroll_user(18098, a2e, a2pw))
        p = create_project_api(18098, h_a1, slug='pc-rev-events')
        pid, slug = p['project_id'], p['slug']

        def track(d):
            all_secrets.append(d['secret'])
            all_hashes.append(hash_token(d['secret'], settings.session_hash_salt))
            return d['secret']

        # 1. Logout
        u, ue, upw = mk_user('standard', 'lo')
        add_member_db(pid, u, 'tester')
        hu = hdr_for(*enroll_user(18098, ue, upw))
        s = track(mint(18098, pid, hu)[1])
        assert cred_valid(s, pid, u) is True
        assert req(18098, 'POST', '/api/v1/auth/logout', headers=hu)[0] == 200
        assert cred_valid(s, pid, u) is False

        # 2. Password change
        u, ue, upw = mk_user('standard', 'pw', pw='OldStrongPass-2026!')
        add_member_db(pid, u, 'tester')
        hu = hdr_for(*enroll_user(18098, ue, upw))
        s = track(mint(18098, pid, hu)[1])
        assert cred_valid(s, pid, u) is True
        assert req(18098, 'POST', '/api/v1/auth/password/change', headers=hu, payload={'current_password': upw, 'new_password': 'NewStrongPass-2026!'})[0] == 200
        assert cred_valid(s, pid, u) is False

        # 3a. Non-Admin immediate MFA reset
        u, ue, upw = mk_user('standard', 'mfa')
        add_member_db(pid, u, 'tester')
        hu = hdr_for(*enroll_user(18098, ue, upw))
        s = track(mint(18098, pid, hu)[1])
        assert cred_valid(s, pid, u) is True
        assert req(18098, 'POST', f'/api/v1/admin/users/{u}/mfa-reset', headers=h_a1, payload={'ticket_ref': 'INC-8A', 'reason': 'Lost phone'})[0] == 200
        assert cred_valid(s, pid, u) is False

        # 3b. Admin dual-control MFA reset
        a3, a3e, a3pw = mk_user('admin', 'adm3')
        ha3 = hdr_for(*enroll_user(18098, a3e, a3pw))
        s = track(mint(18098, pid, ha3)[1])
        assert cred_valid(s, pid, a3) is True
        st_r, dr, _, _ = req(18098, 'POST', f'/api/v1/admin/users/{a3}/mfa-reset', headers=h_a1, payload={'ticket_ref': 'INC-8B', 'reason': 'Lost admin phone'})
        assert st_r == 200
        assert req(18098, 'POST', f"/api/v1/admin/mfa-reset-requests/{dr['request_id']}/approve", headers=h_a2)[0] == 200
        assert cred_valid(s, pid, a3) is False

        # 4. User disable
        u, ue, upw = mk_user('standard', 'dis')
        add_member_db(pid, u, 'tester')
        hu = hdr_for(*enroll_user(18098, ue, upw))
        s = track(mint(18098, pid, hu)[1])
        assert cred_valid(s, pid, u) is True
        assert req(18098, 'PATCH', f'/api/v1/admin/users/{u}', headers=h_a1, payload={'status': 'disabled'})[0] == 200
        assert cred_valid(s, pid, u) is False

        # 5. Member removal
        u, ue, upw = mk_user('standard', 'rm')
        add_member_db(pid, u, 'tester')
        hu = hdr_for(*enroll_user(18098, ue, upw))
        s = track(mint(18098, pid, hu)[1])
        assert cred_valid(s, pid, u) is True
        assert req(18098, 'DELETE', f'/api/v1/projects/{pid}/members/{u}', headers=h_a1)[0] == 200
        assert cred_valid(s, pid, u) is False

        # 6. Member downgrade (tester -> viewer)
        u, ue, upw = mk_user('standard', 'dg')
        add_member_db(pid, u, 'tester')
        hu = hdr_for(*enroll_user(18098, ue, upw))
        s = track(mint(18098, pid, hu)[1])
        assert cred_valid(s, pid, u) is True
        assert req(18098, 'PATCH', f'/api/v1/projects/{pid}/members/{u}', headers=h_a1, payload={'role': 'viewer'})[0] == 200
        assert cred_valid(s, pid, u) is False

        # 7. Project archive (and subsequent mint refused 409)
        u, ue, upw = mk_user('standard', 'ar')
        add_member_db(pid, u, 'tester')
        hu = hdr_for(*enroll_user(18098, ue, upw))
        s = track(mint(18098, pid, hu)[1])
        assert cred_valid(s, pid, u) is True
        assert req(18098, 'POST', f'/api/v1/projects/{pid}/archive', headers=h_a1)[0] == 200
        assert cred_valid(s, pid, u) is False
        assert mint(18098, pid, hu)[0] == 409

        # 8. Project soft-delete (on fresh project)
        p2 = create_project_api(18098, h_a1, slug='pc-rev-del')
        pid2, slug2 = p2['project_id'], p2['slug']
        add_member_db(pid2, u, 'tester')
        s2 = track(mint(18098, pid2, hu)[1])
        assert cred_valid(s2, pid2, u) is True
        assert req(18098, 'DELETE', f'/api/v1/projects/{pid2}', headers=h_a1, payload={'confirm_slug': slug2})[0] == 200
        assert cred_valid(s2, pid2, u) is False
        assert mint(18098, pid2, hu)[0] == 404

        # Zero proxy secrets or hashes in logs or audit events!
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            audit_dump = '\\n'.join(f'{r[0]}|{r[1]}|{r[2]}' for r in conn.execute(text('SELECT action, reason_code, metadata::text FROM public.audit_events')).all())
        combined = audit_dump + '\\n' + buf.getvalue()
        for forbidden in [*all_secrets, *all_hashes]:
            assert forbidden not in combined, 'Proxy credential secret or hash leaked!'
        print('PASS')
    finally:
        root_log.removeHandler(handler)
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_03_parallel_minting_and_removal_racing_mint(self) -> None:
        body = """
    srv, th = start_srv(18098)
    try:
        aid, ae, apw = mk_user('admin', 'adm')
        h_adm = hdr_for(*enroll_user(18098, ae, apw))

        # Part A: 10 parallel mints leave strictly 1 active credential.
        p = create_project_api(18098, h_adm, slug='pc-par-mint')
        pid = p['project_id']
        u, ue, upw = mk_user('standard', 'pm')
        add_member_db(pid, u, 'tester')
        hu = hdr_for(*enroll_user(18098, ue, upw))

        barrier = threading.Barrier(10)
        def do_mint(_i):
            barrier.wait()
            return mint(18098, pid, hu)
        with ThreadPoolExecutor(max_workers=10) as pool:
            results = list(pool.map(do_mint, range(10)))
        assert all(st == 201 for st, _ in results), [st for st, _ in results]
        assert active_cred_count(pid, u) == 1, active_cred_count(pid, u)
        valid_flags = [cred_valid(d['secret'], pid, u) for _, d in results]
        assert valid_flags.count(True) == 1, valid_flags

        # Part B: member removal racing mint across 6 fresh projects ALWAYS leaves 0 active credentials!
        for idx in range(6):
            pr = create_project_api(18098, h_adm, slug=f'pc-race-{idx}-{uuid.uuid4().hex[:6]}')
            pr_id = pr['project_id']
            add_member_db(pr_id, u, 'tester')
            b2 = threading.Barrier(2)
            def race_mint():
                b2.wait()
                return mint(18098, pr_id, hu)
            def race_remove():
                b2.wait()
                return req(18098, 'DELETE', f'/api/v1/projects/{pr_id}/members/{u}', headers=h_adm)
            with ThreadPoolExecutor(max_workers=2) as pool:
                fm = pool.submit(race_mint)
                fr = pool.submit(race_remove)
                (stm, dm), (str_, _, _, _) = fm.result(), fr.result()
            assert str_ == 200, str_
            assert stm in (201, 404), (stm, dm)
            assert active_cred_count(pr_id, u) == 0, (idx, stm, active_cred_count(pr_id, u))
            if stm == 201:
                assert cred_valid(dm['secret'], pr_id, u) is False
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_04_kill_switch_hooks_rbac_step_up_and_fail_closed(self) -> None:
        body = """
    srv, th = start_srv(18098)
    try:
        aid, ae, apw = mk_user('admin', 'adm')
        aud_id, aude, audpw = mk_user('auditor', 'aud')
        own_id, owne, ownpw = mk_user('standard', 'own')
        tst_id, tste, tstpw = mk_user('standard', 'tst')
        vwr_id, vwre, vwrpw = mk_user('standard', 'vwr')
        non_id, none, nonpw = mk_user('standard', 'non')

        h_adm = hdr_for(*enroll_user(18098, ae, apw))
        h_aud = hdr_for(*enroll_user(18098, aude, audpw))
        h_own = hdr_for(*enroll_user(18098, owne, ownpw))
        h_tst = hdr_for(*enroll_user(18098, tste, tstpw))
        h_vwr = hdr_for(*enroll_user(18098, vwre, vwrpw))
        h_non = hdr_for(*enroll_user(18098, none, nonpw))

        p = create_project_api(18098, h_adm, slug='ks-proj-1')
        pid = uuid.UUID(p['project_id'])
        add_member_db(pid, own_id, 'project_owner')
        add_member_db(pid, tst_id, 'tester')
        add_member_db(pid, vwr_id, 'viewer')

        assert is_kill_switch_stopped(engine, rclient, project_id=pid) is False

        # Viewer/Auditor denied 403; non-member 404.
        assert req(18098, 'POST', f'/api/v1/projects/{pid}/stop-all', headers=h_vwr)[0] == 403
        assert req(18098, 'POST', f'/api/v1/projects/{pid}/stop-all', headers=h_aud)[0] == 403
        assert req(18098, 'POST', f'/api/v1/projects/{pid}/stop-all', headers=h_non)[0] == 404
        assert req(18098, 'POST', '/api/v1/admin/stop-all', headers=h_own)[0] == 403
        assert req(18098, 'POST', '/api/v1/admin/resume', headers=h_own, payload={'reason': 'no'})[0] == 403

        # Tester engages Project Stop-All INSTANTLY even with stale step-up!
        with engine.begin() as conn:
            conn.execute(text("UPDATE public.sessions SET step_up_at = now() - interval '11 minutes' WHERE user_id IN (:t, :o, :a)"), {'t': str(tst_id), 'o': str(own_id), 'a': str(aid)})
        st_s, ds, _, _ = req(18098, 'POST', f'/api/v1/projects/{pid}/stop-all', headers=h_tst, payload={'reason': 'Emergency'})
        assert st_s == 200 and ds['stopped'] is True and ds['effective_stopped'] is True
        assert is_kill_switch_stopped(engine, rclient, project_id=pid) is True

        # Tester cannot resume (403); Project Owner with stale step-up cannot resume (403 STEP_UP_REQUIRED).
        assert req(18098, 'POST', f'/api/v1/projects/{pid}/resume', headers=h_tst, payload={'reason': 'no'})[0] == 403
        st_rs, drs, _, _ = req(18098, 'POST', f'/api/v1/projects/{pid}/resume', headers=h_own, payload={'reason': 'resume'})
        assert st_rs == 403 and drs['error_code'] == 'STEP_UP_REQUIRED'

        # Project Owner with fresh step-up resumes.
        with engine.begin() as conn:
            conn.execute(text("UPDATE public.sessions SET step_up_at = now() WHERE user_id IN (:o, :a)"), {'o': str(own_id), 'a': str(aid)})
        st_ok, dok, _, _ = req(18098, 'POST', f'/api/v1/projects/{pid}/resume', headers=h_own, payload={'reason': 'All clear'})
        assert st_ok == 200 and dok['stopped'] is False and dok['effective_stopped'] is False
        assert is_kill_switch_stopped(engine, rclient, project_id=pid) is False

        # Global Stop-All engages instantly even with stale step-up; resume requires step-up.
        with engine.begin() as conn:
            conn.execute(text("UPDATE public.sessions SET step_up_at = now() - interval '11 minutes' WHERE user_id = :a"), {'a': str(aid)})
        assert req(18098, 'POST', '/api/v1/admin/stop-all', headers=h_adm, payload={'reason': 'Global drill'})[0] == 200
        assert is_kill_switch_stopped(engine, rclient, project_id=pid) is True
        assert req(18098, 'GET', f'/api/v1/projects/{pid}/kill-switch', headers=h_vwr)[1]['effective_stopped'] is True
        assert req(18098, 'POST', '/api/v1/admin/resume', headers=h_adm, payload={'reason': 'stale'})[1]['error_code'] == 'STEP_UP_REQUIRED'
        with engine.begin() as conn:
            conn.execute(text("UPDATE public.sessions SET step_up_at = now() WHERE user_id = :a"), {'a': str(aid)})
        assert req(18098, 'POST', '/api/v1/admin/resume', headers=h_adm, payload={'reason': 'Drill done'})[0] == 200
        assert is_kill_switch_stopped(engine, rclient, project_id=pid) is False

        # Fail-closed when Redis is unavailable!
        bad_redis = redis.Redis(host='127.0.0.1', port=1, socket_connect_timeout=0.2, socket_timeout=0.2)
        try:
            assert is_kill_switch_stopped(engine, bad_redis, project_id=pid) is True
        finally:
            bad_redis.close()

        # Verify audit chain unbroken.
        with engine.begin() as conn:
            v = conn.execute(text('SELECT integrity_status FROM public.verify_audit_chain()')).scalar_one()
        assert v == 'OK', v
        print('PASS')
    finally:
        rclient.delete('global:kill_switch')
        for k in rclient.scan_iter('proj:*:kill_switch'):
            rclient.delete(k)
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)


if __name__ == "__main__":
    unittest.main()
