"""Integration tests for Task 7: projects CRUD, slug rules, exhaustive 5-role x
11-endpoint RBAC matrix, cross-project 404 isolation, self-elevation prevention,
<=5s WS & proxy-cred revocation on member removal/downgrade, legal hold blocking
archive & delete (including racing requests), soft-deleted projects inaccessible,
and parallel enforcement of 200-project and 50-member caps.

Runs against isolated temp DB `breachlab_task7_test` and live unmodified `create_app()`.
"""

from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TEST_DB = "breachlab_task7_test"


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
engine = build_engine(db_cfg, pool_size=20, max_overflow=12)
rclient = redis.Redis(
    host=settings.redis_host,
    port=settings.redis_port,
    username=settings.redis_username,
    password=settings.redis_password,
    decode_responses=True,
)
test_settings = dataclasses.replace(settings, postgres_db='{TEST_DB}')

def start_srv(port_num=18097):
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

def mk_user(role='standard', prefix='u'):
    uid = uuid.uuid4()
    email = f'{{prefix.lower()}}-{{uid}}@t7.local'
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO public.users (id, email, password_hash, platform_role, status) "
                "VALUES (:id, :email, :ph, :role, 'active')"
            ),
            {{'id': str(uid), 'email': email, 'ph': _SHARED_PH, 'role': role}},
        )
    return uid, email, _SHARED_PW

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

def add_member_db(pid, uid, role):
    with engine.begin() as conn:
        set_rls_context(conn, platform_role='admin')
        conn.execute(
            text("INSERT INTO public.project_members (project_id, user_id, role) VALUES (:pid, :uid, :role)"),
            {{'pid': str(pid), 'uid': str(uid), 'role': role}},
        )

def mk_proxy_cred(pid, uid):
    with engine.begin() as conn:
        sid = conn.execute(
            text('SELECT id FROM public.sessions WHERE user_id = :uid AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1'),
            {{'uid': str(uid)}},
        ).scalar_one()
        cid = uuid.uuid4()
        set_rls_context(conn, platform_role='admin')
        conn.execute(
            text(
                "INSERT INTO public.proxy_credentials (id, user_id, project_id, session_id, token_hash, expires_at) "
                "VALUES (:id, :uid, :pid, :sid, :th, now() + interval '12 hours')"
            ),
            {{'id': str(cid), 'uid': str(uid), 'pid': str(pid), 'sid': str(sid), 'th': uuid.uuid4().hex * 2}},
        )
    return cid

def create_project_api(port_num, admin_hdr, slug=None, name='Test Project'):
    slug = slug or f'proj-{{uuid.uuid4().hex[:10]}}'
    st, d, _, _ = req(port_num, 'POST', '/api/v1/projects', headers=admin_hdr, payload={{'slug': slug, 'name': name}})
    assert st == 201, (st, d)
    return d

try:
{body}
finally:
    clear_auth_rl()
    rclient.close()
    engine.dispose()
"""


class Task7ProjectsRBACAndLegalHoldTests(unittest.TestCase):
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

    def test_01_rbac_matrix_every_role_against_every_project_endpoint(self) -> None:
        body = """
    srv, th = start_srv(18097)
    try:
        aid, ae, apw = mk_user('admin', 'adm')
        aud_id, aude, audpw = mk_user('auditor', 'aud')
        own_id, owne, ownpw = mk_user('standard', 'own')
        tst_id, tste, tstpw = mk_user('standard', 'tst')
        vwr_id, vwre, vwrpw = mk_user('standard', 'vwr')
        non_id, none, nonpw = mk_user('standard', 'non')
        cand_id, _, _ = mk_user('standard', 'cand')
        cand2_id, _, _ = mk_user('standard', 'cand2')

        h_adm = hdr_for(*enroll_user(18097, ae, apw))
        h_aud = hdr_for(*enroll_user(18097, aude, audpw))
        h_own = hdr_for(*enroll_user(18097, owne, ownpw))
        h_tst = hdr_for(*enroll_user(18097, tste, tstpw))
        h_vwr = hdr_for(*enroll_user(18097, vwre, vwrpw))
        h_non = hdr_for(*enroll_user(18097, none, nonpw))

        # Slug validation (422) and duplicate (409).
        for bad_slug in ('ab', '-bad', 'bad-', 'Bad_Slug', 'a' * 64):
            st_bs, _, _, _ = req(18097, 'POST', '/api/v1/projects', headers=h_adm, payload={'slug': bad_slug, 'name': 'Bad'})
            assert st_bs == 422, (bad_slug, st_bs)

        p = create_project_api(18097, h_adm, slug='rbac-matrix-proj', name='RBAC Matrix')
        pid = p['project_id']
        slug = p['slug']
        st_dup, d_dup, _, _ = req(18097, 'POST', '/api/v1/projects', headers=h_adm, payload={'slug': slug, 'name': 'Dup'})
        assert st_dup == 409 and d_dup['error_code'] == 'CONFLICT', (st_dup, d_dup)

        add_member_db(pid, own_id, 'project_owner')
        add_member_db(pid, tst_id, 'tester')
        add_member_db(pid, vwr_id, 'viewer')

        # Matrix: every role x read/write/member/legal-hold endpoints (deny checks first on shared proj).
        # 1. GET /projects
        assert pid in [x['project_id'] for x in req(18097, 'GET', '/api/v1/projects', headers=h_adm)[1]['projects']]
        aud_list = req(18097, 'GET', '/api/v1/projects', headers=h_aud)[1]['projects']
        assert pid in [x['project_id'] for x in aud_list] and 'unredacted_export_enabled' not in aud_list[0]
        assert pid in [x['project_id'] for x in req(18097, 'GET', '/api/v1/projects', headers=h_own)[1]['projects']]
        assert pid in [x['project_id'] for x in req(18097, 'GET', '/api/v1/projects', headers=h_tst)[1]['projects']]
        assert pid in [x['project_id'] for x in req(18097, 'GET', '/api/v1/projects', headers=h_vwr)[1]['projects']]
        assert pid not in [x['project_id'] for x in req(18097, 'GET', '/api/v1/projects', headers=h_non)[1]['projects']]

        # 2. POST /projects (Admin only).
        for label, h in (('auditor', h_aud), ('owner', h_own), ('tester', h_tst), ('viewer', h_vwr), ('nonmember', h_non)):
            st, d, _, _ = req(18097, 'POST', '/api/v1/projects', headers=h, payload={'slug': f'deny-{uuid.uuid4().hex[:8]}', 'name': 'No'})
            assert st == 403 and d['error_code'] == 'FORBIDDEN', (label, st, d)

        # 3. GET /projects/{id}
        for label, h in (('admin', h_adm), ('auditor', h_aud), ('owner', h_own), ('tester', h_tst), ('viewer', h_vwr)):
            st, d, _, _ = req(18097, 'GET', f'/api/v1/projects/{pid}', headers=h)
            assert st == 200, (label, st, d)
            if label == 'auditor':
                assert 'unredacted_export_enabled' not in d
        assert req(18097, 'GET', f'/api/v1/projects/{pid}', headers=h_non)[0] == 404

        # 4. PATCH /projects/{id}
        assert req(18097, 'PATCH', f'/api/v1/projects/{pid}', headers=h_own, payload={'name': 'Renamed by Owner'})[0] == 200
        assert req(18097, 'PATCH', f'/api/v1/projects/{pid}', headers=h_own, payload={'unredacted_export_enabled': True})[0] == 403
        assert req(18097, 'PATCH', f'/api/v1/projects/{pid}', headers=h_own, payload={'max_authz_days': 180})[0] == 403
        assert req(18097, 'PATCH', f'/api/v1/projects/{pid}', headers=h_adm, payload={'unredacted_export_enabled': True, 'max_authz_days': 120})[0] == 200
        for label, h in (('auditor', h_aud), ('tester', h_tst), ('viewer', h_vwr)):
            assert req(18097, 'PATCH', f'/api/v1/projects/{pid}', headers=h, payload={'name': 'No'})[0] == 403, label
        assert req(18097, 'PATCH', f'/api/v1/projects/{pid}', headers=h_non, payload={'name': 'No'})[0] == 404

        # 5. GET /projects/{id}/members (Auditor denied 403; non-member 404; Admin + members 200).
        for label, h in (('admin', h_adm), ('owner', h_own), ('tester', h_tst), ('viewer', h_vwr)):
            assert req(18097, 'GET', f'/api/v1/projects/{pid}/members', headers=h)[0] == 200, label
        assert req(18097, 'GET', f'/api/v1/projects/{pid}/members', headers=h_aud)[0] == 403
        assert req(18097, 'GET', f'/api/v1/projects/{pid}/members', headers=h_non)[0] == 404

        # 6. POST/PATCH/DELETE /projects/{id}/members (Admin & Project Owner only).
        for label, h in (('auditor', h_aud), ('tester', h_tst), ('viewer', h_vwr)):
            assert req(18097, 'POST', f'/api/v1/projects/{pid}/members', headers=h, payload={'user_id': str(cand_id), 'role': 'viewer'})[0] == 403, label
            assert req(18097, 'PATCH', f'/api/v1/projects/{pid}/members/{vwr_id}', headers=h, payload={'role': 'tester'})[0] == 403, label
            assert req(18097, 'DELETE', f'/api/v1/projects/{pid}/members/{vwr_id}', headers=h)[0] == 403, label
        assert req(18097, 'POST', f'/api/v1/projects/{pid}/members', headers=h_non, payload={'user_id': str(cand_id), 'role': 'viewer'})[0] == 404
        assert req(18097, 'PATCH', f'/api/v1/projects/{pid}/members/{vwr_id}', headers=h_non, payload={'role': 'tester'})[0] == 404
        assert req(18097, 'DELETE', f'/api/v1/projects/{pid}/members/{vwr_id}', headers=h_non)[0] == 404

        assert req(18097, 'POST', f'/api/v1/projects/{pid}/members', headers=h_own, payload={'user_id': str(cand_id), 'role': 'tester'})[0] == 201
        assert req(18097, 'PATCH', f'/api/v1/projects/{pid}/members/{cand_id}', headers=h_own, payload={'role': 'viewer'})[0] == 200
        assert req(18097, 'DELETE', f'/api/v1/projects/{pid}/members/{cand_id}', headers=h_own)[0] == 200
        assert req(18097, 'POST', f'/api/v1/projects/{pid}/members', headers=h_adm, payload={'user_id': str(cand2_id), 'role': 'viewer'})[0] == 201
        assert req(18097, 'PATCH', f'/api/v1/projects/{pid}/members/{cand2_id}', headers=h_adm, payload={'role': 'tester'})[0] == 200
        assert req(18097, 'DELETE', f'/api/v1/projects/{pid}/members/{cand2_id}', headers=h_adm)[0] == 200

        # 7. POST /projects/{id}/legal-hold (Admin + STEP_UP only).
        for label, h in (('auditor', h_aud), ('owner', h_own), ('tester', h_tst), ('viewer', h_vwr)):
            assert req(18097, 'POST', f'/api/v1/projects/{pid}/legal-hold', headers=h, payload={'enabled': True, 'reason': 'No'})[0] == 403, label
        assert req(18097, 'POST', f'/api/v1/projects/{pid}/legal-hold', headers=h_non, payload={'enabled': True, 'reason': 'No'})[0] == 404

        # 8. POST /projects/{id}/archive and DELETE /projects/{id} (Admin/Project Owner + STEP_UP).
        for label, h in (('auditor', h_aud), ('tester', h_tst), ('viewer', h_vwr)):
            assert req(18097, 'POST', f'/api/v1/projects/{pid}/archive', headers=h)[0] == 403, label
            assert req(18097, 'DELETE', f'/api/v1/projects/{pid}', headers=h, payload={'confirm_slug': slug})[0] == 403, label
        assert req(18097, 'POST', f'/api/v1/projects/{pid}/archive', headers=h_non)[0] == 404
        assert req(18097, 'DELETE', f'/api/v1/projects/{pid}', headers=h_non, payload={'confirm_slug': slug})[0] == 404

        # Stale step-up on Admin & Project Owner -> 403 STEP_UP_REQUIRED.
        with engine.begin() as conn:
            conn.execute(text("UPDATE public.sessions SET step_up_at = now() - interval '11 minutes' WHERE user_id IN (:a, :o)"), {'a': str(aid), 'o': str(own_id)})
        for h_stale in (h_adm, h_own):
            st_ar, d_ar, _, _ = req(18097, 'POST', f'/api/v1/projects/{pid}/archive', headers=h_stale)
            st_dl, d_dl, _, _ = req(18097, 'DELETE', f'/api/v1/projects/{pid}', headers=h_stale, payload={'confirm_slug': slug})
            assert st_ar == 403 and d_ar['error_code'] == 'STEP_UP_REQUIRED', (st_ar, d_ar)
            assert st_dl == 403 and d_dl['error_code'] == 'STEP_UP_REQUIRED', (st_dl, d_dl)
        st_lh, d_lh, _, _ = req(18097, 'POST', f'/api/v1/projects/{pid}/legal-hold', headers=h_adm, payload={'enabled': True, 'reason': 'stale'})
        assert st_lh == 403 and d_lh['error_code'] == 'STEP_UP_REQUIRED', (st_lh, d_lh)

        # Fresh step-up allows Project Owner archive & delete (on separate projects), and Admin legal hold / archive / delete.
        with engine.begin() as conn:
            conn.execute(text("UPDATE public.sessions SET step_up_at = now() WHERE user_id IN (:a, :o)"), {'a': str(aid), 'o': str(own_id)})
        assert req(18097, 'POST', f'/api/v1/projects/{pid}/legal-hold', headers=h_adm, payload={'enabled': True, 'reason': 'Litigation hold'})[0] == 200
        assert req(18097, 'POST', f'/api/v1/projects/{pid}/legal-hold', headers=h_adm, payload={'enabled': False, 'reason': 'Resolved'})[0] == 200
        assert req(18097, 'POST', f'/api/v1/projects/{pid}/archive', headers=h_own)[0] == 200
        # Archived project refuses PATCH and member mutations (409).
        assert req(18097, 'PATCH', f'/api/v1/projects/{pid}', headers=h_adm, payload={'name': 'Nope'})[0] == 409
        assert req(18097, 'POST', f'/api/v1/projects/{pid}/members', headers=h_adm, payload={'user_id': str(cand_id), 'role': 'viewer'})[0] == 409
        assert req(18097, 'DELETE', f'/api/v1/projects/{pid}', headers=h_own, payload={'confirm_slug': 'wrong-slug'})[0] == 422
        assert req(18097, 'DELETE', f'/api/v1/projects/{pid}', headers=h_own, payload={'confirm_slug': slug})[0] == 200

        # Admin archive & delete allow check on fresh project.
        p2 = create_project_api(18097, h_adm, slug='rbac-admin-proj')
        assert req(18097, 'POST', f"/api/v1/projects/{p2['project_id']}/archive", headers=h_adm)[0] == 200
        assert req(18097, 'DELETE', f"/api/v1/projects/{p2['project_id']}", headers=h_adm, payload={'confirm_slug': p2['slug']})[0] == 200
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_02_cross_project_ids_return_404(self) -> None:
        body = """
    srv, th = start_srv(18097)
    try:
        aid, ae, apw = mk_user('admin', 'adm')
        ua_id, uae, uapw = mk_user('standard', 'ownA')
        ub_id, ube, ubpw = mk_user('standard', 'ownB')
        h_adm = hdr_for(*enroll_user(18097, ae, apw))
        ta, ca = enroll_user(18097, uae, uapw)
        h_ua = hdr_for(ta, ca)
        enroll_user(18097, ube, ubpw)

        pa = create_project_api(18097, h_adm, slug='cross-proj-a')
        pb = create_project_api(18097, h_adm, slug='cross-proj-b')
        pid_a, pid_b = pa['project_id'], pb['project_id']
        add_member_db(pid_a, ua_id, 'project_owner')
        add_member_db(pid_b, ub_id, 'project_owner')

        # Project A owner sees ONLY A in GET /projects.
        listed = [x['project_id'] for x in req(18097, 'GET', '/api/v1/projects', headers=h_ua)[1]['projects']]
        assert listed == [pid_a], listed

        # Every endpoint targeting Project B returns 404 (never 403).
        for method, path, payload in (
            ('GET', f'/api/v1/projects/{pid_b}', None),
            ('PATCH', f'/api/v1/projects/{pid_b}', {'name': 'Hijack'}),
            ('POST', f'/api/v1/projects/{pid_b}/archive', None),
            ('DELETE', f'/api/v1/projects/{pid_b}', {'confirm_slug': pb['slug']}),
            ('POST', f'/api/v1/projects/{pid_b}/legal-hold', {'enabled': True, 'reason': 'x'}),
            ('GET', f'/api/v1/projects/{pid_b}/members', None),
            ('POST', f'/api/v1/projects/{pid_b}/members', {'user_id': str(ua_id), 'role': 'project_owner'}),
            ('PATCH', f'/api/v1/projects/{pid_b}/members/{ub_id}', {'role': 'viewer'}),
            ('DELETE', f'/api/v1/projects/{pid_b}/members/{ub_id}', None),
            # Targeting a Project-B-only member via Project A also returns 404.
            ('PATCH', f'/api/v1/projects/{pid_a}/members/{ub_id}', {'role': 'viewer'}),
            ('DELETE', f'/api/v1/projects/{pid_a}/members/{ub_id}', None),
        ):
            st, d, _, _ = req(18097, method, path, headers=h_ua, payload=payload)
            assert st == 404 and d['error_code'] == 'NOT_FOUND', (method, path, st, d)

        # WS subscription to project:B closes 4403.
        async def check_ws():
            async with websockets.connect('ws://127.0.0.1:18097/ws', additional_headers={'Cookie': f'{SESSION_COOKIE_HTTPS}={ta}', 'Origin': allowed_origin}) as ws:
                await ws.send(json.dumps({'action': 'auth', 'csrf_token': ca}))
                assert json.loads(await asyncio.wait_for(ws.recv(), timeout=3))['type'] == 'auth.ok'
                await ws.send(json.dumps({'action': 'subscribe', 'channel': f'project:{pid_b}'}))
                try:
                    await asyncio.wait_for(ws.recv(), timeout=3)
                    raise AssertionError('Expected 4403 closing cross-project WS room')
                except ConnectionClosed as cc:
                    assert cc.code == 4403, (cc.code, cc.reason)
        asyncio.run(check_ws())
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_03_no_user_can_self_elevate_or_mass_assign(self) -> None:
        body = """
    srv, th = start_srv(18097)
    try:
        aid, ae, apw = mk_user('admin', 'adm')
        aud_id, aude, audpw = mk_user('auditor', 'aud')
        own_id, owne, ownpw = mk_user('standard', 'own')
        tst_id, tste, tstpw = mk_user('standard', 'tst')
        vwr_id, vwre, vwrpw = mk_user('standard', 'vwr')
        non_id, none, nonpw = mk_user('standard', 'non')

        h_adm = hdr_for(*enroll_user(18097, ae, apw))
        h_aud = hdr_for(*enroll_user(18097, aude, audpw))
        h_own = hdr_for(*enroll_user(18097, owne, ownpw))
        h_tst = hdr_for(*enroll_user(18097, tste, tstpw))
        h_vwr = hdr_for(*enroll_user(18097, vwre, vwrpw))
        h_non = hdr_for(*enroll_user(18097, none, nonpw))

        p = create_project_api(18097, h_adm, slug='elev-check-proj')
        pid = p['project_id']
        add_member_db(pid, own_id, 'project_owner')
        add_member_db(pid, tst_id, 'tester')
        add_member_db(pid, vwr_id, 'viewer')

        # Viewer/Tester cannot promote themselves via PATCH or POST.
        assert req(18097, 'PATCH', f'/api/v1/projects/{pid}/members/{vwr_id}', headers=h_vwr, payload={'role': 'tester'})[0] == 403
        assert req(18097, 'PATCH', f'/api/v1/projects/{pid}/members/{vwr_id}', headers=h_vwr, payload={'role': 'project_owner'})[0] == 403
        assert req(18097, 'PATCH', f'/api/v1/projects/{pid}/members/{tst_id}', headers=h_tst, payload={'role': 'project_owner'})[0] == 403
        assert req(18097, 'POST', f'/api/v1/projects/{pid}/members', headers=h_vwr, payload={'user_id': str(vwr_id), 'role': 'project_owner'})[0] == 403
        assert req(18097, 'POST', f'/api/v1/projects/{pid}/members', headers=h_tst, payload={'user_id': str(tst_id), 'role': 'project_owner'})[0] == 403
        assert req(18097, 'POST', f'/api/v1/projects/{pid}/members', headers=h_aud, payload={'user_id': str(aud_id), 'role': 'project_owner'})[0] == 403
        assert req(18097, 'POST', f'/api/v1/projects/{pid}/members', headers=h_non, payload={'user_id': str(non_id), 'role': 'project_owner'})[0] == 404

        # Project Owner cannot assign platform roles ('admin'/'auditor') in project_members.
        for bad_role in ('admin', 'auditor', 'superuser'):
            assert req(18097, 'PATCH', f'/api/v1/projects/{pid}/members/{own_id}', headers=h_own, payload={'role': bad_role})[0] == 422
            assert req(18097, 'POST', f'/api/v1/projects/{pid}/members', headers=h_own, payload={'user_id': str(non_id), 'role': bad_role})[0] == 422

        # No standard/owner/auditor user can elevate platform_role via /admin/users/{self}.
        for uid, h in ((own_id, h_own), (tst_id, h_tst), (vwr_id, h_vwr), (aud_id, h_aud)):
            assert req(18097, 'PATCH', f'/api/v1/admin/users/{uid}', headers=h, payload={'platform_role': 'admin'})[0] == 403

        # Mass assignment fields rejected with 422 (extra='forbid').
        for bad_body in (
            {'name': 'X', 'legal_hold': False},
            {'name': 'X', 'status': 'active'},
            {'name': 'X', 'slug': 'other'},
            {'name': 'X', 'scope_hash': '0' * 64},
            {'name': 'X', 'created_by': str(own_id)},
        ):
            assert req(18097, 'PATCH', f'/api/v1/projects/{pid}', headers=h_own, payload=bad_body)[0] == 422, bad_body

        # Confirm roles unchanged in DB.
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            roles = dict(conn.execute(text('SELECT user_id::text, role FROM public.project_members WHERE project_id = :pid'), {'pid': pid}).all())
        assert roles[str(own_id)] == 'project_owner'
        assert roles[str(tst_id)] == 'tester'
        assert roles[str(vwr_id)] == 'viewer'
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_04_removed_and_downgraded_members_lose_access_and_ws_within_5s(self) -> None:
        body = """
    srv, th = start_srv(18097)
    try:
        aid, ae, apw = mk_user('admin', 'adm')
        u1_id, u1e, u1pw = mk_user('standard', 'rem')
        u2_id, u2e, u2pw = mk_user('standard', 'dng')
        h_adm = hdr_for(*enroll_user(18097, ae, apw))
        t1, c1 = enroll_user(18097, u1e, u1pw)
        t2, c2 = enroll_user(18097, u2e, u2pw)
        h_u1, h_u2 = hdr_for(t1, c1), hdr_for(t2, c2)

        pa = create_project_api(18097, h_adm, slug='rev-proj-a')
        pb = create_project_api(18097, h_adm, slug='rev-proj-b')
        pid_a, pid_b = pa['project_id'], pb['project_id']
        add_member_db(pid_a, u1_id, 'tester')
        add_member_db(pid_b, u1_id, 'tester')
        add_member_db(pid_a, u2_id, 'project_owner')
        pc_a1 = mk_proxy_cred(pid_a, u1_id)
        pc_b1 = mk_proxy_cred(pid_b, u1_id)
        pc_a2 = mk_proxy_cred(pid_a, u2_id)

        # Case A: Remove u1 from Project A -> WS(A) closes 4401 <=5s, HTTP(A) 404, proxy_cred(A) revoked,
        # while WS(B), HTTP(B), and proxy_cred(B) remain intact!
        async def check_remove():
            ws_h = {'Cookie': f'{SESSION_COOKIE_HTTPS}={t1}', 'Origin': allowed_origin}
            async with websockets.connect('ws://127.0.0.1:18097/ws', additional_headers=ws_h) as ws_a, \
                       websockets.connect('ws://127.0.0.1:18097/ws', additional_headers=ws_h) as ws_b:
                for ws, pid in ((ws_a, pid_a), (ws_b, pid_b)):
                    await ws.send(json.dumps({'action': 'auth', 'csrf_token': c1}))
                    assert json.loads(await asyncio.wait_for(ws.recv(), timeout=3))['type'] == 'auth.ok'
                    await ws.send(json.dumps({'action': 'subscribe', 'channel': f'project:{pid}'}))
                    assert json.loads(await asyncio.wait_for(ws.recv(), timeout=3))['type'] == 'subscribed'

                t0 = time.monotonic()
                st, _, _, _ = req(18097, 'DELETE', f'/api/v1/projects/{pid_a}/members/{u1_id}', headers=h_adm)
                assert st == 200, st
                try:
                    await asyncio.wait_for(ws_a.recv(), timeout=5.0)
                    raise AssertionError('Expected WS(A) to close on member removal')
                except ConnectionClosed as cc:
                    elapsed = time.monotonic() - t0
                    assert elapsed <= 5.0 and cc.code == 4401, (elapsed, cc.code, cc.reason)

                # Unrelated Project B WS remains healthy and responsive.
                await ws_b.send(json.dumps({'action': 'pong'}))
                assert ws_b.state.name == 'OPEN'
        asyncio.run(check_remove())

        assert req(18097, 'GET', f'/api/v1/projects/{pid_a}', headers=h_u1)[0] == 404
        assert req(18097, 'GET', f'/api/v1/projects/{pid_b}', headers=h_u1)[0] == 200
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            ra = conn.execute(text('SELECT revoked_at FROM public.proxy_credentials WHERE id = :id'), {'id': str(pc_a1)}).scalar_one()
            rb = conn.execute(text('SELECT revoked_at FROM public.proxy_credentials WHERE id = :id'), {'id': str(pc_b1)}).scalar_one()
        assert ra is not None and rb is None

        # Case B: Downgrade u2 in Project A (project_owner -> viewer) -> WS closes 4401 <=5s,
        # proxy_cred revoked, write access immediately 403 while read-only GET stays 200.
        assert req(18097, 'PATCH', f'/api/v1/projects/{pid_a}', headers=h_u2, payload={'name': 'Before downgrade'})[0] == 200
        async def check_downgrade():
            ws_h = {'Cookie': f'{SESSION_COOKIE_HTTPS}={t2}', 'Origin': allowed_origin}
            async with websockets.connect('ws://127.0.0.1:18097/ws', additional_headers=ws_h) as ws:
                await ws.send(json.dumps({'action': 'auth', 'csrf_token': c2}))
                assert json.loads(await asyncio.wait_for(ws.recv(), timeout=3))['type'] == 'auth.ok'
                await ws.send(json.dumps({'action': 'subscribe', 'channel': f'project:{pid_a}'}))
                assert json.loads(await asyncio.wait_for(ws.recv(), timeout=3))['type'] == 'subscribed'

                t0 = time.monotonic()
                st, _, _, _ = req(18097, 'PATCH', f'/api/v1/projects/{pid_a}/members/{u2_id}', headers=h_adm, payload={'role': 'viewer'})
                assert st == 200, st
                try:
                    await asyncio.wait_for(ws.recv(), timeout=5.0)
                    raise AssertionError('Expected WS to close on member downgrade')
                except ConnectionClosed as cc:
                    elapsed = time.monotonic() - t0
                    assert elapsed <= 5.0 and cc.code == 4401, (elapsed, cc.code, cc.reason)
        asyncio.run(check_downgrade())

        assert req(18097, 'PATCH', f'/api/v1/projects/{pid_a}', headers=h_u2, payload={'name': 'After downgrade'})[0] == 403
        assert req(18097, 'GET', f'/api/v1/projects/{pid_a}', headers=h_u2)[0] == 200
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            ra2 = conn.execute(text('SELECT revoked_at FROM public.proxy_credentials WHERE id = :id'), {'id': str(pc_a2)}).scalar_one()
        assert ra2 is not None
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_05_legal_hold_blocks_archive_and_delete_including_races(self) -> None:
        body = """
    srv, th = start_srv(18097)
    try:
        aid, ae, apw = mk_user('admin', 'adm')
        own_id, owne, ownpw = mk_user('standard', 'own')
        h_adm = hdr_for(*enroll_user(18097, ae, apw))
        h_own = hdr_for(*enroll_user(18097, owne, ownpw))

        # Direct legal hold block for both Admin and Project Owner.
        p = create_project_api(18097, h_adm, slug='lh-block-proj')
        pid, slug = p['project_id'], p['slug']
        add_member_db(pid, own_id, 'project_owner')
        assert req(18097, 'POST', f'/api/v1/projects/{pid}/legal-hold', headers=h_adm, payload={'enabled': True, 'reason': 'Subpoena'})[0] == 200
        for h in (h_adm, h_own):
            st_a, da, _, _ = req(18097, 'POST', f'/api/v1/projects/{pid}/archive', headers=h)
            st_d, dd, _, _ = req(18097, 'DELETE', f'/api/v1/projects/{pid}', headers=h, payload={'confirm_slug': slug})
            assert st_a == 423 and da['error_code'] == 'LEGAL_HOLD_ACTIVE', (st_a, da)
            assert st_d == 423 and dd['error_code'] == 'LEGAL_HOLD_ACTIVE', (st_d, dd)

        # Lift hold -> archive and delete succeed.
        assert req(18097, 'POST', f'/api/v1/projects/{pid}/legal-hold', headers=h_adm, payload={'enabled': False, 'reason': 'Released'})[0] == 200
        assert req(18097, 'POST', f'/api/v1/projects/{pid}/archive', headers=h_own)[0] == 200
        # Re-apply hold on archived project -> delete still blocked 423!
        assert req(18097, 'POST', f'/api/v1/projects/{pid}/legal-hold', headers=h_adm, payload={'enabled': True, 'reason': 'Hold again'})[0] == 200
        assert req(18097, 'DELETE', f'/api/v1/projects/{pid}', headers=h_adm, payload={'confirm_slug': slug})[0] == 423
        assert req(18097, 'POST', f'/api/v1/projects/{pid}/legal-hold', headers=h_adm, payload={'enabled': False, 'reason': 'Done'})[0] == 200
        assert req(18097, 'DELETE', f'/api/v1/projects/{pid}', headers=h_adm, payload={'confirm_slug': slug})[0] == 200

        # Race A: legal-hold(true) vs DELETE across 5 trials (must never leave soft_deleted + legal_hold=True).
        for _ in range(5):
            pr = create_project_api(18097, h_adm)
            pr_id, pr_slug = pr['project_id'], pr['slug']
            barrier = threading.Barrier(2)
            def do_hold():
                barrier.wait()
                return req(18097, 'POST', f'/api/v1/projects/{pr_id}/legal-hold', headers=h_adm, payload={'enabled': True, 'reason': 'Race'})[0]
            def do_del():
                barrier.wait()
                return req(18097, 'DELETE', f'/api/v1/projects/{pr_id}', headers=h_adm, payload={'confirm_slug': pr_slug})[0]
            with ThreadPoolExecutor(max_workers=2) as pool:
                fh = pool.submit(do_hold)
                fd = pool.submit(do_del)
                sh, sd = fh.result(), fd.result()
            with engine.begin() as conn:
                set_rls_context(conn, platform_role='admin')
                st_db, lh_db = conn.execute(text('SELECT status, legal_hold FROM public.projects WHERE id = :id'), {'id': pr_id}).one()
            if st_db == 'soft_deleted':
                assert (sh, sd) == (404, 200) and lh_db is False, (sh, sd, st_db, lh_db)
            else:
                assert (sh, sd) == (200, 423) and st_db == 'active' and lh_db is True, (sh, sd, st_db, lh_db)

        # Race B: legal-hold(true) vs archive across 5 trials.
        for _ in range(5):
            pa = create_project_api(18097, h_adm)
            pa_id = pa['project_id']
            barrier = threading.Barrier(2)
            def do_hold_a():
                barrier.wait()
                return req(18097, 'POST', f'/api/v1/projects/{pa_id}/legal-hold', headers=h_adm, payload={'enabled': True, 'reason': 'RaceA'})[0]
            def do_arch():
                barrier.wait()
                return req(18097, 'POST', f'/api/v1/projects/{pa_id}/archive', headers=h_adm)[0]
            with ThreadPoolExecutor(max_workers=2) as pool:
                fh = pool.submit(do_hold_a)
                fa = pool.submit(do_arch)
                sh, sa = fh.result(), fa.result()
            with engine.begin() as conn:
                set_rls_context(conn, platform_role='admin')
                st_db, lh_db = conn.execute(text('SELECT status, legal_hold FROM public.projects WHERE id = :id'), {'id': pa_id}).one()
            assert sh == 200 and lh_db is True, (sh, sa, st_db, lh_db)
            if st_db == 'active':
                assert sa == 423, (sh, sa, st_db, lh_db)
            else:
                assert st_db == 'archived' and sa == 200, (sh, sa, st_db, lh_db)
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_06_soft_deleted_projects_are_inaccessible(self) -> None:
        body = """
    srv, th = start_srv(18097)
    try:
        aid, ae, apw = mk_user('admin', 'adm')
        aud_id, aude, audpw = mk_user('auditor', 'aud')
        own_id, owne, ownpw = mk_user('standard', 'own')
        ta, ca = enroll_user(18097, ae, apw)
        h_adm = hdr_for(ta, ca)
        h_aud = hdr_for(*enroll_user(18097, aude, audpw))
        to, co = enroll_user(18097, owne, ownpw)
        h_own = hdr_for(to, co)

        p = create_project_api(18097, h_adm, slug='soft-del-proj')
        pid, slug = p['project_id'], p['slug']
        add_member_db(pid, own_id, 'project_owner')
        pc = mk_proxy_cred(pid, own_id)

        # Open WS for owner, then soft-delete -> WS closes 4401 <=5s and proxy cred revoked.
        async def check_del_ws():
            ws_h = {'Cookie': f'{SESSION_COOKIE_HTTPS}={to}', 'Origin': allowed_origin}
            async with websockets.connect('ws://127.0.0.1:18097/ws', additional_headers=ws_h) as ws:
                await ws.send(json.dumps({'action': 'auth', 'csrf_token': co}))
                assert json.loads(await asyncio.wait_for(ws.recv(), timeout=3))['type'] == 'auth.ok'
                await ws.send(json.dumps({'action': 'subscribe', 'channel': f'project:{pid}'}))
                assert json.loads(await asyncio.wait_for(ws.recv(), timeout=3))['type'] == 'subscribed'
                t0 = time.monotonic()
                st, d, _, _ = req(18097, 'DELETE', f'/api/v1/projects/{pid}', headers=h_adm, payload={'confirm_slug': slug})
                assert st == 200 and d['status'] == 'soft_deleted', (st, d)
                try:
                    await asyncio.wait_for(ws.recv(), timeout=5.0)
                    raise AssertionError('Expected WS closure on soft-delete')
                except ConnectionClosed as cc:
                    elapsed = time.monotonic() - t0
                    assert elapsed <= 5.0 and cc.code == 4401, (elapsed, cc.code, cc.reason)
        asyncio.run(check_del_ws())

        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            rev = conn.execute(text('SELECT revoked_at FROM public.proxy_credentials WHERE id = :id'), {'id': str(pc)}).scalar_one()
        assert rev is not None

        # Hidden from GET /projects and 404 on every single-project endpoint for ALL roles (even Admin!).
        for label, h in (('admin', h_adm), ('auditor', h_aud), ('owner', h_own)):
            ids = [x['project_id'] for x in req(18097, 'GET', '/api/v1/projects', headers=h)[1]['projects']]
            assert pid not in ids, (label, ids)
            for method, path, payload in (
                ('GET', f'/api/v1/projects/{pid}', None),
                ('PATCH', f'/api/v1/projects/{pid}', {'name': 'Ghost'}),
                ('POST', f'/api/v1/projects/{pid}/archive', None),
                ('DELETE', f'/api/v1/projects/{pid}', {'confirm_slug': slug}),
                ('POST', f'/api/v1/projects/{pid}/legal-hold', {'enabled': True, 'reason': 'x'}),
                ('GET', f'/api/v1/projects/{pid}/members', None),
                ('POST', f'/api/v1/projects/{pid}/members', {'user_id': str(own_id), 'role': 'viewer'}),
                ('PATCH', f'/api/v1/projects/{pid}/members/{own_id}', {'role': 'viewer'}),
                ('DELETE', f'/api/v1/projects/{pid}/members/{own_id}', None),
            ):
                st, d, _, _ = req(18097, method, path, headers=h, payload=payload)
                assert st == 404, (label, method, path, st, d)

        # Even Admin cannot subscribe to deleted project WS room.
        async def check_admin_ws_denied():
            async with websockets.connect('ws://127.0.0.1:18097/ws', additional_headers={'Cookie': f'{SESSION_COOKIE_HTTPS}={ta}', 'Origin': allowed_origin}) as ws:
                await ws.send(json.dumps({'action': 'auth', 'csrf_token': ca}))
                assert json.loads(await asyncio.wait_for(ws.recv(), timeout=3))['type'] == 'auth.ok'
                await ws.send(json.dumps({'action': 'subscribe', 'channel': f'project:{pid}'}))
                try:
                    await asyncio.wait_for(ws.recv(), timeout=3)
                    raise AssertionError('Expected 4403 for soft-deleted project WS room')
                except ConnectionClosed as cc:
                    assert cc.code == 4403, (cc.code, cc.reason)
        asyncio.run(check_admin_ws_denied())
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_07_project_and_member_limits_under_parallel_requests(self) -> None:
        body = """
    srv, th = start_srv(18097)
    try:
        aid, ae, apw = mk_user('admin', 'adm')
        h_adm = hdr_for(*enroll_user(18097, ae, apw))

        # Part A: 50-member limit under 12 parallel POST /members requests starting at 45 members.
        p = create_project_api(18097, h_adm, slug='member-cap-proj')
        pid = p['project_id']
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            for i in range(45):
                uid = uuid.uuid4()
                conn.execute(
                    text("INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES (:id, :e, :ph, 'standard', 'active')"),
                    {'id': str(uid), 'e': f'm-{pid[:6]}-{i}@t7.local', 'ph': _SHARED_PH},
                )
                conn.execute(
                    text("INSERT INTO public.project_members (project_id, user_id, role) VALUES (:pid, :uid, 'viewer')"),
                    {'pid': pid, 'uid': str(uid)},
                )
        extra_users = [mk_user('standard', f'mx{i}')[0] for i in range(12)]
        barrier_m = threading.Barrier(12)
        def add_one(uid):
            barrier_m.wait()
            return req(18097, 'POST', f'/api/v1/projects/{pid}/members', headers=h_adm, payload={'user_id': str(uid), 'role': 'viewer'})
        with ThreadPoolExecutor(max_workers=12) as pool:
            res_m = list(pool.map(add_one, extra_users))
        statuses_m = [r[0] for r in res_m]
        assert statuses_m.count(201) == 5, statuses_m
        assert statuses_m.count(409) == 7, statuses_m
        assert all(r[1]['error_code'] == 'LIMIT_EXCEEDED' for r in res_m if r[0] == 409)
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            final_m = conn.execute(text('SELECT count(*) FROM public.project_members WHERE project_id = :pid'), {'pid': pid}).scalar_one()
        assert final_m == 50, final_m

        # Part B: 200-project platform limit under 12 parallel POST /projects requests starting at 195 projects.
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            cur_p = conn.execute(text('SELECT count(*) FROM public.projects')).scalar_one()
            needed = 195 - int(cur_p)
            for i in range(needed):
                npid = uuid.uuid4()
                slug = f'cap-{i:04d}-{npid.hex[:6]}'
                conn.execute(
                    text(
                        "INSERT INTO public.projects (id, slug, name, scope_hash, created_by) "
                        "VALUES (:id, :slug, :name, :sh, :cb)"
                    ),
                    {'id': str(npid), 'slug': slug, 'name': slug, 'sh': '0' * 64, 'cb': str(aid)},
                )
        barrier_p = threading.Barrier(12)
        def mk_one(i):
            barrier_p.wait()
            return req(18097, 'POST', '/api/v1/projects', headers=h_adm, payload={'slug': f'par-{i:02d}-{uuid.uuid4().hex[:6]}', 'name': f'Par {i}'})
        with ThreadPoolExecutor(max_workers=12) as pool:
            res_p = list(pool.map(mk_one, range(12)))
        statuses_p = [r[0] for r in res_p]
        assert statuses_p.count(201) == 5, statuses_p
        assert statuses_p.count(409) == 7, statuses_p
        assert all(r[1]['error_code'] == 'LIMIT_EXCEEDED' for r in res_p if r[0] == 409)
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            final_p = conn.execute(text('SELECT count(*) FROM public.projects')).scalar_one()
            v = conn.execute(text('SELECT integrity_status FROM public.verify_audit_chain()')).scalar_one()
        assert final_p == 200 and v == 'OK', (final_p, v)
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)


if __name__ == "__main__":
    unittest.main()
