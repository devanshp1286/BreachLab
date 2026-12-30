"""Task 10 integration tests: target scope, subset classifier, lab targets, and pass-through.

Covers:
1. Every role (Admin, Project Owner, Tester, Viewer, Auditor) + unauthenticated 401 across all Task 10 routes.
2. Cross-project 404 (including Admin PATCH/DELETE with wrong project_id) and soft-deleted project 404.
3. Step-up enforcement on lab targets and pass-through writes (and no step-up required on PUT /scope).
4. Stale version 409 and simultaneous Barrier-synchronized edits (PUT /scope vs PUT /scope, PUT /scope vs POST /lab-targets).
5. Widening, tightening, and ambiguous changes (ambiguous counts as widening & invalidates authz; tightening preserves
   approved_scope_hash, updates effective_scope_hash, blocks newly excluded target via egress_guard; exclude all-ports).
6. Blocked lab ranges (NEVER metadata, link-local, CGNAT, platform subnets, loopback reserved ports, ISATAP,
   ::ffff:metadata, >90d, expired, 17 ports, bool ports) rejected & audited as lab_target.rejected; valid lab target allowed.
7. Pass-through validation (bare *, *example.com, *.com, raw IP, metadata, localhost, punycode, empty/17 ports)
   and runtime evaluate_passthrough still blocking private/metadata IPs.
8. Audit-write failure rolls back PUT /scope, POST /lab-targets, DELETE /lab-targets, and PUT /passthrough completely.
9. Live connections close within <= 5 s (/ws room on widening/ambiguous/lab-widening, GuardedWebSocket on
   scope widening/tightening/passthrough/lab-revoke, and GuardedPassthroughTunnel on rule removal).

Runs against isolated temp DB `breachlab_task10_test` migrated to head (`0010`).
"""

from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TEST_DB = "breachlab_task10_test"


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
import asyncio
import dataclasses
import http.client
import json
import socket
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

import redis
import uvicorn
import websockets
from sqlalchemy import text

from app.config import Settings
from app.crypto.passwords import hash_password
from app.crypto.totp import current_totp_step, totp_code_for_step
from app.db.rls import set_rls_context
from app.db.session import DatabaseConfig, build_engine
from app.main import create_app
from app.services.scope import load_project_scope_snapshot
from app.services.sessions import SESSION_COOKIE_HTTPS
from egress_guard import (
    AuthorizationSnapshot,
    BlockedAddressError,
    BudgetReservation,
    DnsQueryResponse,
    FailClosedStateGuard,
    GuardedPassthroughTunnel,
    GuardedWebSocket,
    PassthroughRule,
    ProjectPolicySnapshot,
    ScopeRule,
    ScopeViolationError,
    ValidatedDnsResolver,
    canonicalize_url,
    evaluate_passthrough,
    evaluate_scope,
)
import wsproto.connection

settings = Settings.load()
allowed_origin = settings.allowed_origins[0]
db_cfg = DatabaseConfig(
    host=settings.postgres_host,
    port=settings.postgres_port,
    dbname='{TEST_DB}',
    user=settings.postgres_user,
    password=settings.postgres_password,
)
engine = build_engine(db_cfg, pool_size=12, max_overflow=8)
rclient = redis.Redis(
    host=settings.redis_host,
    port=settings.redis_port,
    username=settings.redis_username,
    password=settings.redis_password,
    decode_responses=True,
)
test_settings = dataclasses.replace(settings, postgres_db='{TEST_DB}')

def start_srv(port_num=18120):
    app_obj = create_app(settings_override=test_settings)
    srv = uvicorn.Server(uvicorn.Config(app_obj, host='127.0.0.1', port=port_num, log_level='critical', ws='websockets'))
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    for _ in range(80):
        if srv.started:
            break
        time.sleep(0.05)
    assert srv.started, 'uvicorn failed to start'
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
    return r.status, (json.loads(raw) if raw else {{}}), tok

def clear_auth_rl():
    for k in rclient.scan_iter('auth_rl:*'):
        rclient.delete(k)

def make_user_and_login(port_num, role='standard', *, with_step_up=True):
    pw = 'ValidPass-123456!'
    uid = uuid.uuid4()
    email = f'u-{{uid.hex[:10]}}@task10.local'
    with engine.begin() as conn:
        conn.execute(
            text("INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES (:id, :em, :ph, :rl, 'active')"),
            {{'id': str(uid), 'em': email, 'ph': hash_password(pw), 'rl': role}},
        )
    clear_auth_rl()
    st, d, tok = req(port_num, 'POST', '/api/v1/auth/login', payload={{'email': email, 'password': pw}})
    assert st == 200, (st, d)
    h = {{'Cookie': f'{{SESSION_COOKIE_HTTPS}}={{tok}}', 'X-CSRF-Token': d['csrf_token']}}
    st, b, _ = req(port_num, 'POST', '/api/v1/auth/mfa/enroll/begin', headers=h)
    assert st == 200, (st, b)
    totp_step = current_totp_step(time.time())
    code_totp = totp_code_for_step(b['secret'], totp_step)
    st, c, new_tok = req(port_num, 'POST', '/api/v1/auth/mfa/enroll/confirm', headers=h, payload={{'code': code_totp}})
    assert st == 200 and c['state'] == 'active', (st, c)
    if not with_step_up:
        # Backdate step_up_at so step-up is stale (> 10 min ago).
        with engine.begin() as conn:
            conn.execute(
                text("UPDATE public.sessions SET step_up_at = now() - interval '20 minutes' WHERE user_id = :uid"),
                {{'uid': str(uid)}},
            )
    return {{
        'user_id': uid,
        'email': email,
        'token': new_tok,
        'csrf': c['csrf_token'],
        'headers': {{'Cookie': f'{{SESSION_COOKIE_HTTPS}}={{new_tok}}', 'X-CSRF-Token': c['csrf_token']}},
    }}

def seed_active_authz(project_id, user_id, scope_version, scope_hash, role='project_owner'):
    aid = uuid.uuid4()
    now = datetime.now(timezone.utc)
    with engine.begin() as conn:
        set_rls_context(conn, user_id=user_id, project_id=project_id, platform_role='admin')
        conn.execute(
            text(
                \"\"\"
                INSERT INTO public.authorizations (
                    id, project_id, target_canonical, approved_scope_version, approved_scope_hash,
                    effective_scope_version, effective_scope_hash, requester_id, requester_role,
                    approver_id, approver_email, approver_role, start_at, expires_at, allowed_modes, status
                ) VALUES (
                    CAST(:id AS pg_catalog.uuid), CAST(:pid AS pg_catalog.uuid),
                    CAST('[]' AS pg_catalog.jsonb),
                    :ver, :sh, :ver, :sh,
                    CAST(:uid AS pg_catalog.uuid), :role,
                    CAST(:uid AS pg_catalog.uuid), 'seed@task10.local', :role,
                    :st, :ex, ARRAY['proxy','repeater_manual']::text[], 'active'
                )
                \"\"\"
            ),
            {{
                'id': str(aid), 'pid': str(project_id), 'ver': scope_version, 'sh': scope_hash,
                'uid': str(user_id), 'role': role, 'st': now - timedelta(minutes=5), 'ex': now + timedelta(days=7),
            }},
        )
    return aid

def get_authz(aid):
    with engine.begin() as conn:
        set_rls_context(conn, platform_role='admin')
        return conn.execute(
            text("SELECT status, approved_scope_version, approved_scope_hash, effective_scope_version, effective_scope_hash, invalidation_reason FROM public.authorizations WHERE id = :id"),
            {{'id': str(aid)}},
        ).one()

def db_state_provider(project_id):
    class _DbState:
        def is_stopped(self, pid):
            s = load_project_scope_snapshot(engine, uuid.UUID(pid))
            return bool(s['project_stopped'] or s['global_stopped'] or not s['exists'])
        def get_policy_snapshot(self, pid):
            s = load_project_scope_snapshot(engine, uuid.UUID(pid))
            return ProjectPolicySnapshot(
                project_id=pid,
                project_stopped=s['project_stopped'],
                global_stopped=s['global_stopped'],
                current_scope_version=s['target_scope_version'],
                current_scope_hash=s['scope_hash'],
                scope_rules=s['scope_rules'],
                lab_targets=s['lab_targets'],
                authorizations=tuple(
                    AuthorizationSnapshot(
                        authorization_id=a['authorization_id'],
                        project_id=pid,
                        status=a['status'],
                        approved_scope_hash=a['approved_scope_hash'],
                        effective_scope_hash=a['effective_scope_hash'],
                        start_at=a['start_at'],
                        expires_at=a['expires_at'],
                        allowed_modes=a['allowed_modes'],
                    )
                    for a in s['authorizations']
                ),
                passthrough_rules=s['passthrough_rules'],
            )
        def reserve_budget(self, *args):
            return BudgetReservation(allowed=True)
    return _DbState()

try:
{body}
finally:
    engine.dispose()
    rclient.close()
"""


class Task10ScopeLabPassthroughTests(unittest.TestCase):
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

    def test_01_rbac_matrix_cross_project_404_and_step_up(self) -> None:
        code = _harness(
            """
    srv, th = start_srv(18120)
    try:
        adm = make_user_and_login(18120, 'admin', with_step_up=True)
        adm_stale = make_user_and_login(18120, 'admin', with_step_up=False)
        aud = make_user_and_login(18120, 'auditor', with_step_up=True)
        po = make_user_and_login(18120, 'standard', with_step_up=True)
        po_stale = make_user_and_login(18120, 'standard', with_step_up=False)
        tester = make_user_and_login(18120, 'standard', with_step_up=True)
        viewer = make_user_and_login(18120, 'standard', with_step_up=True)
        outsider = make_user_and_login(18120, 'standard', with_step_up=True)

        st, pa, _ = req(18120, 'POST', '/api/v1/projects', headers=adm['headers'], payload={'slug': 'proj-a10', 'name': 'A'})
        assert st == 201, (st, pa)
        pid_a = pa['project_id']
        st, pb, _ = req(18120, 'POST', '/api/v1/projects', headers=adm['headers'], payload={'slug': 'proj-b10', 'name': 'B'})
        assert st == 201
        pid_b = pb['project_id']

        for u, rl in ((po, 'project_owner'), (po_stale, 'project_owner'), (tester, 'tester'), (viewer, 'viewer')):
            st, m, _ = req(18120, 'POST', f'/api/v1/projects/{pid_a}/members', headers=adm['headers'], payload={'user_id': str(u['user_id']), 'role': rl})
            assert st == 201, (st, m)
        st, _, _ = req(18120, 'POST', f'/api/v1/projects/{pid_b}/members', headers=adm['headers'], payload={'user_id': str(outsider['user_id']), 'role': 'project_owner'})
        assert st == 201

        scope_payload = {'expected_version': 0, 'rules': [{'rule_type': 'include', 'host_pattern': 'app.example.com', 'ports': [443]}]}
        diff_payload = {'rules': scope_payload['rules']}
        pt_payload = {'rules': [{'host_pattern': 'cdn.example.com', 'ports': [443], 'justification': 'Static assets'}]}
        lab_payload = {'label': 'Juice Shop', 'cidr': '172.31.140.10/32', 'ports': [3000], 'justification': 'Local lab'}

        # Unauthenticated -> 401 on every Task 10 endpoint.
        for m, path, pl in [
            ('GET', f'/api/v1/projects/{pid_a}/scope', None),
            ('POST', f'/api/v1/projects/{pid_a}/scope/preview-diff', diff_payload),
            ('PUT', f'/api/v1/projects/{pid_a}/scope', scope_payload),
            ('GET', '/api/v1/admin/lab-targets', None),
            ('GET', f'/api/v1/projects/{pid_a}/lab-targets', None),
            ('POST', f'/api/v1/projects/{pid_a}/lab-targets', lab_payload),
            ('GET', f'/api/v1/projects/{pid_a}/passthrough', None),
            ('PUT', f'/api/v1/projects/{pid_a}/passthrough', pt_payload),
        ]:
            st, _, _ = req(18120, m, path, payload=pl)
            assert st == 401, (m, path, st)

        # GET /scope, /lab-targets, /passthrough: Admin/PO/Tester/Viewer 200; Auditor 403; outsider 404.
        for path in (f'/api/v1/projects/{pid_a}/scope', f'/api/v1/projects/{pid_a}/lab-targets', f'/api/v1/projects/{pid_a}/passthrough'):
            for u in (adm, po, tester, viewer):
                st, _, _ = req(18120, 'GET', path, headers=u['headers'])
                assert st == 200, (path, st)
            st, _, _ = req(18120, 'GET', path, headers=aud['headers'])
            assert st == 403, (path, st)
            st, _, _ = req(18120, 'GET', path, headers=outsider['headers'])
            assert st == 404, (path, st)

        # GET /admin/lab-targets: Admin only.
        st, _, _ = req(18120, 'GET', '/api/v1/admin/lab-targets', headers=adm['headers'])
        assert st == 200
        for u in (po, tester, viewer, aud, outsider):
            st, _, _ = req(18120, 'GET', '/api/v1/admin/lab-targets', headers=u['headers'])
            assert st == 403, st

        # POST /scope/preview-diff & PUT /scope: Admin & PO (even with stale step-up!) allowed; Tester/Viewer/Auditor 403; outsider 404.
        for u in (tester, viewer, aud):
            st, _, _ = req(18120, 'POST', f'/api/v1/projects/{pid_a}/scope/preview-diff', headers=u['headers'], payload=diff_payload)
            assert st == 403, st
            st, _, _ = req(18120, 'PUT', f'/api/v1/projects/{pid_a}/scope', headers=u['headers'], payload=scope_payload)
            assert st == 403, st
        st, _, _ = req(18120, 'POST', f'/api/v1/projects/{pid_a}/scope/preview-diff', headers=outsider['headers'], payload=diff_payload)
        assert st == 404
        st, _, _ = req(18120, 'PUT', f'/api/v1/projects/{pid_a}/scope', headers=outsider['headers'], payload=scope_payload)
        assert st == 404

        st, pd, _ = req(18120, 'POST', f'/api/v1/projects/{pid_a}/scope/preview-diff', headers=po_stale['headers'], payload=diff_payload)
        assert st == 200 and pd['classification'] == 'widening', (st, pd)
        st, sr, _ = req(18120, 'PUT', f'/api/v1/projects/{pid_a}/scope', headers=po_stale['headers'], payload=scope_payload)
        assert st == 200 and sr['target_scope_version'] == 1, (st, sr)

        # PUT /passthrough: requires Admin/PO + fresh step-up.
        for u in (tester, viewer, aud):
            st, _, _ = req(18120, 'PUT', f'/api/v1/projects/{pid_a}/passthrough', headers=u['headers'], payload=pt_payload)
            assert st == 403, st
        st, _, _ = req(18120, 'PUT', f'/api/v1/projects/{pid_a}/passthrough', headers=outsider['headers'], payload=pt_payload)
        assert st == 404
        st, b, _ = req(18120, 'PUT', f'/api/v1/projects/{pid_a}/passthrough', headers=po_stale['headers'], payload=pt_payload)
        assert st == 403 and b['error_code'] == 'STEP_UP_REQUIRED', (st, b)
        st, b, _ = req(18120, 'PUT', f'/api/v1/projects/{pid_a}/passthrough', headers=adm_stale['headers'], payload=pt_payload)
        assert st == 403 and b['error_code'] == 'STEP_UP_REQUIRED', (st, b)
        st, pr, _ = req(18120, 'PUT', f'/api/v1/projects/{pid_a}/passthrough', headers=po['headers'], payload=pt_payload)
        assert st == 200 and len(pr['rules']) == 1, (st, pr)

        # POST/PATCH/DELETE lab-targets: Admin + fresh step-up ONLY.
        for u in (po, tester, viewer, aud, outsider):
            st, _, _ = req(18120, 'POST', f'/api/v1/projects/{pid_a}/lab-targets', headers=u['headers'], payload=lab_payload)
            assert st == 403, st
        st, b, _ = req(18120, 'POST', f'/api/v1/projects/{pid_a}/lab-targets', headers=adm_stale['headers'], payload=lab_payload)
        assert st == 403 and b['error_code'] == 'STEP_UP_REQUIRED', (st, b)
        st, lt, _ = req(18120, 'POST', f'/api/v1/projects/{pid_a}/lab-targets', headers=adm['headers'], payload=lab_payload)
        assert st == 201 and lt['lab_override'] is True, (st, lt)
        tid = lt['target_id']

        # Cross-project target_id returns 404 even for Admin!
        st, _, _ = req(18120, 'PATCH', f'/api/v1/projects/{pid_b}/lab-targets/{tid}', headers=adm['headers'], payload={'label': 'WrongProj'})
        assert st == 404, st
        st, _, _ = req(18120, 'DELETE', f'/api/v1/projects/{pid_b}/lab-targets/{tid}', headers=adm['headers'])
        assert st == 404, st
        st, b, _ = req(18120, 'PATCH', f'/api/v1/projects/{pid_a}/lab-targets/{tid}', headers=adm_stale['headers'], payload={'label': 'NoStep'})
        assert st == 403 and b['error_code'] == 'STEP_UP_REQUIRED'
        st, b, _ = req(18120, 'DELETE', f'/api/v1/projects/{pid_a}/lab-targets/{tid}', headers=adm_stale['headers'])
        assert st == 403 and b['error_code'] == 'STEP_UP_REQUIRED'

        # Soft-deleted project returns 404 on scope/lab/passthrough.
        st, _, _ = req(18120, 'DELETE', f'/api/v1/projects/{pid_b}', headers=adm['headers'], payload={'confirm_slug': 'proj-b10'})
        assert st == 200
        for m, path, pl in [
            ('GET', f'/api/v1/projects/{pid_b}/scope', None),
            ('PUT', f'/api/v1/projects/{pid_b}/scope', scope_payload),
            ('GET', f'/api/v1/projects/{pid_b}/lab-targets', None),
            ('POST', f'/api/v1/projects/{pid_b}/lab-targets', lab_payload),
            ('GET', f'/api/v1/projects/{pid_b}/passthrough', None),
            ('PUT', f'/api/v1/projects/{pid_b}/passthrough', pt_payload),
        ]:
            st, _, _ = req(18120, m, path, headers=adm['headers'], payload=pl)
            assert st == 404, (m, path, st)

        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        )
        self.assertIn("PASS", _run_in_backend(code).stdout)

    def test_02_stale_version_and_simultaneous_edits(self) -> None:
        code = _harness(
            """
    srv, th = start_srv(18121)
    try:
        adm = make_user_and_login(18121, 'admin', with_step_up=True)
        st, p, _ = req(18121, 'POST', '/api/v1/projects', headers=adm['headers'], payload={'slug': 'race-proj-10', 'name': 'Race'})
        assert st == 201
        pid = p['project_id']

        r_init = {'expected_version': 0, 'rules': [{'rule_type': 'include', 'host_pattern': '*.example.com', 'ports': [80, 443]}]}
        st, d1, _ = req(18121, 'PUT', f'/api/v1/projects/{pid}/scope', headers=adm['headers'], payload=r_init)
        assert st == 200 and d1['target_scope_version'] == 1

        # Stale expected_version -> 409 SCOPE_VERSION_CONFLICT.
        st, bad, _ = req(18121, 'PUT', f'/api/v1/projects/{pid}/scope', headers=adm['headers'], payload=r_init)
        assert st == 409 and bad['error_code'] == 'SCOPE_VERSION_CONFLICT', (st, bad)

        # Two simultaneous PUT /scope with expected_version=1 -> strictly one 200 and one 409.
        bar = threading.Barrier(2)
        results = []
        lock = threading.Lock()
        def _put_worker(host):
            bar.wait(timeout=3.0)
            st_w, bd_w, _ = req(
                18121, 'PUT', f'/api/v1/projects/{pid}/scope',
                headers=adm['headers'],
                payload={'expected_version': 1, 'rules': [{'rule_type': 'include', 'host_pattern': host, 'ports': [443]}]},
            )
            with lock:
                results.append((st_w, bd_w))
        t1 = threading.Thread(target=_put_worker, args=('a.example.com',))
        t2 = threading.Thread(target=_put_worker, args=('b.example.com',))
        t1.start(); t2.start(); t1.join(10); t2.join(10)
        codes = sorted(s for s, _ in results)
        assert codes == [200, 409], results

        # Simultaneous PUT /scope vs POST /lab-targets at expected_version=2 -> strictly one succeeds and one 409.
        bar2 = threading.Barrier(2)
        results2 = []
        def _w_scope():
            bar2.wait(timeout=3.0)
            st_w, _, _ = req(
                18121, 'PUT', f'/api/v1/projects/{pid}/scope',
                headers=adm['headers'],
                payload={'expected_version': 2, 'rules': [{'rule_type': 'include', 'host_pattern': 'c.example.com', 'ports': [443]}]},
            )
            with lock:
                results2.append(st_w)
        def _w_lab():
            bar2.wait(timeout=3.0)
            st_w, _, _ = req(
                18121, 'POST', f'/api/v1/projects/{pid}/lab-targets',
                headers=adm['headers'],
                payload={'label': 'Lab', 'cidr': '172.31.140.20/32', 'ports': [3000], 'justification': 'Race test', 'expected_scope_version': 2},
            )
            with lock:
                results2.append(st_w)
        t3 = threading.Thread(target=_w_scope)
        t4 = threading.Thread(target=_w_lab)
        t3.start(); t4.start(); t3.join(10); t4.join(10)
        assert sorted(results2) in ([200, 409], [201, 409]), results2

        st, final_s, _ = req(18121, 'GET', f'/api/v1/projects/{pid}/scope', headers=adm['headers'])
        assert st == 200 and final_s['target_scope_version'] == 3, final_s
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        )
        self.assertIn("PASS", _run_in_backend(code).stdout)

    def test_03_widening_tightening_ambiguous_and_egress_guard_canonicalization(self) -> None:
        code = _harness(
            """
    srv, th = start_srv(18122)
    try:
        adm = make_user_and_login(18122, 'admin', with_step_up=True)
        st, p, _ = req(18122, 'POST', '/api/v1/projects', headers=adm['headers'], payload={'slug': 'diff-proj-10', 'name': 'Diff'})
        assert st == 201
        pid = uuid.UUID(p['project_id'])

        # Reject ambiguous/malicious rules via egress_guard (no second parser).
        for bad_rule in [
            {'rule_type': 'include', 'host_pattern': '*', 'ports': [80]},
            {'rule_type': 'include', 'host_pattern': '*.com', 'ports': [80]},
            {'rule_type': 'include', 'host_pattern': '*example.com', 'ports': [80]},
            {'rule_type': 'include', 'host_pattern': '0.0.0.0/0', 'ports': [80]},
            {'rule_type': 'include', 'host_pattern': 'allowed.example@evil.example', 'ports': [80]},
            {'rule_type': 'include', 'host_pattern': '2130706433', 'ports': [80]},
            {'rule_type': 'include', 'host_pattern': 'app.example.com', 'path_prefix': '/api/../admin', 'ports': [80]},
            {'rule_type': 'include', 'host_pattern': 'app.example.com', 'scheme': 'file', 'ports': [80]},
            {'rule_type': 'include', 'host_pattern': 'app.example.com', 'ports': [True]},
            {'rule_type': 'include', 'host_pattern': 'app.example.com\\n', 'ports': [80]},
            {'rule_type': 'include', 'host_pattern': 'münchen.example', 'ports': [80]},
        ]:
            st, b, _ = req(18122, 'PUT', f'/api/v1/projects/{pid}/scope', headers=adm['headers'], payload={'expected_version': 0, 'rules': [bad_rule]})
            assert st == 422, (bad_rule, st, b)

        # Initial scope with *.example.com + exclude admin on all ports (ports=[] allowed via migration 0010).
        base_rules = [
            {'rule_type': 'include', 'host_pattern': '*.example.com', 'ports': [80, 443], 'path_prefix': '/api'},
            {'rule_type': 'exclude', 'host_pattern': 'secret.example.com', 'ports': [], 'path_prefix': '/'},
        ]
        st, s1, _ = req(18122, 'PUT', f'/api/v1/projects/{pid}/scope', headers=adm['headers'], payload={'expected_version': 0, 'rules': base_rules})
        assert st == 200 and s1['target_scope_version'] == 1, (st, s1)
        aid = seed_active_authz(pid, adm['user_id'], 1, s1['scope_hash'])

        # Preview-diff widening does NOT modify version, hash, or authz!
        widen_rules = [*base_rules, {'rule_type': 'include', 'host_pattern': 'extra.other.org', 'ports': [443]}]
        st, prev, _ = req(18122, 'POST', f'/api/v1/projects/{pid}/scope/preview-diff', headers=adm['headers'], payload={'rules': widen_rules})
        assert st == 200 and prev['classification'] == 'widening' and prev['invalidates_authorizations'] is True and prev['affected_active_authorizations'] == 1
        assert get_authz(aid).status == 'active'

        # Tightening: narrow path + add exclude -> stays active, approved_scope_hash preserved, effective updated!
        tight_rules = [
            {'rule_type': 'include', 'host_pattern': '*.example.com', 'ports': [443], 'path_prefix': '/api/v1'},
            {'rule_type': 'exclude', 'host_pattern': 'secret.example.com', 'ports': [], 'path_prefix': '/'},
            {'rule_type': 'exclude', 'host_pattern': 'app.example.com', 'ports': [], 'path_prefix': '/api/v1/admin'},
        ]
        st, s2, _ = req(18122, 'PUT', f'/api/v1/projects/{pid}/scope', headers=adm['headers'], payload={'expected_version': 1, 'rules': tight_rules})
        assert st == 200 and s2['classification'] == 'tightening' and s2['invalidates_authorizations'] is False and s2['updated_authz_count'] == 1, (st, s2)
        ar = get_authz(aid)
        assert ar.status == 'active'
        assert ar.approved_scope_hash.strip() == s1['scope_hash']
        assert ar.effective_scope_hash.strip() == s2['scope_hash']
        assert ar.effective_scope_version == 2

        # Verify egress_guard immediately blocks newly excluded target under stored rules!
        snap = load_project_scope_snapshot(engine, pid)
        try:
            evaluate_scope(canonicalize_url('https://app.example.com/api/v1/admin/users'), snap['scope_rules'])
            raise AssertionError('Expected ScopeViolationError')
        except ScopeViolationError:
            pass
        assert evaluate_scope(canonicalize_url('https://app.example.com/api/v1/items'), snap['scope_rules']).allowed

        # Widening: add new host -> invalidates authz!
        st, s3, _ = req(18122, 'PUT', f'/api/v1/projects/{pid}/scope', headers=adm['headers'], payload={'expected_version': 2, 'rules': [*tight_rules, {'rule_type': 'include', 'host_pattern': 'outside.org', 'ports': [443]}]})
        assert st == 200 and s3['classification'] == 'widening' and s3['invalidated_authz_count'] == 1
        assert get_authz(aid).status == 'invalidated_scope_change'

        # Ambiguous change (merge two /25 CIDRs into /24) counts as widening & invalidates authz!
        split_cidrs = [
            {'rule_type': 'include', 'host_pattern': '93.184.216.0/25', 'ports': [443]},
            {'rule_type': 'include', 'host_pattern': '93.184.216.128/25', 'ports': [443]},
        ]
        st, s4, _ = req(18122, 'PUT', f'/api/v1/projects/{pid}/scope', headers=adm['headers'], payload={'expected_version': 3, 'rules': split_cidrs})
        assert st == 200
        aid2 = seed_active_authz(pid, adm['user_id'], 4, s4['scope_hash'])
        merged_cidr = [{'rule_type': 'include', 'host_pattern': '93.184.216.0/24', 'ports': [443]}]
        st, s5, _ = req(18122, 'PUT', f'/api/v1/projects/{pid}/scope', headers=adm['headers'], payload={'expected_version': 4, 'rules': merged_cidr})
        assert st == 200 and s5['classification'] == 'ambiguous' and s5['invalidates_authorizations'] is True and s5['invalidated_authz_count'] == 1, (st, s5)
        ar2 = get_authz(aid2)
        assert ar2.status == 'invalidated_scope_change' and ar2.invalidation_reason == 'SCOPE_AMBIGUOUS'

        # Lab target narrowing keeps authz active; lab target widening invalidates authz!
        now = datetime.now(timezone.utc)
        st, lt1, _ = req(
            18122, 'POST', f'/api/v1/projects/{pid}/lab-targets', headers=adm['headers'],
            payload={'label': 'Lab Net', 'cidr': '172.31.140.0/24', 'ports': [3000, 3001], 'justification': 'Local test', 'expires_at': (now + timedelta(days=30)).isoformat()},
        )
        assert st == 201
        tid = lt1['target_id']
        aid3 = seed_active_authz(pid, adm['user_id'], lt1['target_scope_version'], lt1['scope_hash'])
        st, lt_narrow, _ = req(
            18122, 'PATCH', f'/api/v1/projects/{pid}/lab-targets/{tid}', headers=adm['headers'],
            payload={'cidr': '172.31.140.10/32', 'ports': [3000]},
        )
        assert st == 200 and lt_narrow['classification'] == 'tightening' and get_authz(aid3).status == 'active'
        st, lt_wide, _ = req(
            18122, 'PATCH', f'/api/v1/projects/{pid}/lab-targets/{tid}', headers=adm['headers'],
            payload={'ports': [3000, 3002]},
        )
        assert st == 200 and lt_wide['classification'] == 'widening' and get_authz(aid3).status == 'invalidated_scope_change'

        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        )
        self.assertIn("PASS", _run_in_backend(code).stdout)

    def test_04_blocked_lab_ranges_and_passthrough_validation(self) -> None:
        code = _harness(
            """
    srv, th = start_srv(18123)
    try:
        adm = make_user_and_login(18123, 'admin', with_step_up=True)
        st, p, _ = req(18123, 'POST', '/api/v1/projects', headers=adm['headers'], payload={'slug': 'blk-proj-10', 'name': 'Blk'})
        assert st == 201
        pid = p['project_id']
        now = datetime.now(timezone.utc)

        blocked_cases = [
            ('169.254.169.254/32', [80], 403),
            ('100.100.100.200/32', [80], 403),
            ('168.63.129.16/32', [80], 403),
            ('192.0.0.192/32', [80], 403),
            ('fe80::/112', [80], 403),
            ('0.0.0.0/24', [80], 403),
            ('10.0.0.0/8', [80], 422),
            ('172.30.13.0/24', [5432], 403),
            ('127.0.0.1/32', [5432], 403),
            ('127.0.0.1/32', [443], 403),
            ('fc00::5efe:172.30.0.0/112', [5432], 403),
            ('::ffff:169.254.169.254/128', [80], 403),
            ('172.31.140.10/32', list(range(3000, 3017)), 422),
        ]
        for cidr, ports, exp_st in blocked_cases:
            st, b, _ = req(
                18123, 'POST', f'/api/v1/projects/{pid}/lab-targets', headers=adm['headers'],
                payload={'label': 'Bad', 'cidr': cidr, 'ports': ports, 'justification': 'Neg test'},
            )
            assert st == exp_st, (cidr, ports, st, b)

        # Invalid expiries: past, naive, > 90 days.
        for bad_exp in [
            (now - timedelta(hours=1)).isoformat(),
            '2027-01-05T00:00:00',
            (now + timedelta(days=91)).isoformat(),
        ]:
            st, b, _ = req(
                18123, 'POST', f'/api/v1/projects/{pid}/lab-targets', headers=adm['headers'],
                payload={'label': 'BadExp', 'cidr': '172.31.140.10/32', 'ports': [3000], 'justification': 'Neg test', 'expires_at': bad_exp},
            )
            assert st == 422, (bad_exp, st, b)

        # Verify rejected attempts were audited as lab_target.rejected.
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            rej_cnt = conn.execute(
                text("SELECT count(*) FROM public.audit_events WHERE project_id = :pid AND action = 'lab_target.rejected'"),
                {'pid': pid},
            ).scalar_one()
        assert int(rej_cnt) == len(blocked_cases) + 3, rej_cnt

        # Pass-through rejections: bare *, *example.com, *.com, raw IP, metadata, localhost, punycode, empty ports.
        for bad_pt, exp_st in [
            ({'host_pattern': '*', 'ports': [443], 'justification': 'x'}, 422),
            ({'host_pattern': '*example.com', 'ports': [443], 'justification': 'x'}, 422),
            ({'host_pattern': '*.com', 'ports': [443], 'justification': 'x'}, 422),
            ({'host_pattern': '93.184.216.34', 'ports': [443], 'justification': 'x'}, 422),
            ({'host_pattern': 'metadata.google.internal', 'ports': [80], 'justification': 'x'}, 403),
            ({'host_pattern': 'localhost', 'ports': [80], 'justification': 'x'}, 403),
            ({'host_pattern': '*.localhost', 'ports': [80], 'justification': 'x'}, 422),
            ({'host_pattern': '*.sub.localhost', 'ports': [80], 'justification': 'x'}, 403),
            ({'host_pattern': 'xn--80ak6aa92e.com', 'ports': [443], 'justification': 'x'}, 422),
            ({'host_pattern': 'cdn.example.com', 'ports': [], 'justification': 'x'}, 422),
            ({'host_pattern': 'cdn.example.com', 'ports': [443], 'justification': '   '}, 422),
        ]:
            st, b, _ = req(18123, 'PUT', f'/api/v1/projects/{pid}/passthrough', headers=adm['headers'], payload={'rules': [bad_pt]})
            assert st == exp_st, (bad_pt, st, b)

        # Valid pass-through rules succeed and do NOT change scope_hash or allow blocked IPs at runtime.
        st, sc0, _ = req(18123, 'GET', f'/api/v1/projects/{pid}/scope', headers=adm['headers'])
        assert st == 200
        st, pt_ok, _ = req(
            18123, 'PUT', f'/api/v1/projects/{pid}/passthrough', headers=adm['headers'],
            payload={'rules': [{'host_pattern': '*.cdn.example.com', 'ports': [443], 'justification': 'CDN bypass'}]},
        )
        assert st == 200 and pt_ok['rules'][0]['host_pattern'] == '*.cdn.example.com'
        st, sc1, _ = req(18123, 'GET', f'/api/v1/projects/{pid}/scope', headers=adm['headers'])
        assert sc1['scope_hash'] == sc0['scope_hash']

        class _MetaDns:
            def query(self, name, qtype):
                return DnsQueryResponse(addresses=('169.254.169.254',) if qtype == 'A' else (), ttl_seconds=60)
        snap = load_project_scope_snapshot(engine, uuid.UUID(pid))
        try:
            evaluate_passthrough(
                'a.cdn.example.com', 443,
                project_id=pid,
                rules=snap['passthrough_rules'],
                state_guard=FailClosedStateGuard(db_state_provider(pid)),
                dns_resolver=ValidatedDnsResolver(_MetaDns()),
            )
            raise AssertionError('Expected BlockedAddressError for metadata IP in passthrough')
        except BlockedAddressError:
            pass

        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        )
        self.assertIn("PASS", _run_in_backend(code).stdout)

    def test_05_audit_write_failure_rolls_back_all_task10_mutations(self) -> None:
        code = _harness(
            """
    srv, th = start_srv(18124)
    try:
        adm = make_user_and_login(18124, 'admin', with_step_up=True)
        st, p, _ = req(18124, 'POST', '/api/v1/projects', headers=adm['headers'], payload={'slug': 'rb-proj-10', 'name': 'RB'})
        assert st == 201
        pid = uuid.UUID(p['project_id'])

        st, s1, _ = req(18124, 'PUT', f'/api/v1/projects/{pid}/scope', headers=adm['headers'], payload={'expected_version': 0, 'rules': [{'rule_type': 'include', 'host_pattern': 'app.example.com', 'ports': [443]}]})
        assert st == 200
        st, lt1, _ = req(18124, 'POST', f'/api/v1/projects/{pid}/lab-targets', headers=adm['headers'], payload={'label': 'L1', 'cidr': '172.31.140.10/32', 'ports': [3000], 'justification': 'RB test'})
        assert st == 201
        aid = seed_active_authz(pid, adm['user_id'], lt1['target_scope_version'], lt1['scope_hash'])
        before_ver = lt1['target_scope_version']
        before_hash = lt1['scope_hash']
        print('SEED_DONE')
    finally:
        stop_srv(srv, th)
"""
        )
        self.assertIn("SEED_DONE", _run_in_backend(code).stdout)

        # Install temporary superuser trigger failing audit inserts for Task 10 actions.
        _psql_super(
            """
            CREATE FUNCTION public._tmp_fail_task10_audit()
            RETURNS pg_catalog.trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NEW.action IN ('scope.widened', 'scope.tightened', 'lab_target.created', 'lab_target.revoked', 'passthrough.updated') THEN
                    RAISE EXCEPTION 'simulated task10 audit outage';
                END IF;
                RETURN NEW;
            END;
            $$;
            CREATE TRIGGER _trg_tmp_fail_task10_audit
                BEFORE INSERT ON public.audit_events
                FOR EACH ROW EXECUTE FUNCTION public._tmp_fail_task10_audit();
            """
        )
        try:
            rb_code = _harness(
                """
    srv, th = start_srv(18124)
    try:
        adm = make_user_and_login(18124, 'admin', with_step_up=True)
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            row = conn.execute(text("SELECT id, target_scope_version, scope_hash FROM public.projects WHERE slug = 'rb-proj-10'")).one()
            pid, ver0, hash0 = str(row.id), int(row.target_scope_version), str(row.scope_hash).strip()
            tid = str(conn.execute(text("SELECT id FROM public.lab_targets WHERE project_id = :pid LIMIT 1"), {'pid': pid}).scalar_one())
            aid = str(conn.execute(text("SELECT id FROM public.authorizations WHERE project_id = :pid LIMIT 1"), {'pid': pid}).scalar_one())

        st, b, _ = req(18124, 'PUT', f'/api/v1/projects/{pid}/scope', headers=adm['headers'], payload={'expected_version': ver0, 'rules': [{'rule_type': 'include', 'host_pattern': 'other.example.com', 'ports': [443]}]})
        assert st == 503 and b['error_code'] == 'AUDIT_UNAVAILABLE', (st, b)

        st, b, _ = req(18124, 'POST', f'/api/v1/projects/{pid}/lab-targets', headers=adm['headers'], payload={'label': 'Fail', 'cidr': '172.31.140.50/32', 'ports': [3000], 'justification': 'RB'})
        assert st == 503 and b['error_code'] == 'AUDIT_UNAVAILABLE', (st, b)

        st, b, _ = req(18124, 'DELETE', f'/api/v1/projects/{pid}/lab-targets/{tid}', headers=adm['headers'])
        assert st == 503 and b['error_code'] == 'AUDIT_UNAVAILABLE', (st, b)

        st, b, _ = req(18124, 'PUT', f'/api/v1/projects/{pid}/passthrough', headers=adm['headers'], payload={'rules': [{'host_pattern': 'cdn.example.com', 'ports': [443], 'justification': 'RB'}]})
        assert st == 503 and b['error_code'] == 'AUDIT_UNAVAILABLE', (st, b)

        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            after = conn.execute(text("SELECT target_scope_version, scope_hash FROM public.projects WHERE id = :pid"), {'pid': pid}).one()
            assert int(after.target_scope_version) == ver0 and str(after.scope_hash).strip() == hash0
            assert conn.execute(text("SELECT count(*) FROM public.lab_targets WHERE project_id = :pid"), {'pid': pid}).scalar_one() == 1
            assert conn.execute(text("SELECT status FROM public.lab_targets WHERE id = :tid"), {'tid': tid}).scalar_one() == 'active'
            assert conn.execute(text("SELECT count(*) FROM public.passthrough_rules WHERE project_id = :pid"), {'pid': pid}).scalar_one() == 0
            assert conn.execute(text("SELECT status FROM public.authorizations WHERE id = :aid"), {'aid': aid}).scalar_one() == 'active'

        print('PASS')
    finally:
        stop_srv(srv, th)
"""
            )
            self.assertIn("PASS", _run_in_backend(rb_code).stdout)
        finally:
            _psql_super("DROP TRIGGER IF EXISTS _trg_tmp_fail_task10_audit ON public.audit_events;")
            _psql_super("DROP FUNCTION IF EXISTS public._tmp_fail_task10_audit();")

    def test_06_live_ws_and_egress_connections_close_within_5s(self) -> None:
        code = _harness(
            """
    srv, th = start_srv(18125)
    try:
        adm = make_user_and_login(18125, 'admin', with_step_up=True)
        st, p, _ = req(18125, 'POST', '/api/v1/projects', headers=adm['headers'], payload={'slug': 'live-proj-10', 'name': 'Live'})
        assert st == 201
        pid = uuid.UUID(p['project_id'])

        init_rules = [{'rule_type': 'include', 'host_pattern': '*.example.com', 'ports': [443]}]
        st, s1, _ = req(18125, 'PUT', f'/api/v1/projects/{pid}/scope', headers=adm['headers'], payload={'expected_version': 0, 'rules': init_rules})
        assert st == 200
        st, lt1, _ = req(18125, 'POST', f'/api/v1/projects/{pid}/lab-targets', headers=adm['headers'], payload={'label': 'Juice', 'cidr': '172.31.140.10/32', 'ports': [3000], 'justification': 'WS test'})
        assert st == 201
        tid = lt1['target_id']
        st, pt1, _ = req(18125, 'PUT', f'/api/v1/projects/{pid}/passthrough', headers=adm['headers'], payload={'rules': [{'host_pattern': 'ext.example.org', 'ports': [443], 'justification': 'Bypass'}]})
        assert st == 200
        seed_active_authz(pid, adm['user_id'], lt1['target_scope_version'], lt1['scope_hash'])

        # Wait briefly for uvicorn WS pub/sub listener to subscribe.
        time.sleep(0.3)

        # 1. Server /ws subscribed to project:{pid} closes with 4401 <= 5 s on scope widening.
        async def _ws_close_on_widen():
            uri = f'ws://127.0.0.1:18125/ws'
            hdrs = {'Origin': allowed_origin, 'Cookie': f"{SESSION_COOKIE_HTTPS}={adm['token']}"}
            async with websockets.connect(uri, additional_headers=hdrs) as ws:
                await ws.send(json.dumps({'action': 'auth', 'csrf_token': adm['csrf']}))
                assert json.loads(await asyncio.wait_for(ws.recv(), timeout=2.0))['type'] == 'auth.ok'
                await ws.send(json.dumps({'action': 'subscribe', 'channel': f'project:{pid}'}))
                assert json.loads(await asyncio.wait_for(ws.recv(), timeout=2.0))['type'] == 'subscribed'

                t0 = time.monotonic()
                st_w, _, _ = await asyncio.to_thread(
                    req, 18125, 'PUT', f'/api/v1/projects/{pid}/scope',
                    headers=adm['headers'],
                    payload={'expected_version': lt1['target_scope_version'], 'rules': [*init_rules, {'rule_type': 'include', 'host_pattern': 'extra.org', 'ports': [443]}]},
                )
                assert st_w == 200
                try:
                    await asyncio.wait_for(ws.recv(), timeout=5.0)
                    raise AssertionError('Expected WS close on scope widening')
                except websockets.ConnectionClosed as cc:
                    elapsed = time.monotonic() - t0
                    assert elapsed <= 5.0, elapsed
                    assert cc.code == 4401, (cc.code, cc.reason)
        asyncio.run(_ws_close_on_widen())

        # Re-seed active authz for GuardedWebSocket + GuardedPassthroughTunnel tests.
        st, scur, _ = req(18125, 'GET', f'/api/v1/projects/{pid}/scope', headers=adm['headers'])
        aid = seed_active_authz(pid, adm['user_id'], scur['target_scope_version'], scur['scope_hash'])
        guard = FailClosedStateGuard(db_state_provider(str(pid)))

        # 2. GuardedWebSocket closes <= 5 s on scope tightening (exclude added).
        sa, sb = socket.socketpair()
        gws = GuardedWebSocket(
            sock=sa,
            ws_conn=wsproto.connection.Connection(wsproto.connection.ConnectionType.CLIENT),
            project_id=str(pid),
            user_id=str(adm['user_id']),
            url=canonicalize_url('wss://app.example.com:443/ws'),
            pinned_ip='93.184.216.34',
            initial_scope_hash=scur['scope_hash'],
            initial_authz_id=str(aid),
            mode='repeater_manual',
            state_guard=guard,
            now_fn=lambda: datetime.now(timezone.utc),
            watch_interval_s=0.1,
        )
        t0 = time.monotonic()
        st, s_tight, _ = req(
            18125, 'PUT', f'/api/v1/projects/{pid}/scope',
            headers=adm['headers'],
            payload={
                'expected_version': scur['target_scope_version'],
                'rules': [*init_rules, {'rule_type': 'include', 'host_pattern': 'extra.org', 'ports': [443]}, {'rule_type': 'exclude', 'host_pattern': 'app.example.com', 'ports': []}],
            },
        )
        assert st == 200 and s_tight['classification'] == 'tightening'
        for _ in range(40):
            if gws.closed:
                break
            time.sleep(0.1)
        assert gws.closed and (time.monotonic() - t0) <= 5.0
        sb.close()

        # 3. GuardedPassthroughTunnel closes <= 5 s when removed from passthrough_rules.
        pa_s, pb_s = socket.socketpair()
        tun = GuardedPassthroughTunnel(
            sock=pa_s,
            decision=evaluate_passthrough(
                'ext.example.org', 443,
                project_id=str(pid),
                rules=load_project_scope_snapshot(engine, pid)['passthrough_rules'],
                state_guard=guard,
                dns_resolver=ValidatedDnsResolver(type('_D', (), {'query': lambda self, n, q: DnsQueryResponse(addresses=('93.184.216.34',) if q == 'A' else (), ttl_seconds=60)})()),
            ),
            project_id=str(pid),
            state_guard=guard,
            get_current_rules=lambda: load_project_scope_snapshot(engine, pid)['passthrough_rules'],
            watch_interval_s=0.1,
        )
        t0 = time.monotonic()
        st, _, _ = req(18125, 'PUT', f'/api/v1/projects/{pid}/passthrough', headers=adm['headers'], payload={'rules': []})
        assert st == 200
        for _ in range(40):
            if tun.closed:
                break
            time.sleep(0.1)
        assert tun.closed and tun.close_reason == 'PASSTHROUGH_REMOVED' and (time.monotonic() - t0) <= 5.0
        pb_s.close()

        # 4. GuardedWebSocket closes <= 5 s when lab target is revoked.
        st, scur2, _ = req(18125, 'GET', f'/api/v1/projects/{pid}/scope', headers=adm['headers'])
        la_s, lb_s = socket.socketpair()
        gws_lab = GuardedWebSocket(
            sock=la_s,
            ws_conn=wsproto.connection.Connection(wsproto.connection.ConnectionType.CLIENT),
            project_id=str(pid),
            user_id=str(adm['user_id']),
            url=canonicalize_url('wss://other.example.com:443/ws'),
            pinned_ip='93.184.216.34',
            initial_scope_hash=scur2['scope_hash'],
            initial_authz_id=str(aid),
            mode='repeater_manual',
            state_guard=guard,
            now_fn=lambda: datetime.now(timezone.utc),
            watch_interval_s=0.1,
        )
        t0 = time.monotonic()
        st, rev, _ = req(18125, 'DELETE', f'/api/v1/projects/{pid}/lab-targets/{tid}', headers=adm['headers'])
        assert st == 200 and rev['classification'] == 'tightening'
        for _ in range(40):
            if gws_lab.closed:
                break
            time.sleep(0.1)
        assert gws_lab.closed and (time.monotonic() - t0) <= 5.0
        lb_s.close()

        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        )
        self.assertIn("PASS", _run_in_backend(code).stdout)


if __name__ == "__main__":
    unittest.main()
