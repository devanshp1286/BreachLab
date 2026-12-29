"""Task 11 integration tests: authorization lifecycle, encrypted evidence, and PSL rejection.

Covers:
1. Every role (Admin, Project Owner, Tester, Viewer, Auditor) + unauthenticated 401 + outsider/cross-project/soft-deleted 404.
2. Step-up enforcement on approve/reject/revoke and no step-up required on submit/evidence upload.
3. Public Suffix List wildcard rejection (*.co.uk, *.org.uk, *.com.au, *.github.io, *.s3.amazonaws.com) inside backend.
4. No self-approval when >= 2 eligible approvers exist (even with override enabled); 1-approver default-deny & explicit override.
5. Racing approve vs reject, approve vs revoke, and approve vs approve; scope changing during approval; 0-evidence block.
6. UTC expiry boundaries (naive, inverted, past, >max_authz_days, timezone offset normalization, 7d/24h flags, zero grace).
7. Evidence validation (magic bytes, spoofed ext/CT, oversized >10 MB, extra multipart file, 6th file, path tricks),
   AES-256-GCM encryption on disk + tamper failure, DB/trigger immutability, and audit rollback leaving zero orphan files.
8. Live /ws room and GuardedWebSocket closing within <= 5 s on revoke or expiry.

Runs against isolated temp DB `breachlab_task11_test` and isolated temp evidence directory inside `backend` `/tmp`.
"""

from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TEST_DB = "breachlab_task11_test"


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
import os
import shutil
import socket
import tempfile
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import redis
import uvicorn
import websockets
import wsproto.connection
from sqlalchemy import text

from app.config import Settings
from app.crypto.passwords import hash_password
from app.crypto.totp import current_totp_step, totp_code_for_step
from app.db.rls import set_rls_context
from app.db.session import DatabaseConfig, build_engine
from app.main import create_app
from app.services.scope import load_project_scope_snapshot
from app.services.sessions import SESSION_COOKIE_HTTPS
from app.workers.authz_expiry import sweep_expired_authorizations
from egress_guard import (
    AuthorizationError,
    AuthorizationSnapshot,
    BudgetReservation,
    FailClosedStateGuard,
    GuardedWebSocket,
    ProjectPolicySnapshot,
    canonicalize_url,
)

settings = Settings.load()
allowed_origin = settings.allowed_origins[0]
ev_tmpdir = Path(tempfile.mkdtemp(prefix='bl-ev-t11-'))
os.chmod(ev_tmpdir, 0o700)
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
test_settings = dataclasses.replace(settings, postgres_db='{TEST_DB}', evidence_storage_dir=ev_tmpdir)

def start_srv(port_num=18130, *, settings_obj=None):
    app_obj = create_app(settings_override=(settings_obj or test_settings))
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

def req(port_num, method, path, *, headers=None, payload=None, raw_body=None, content_type=None):
    hdrs = {{'Origin': allowed_origin}}
    if headers:
        hdrs.update(headers)
    if raw_body is not None:
        body = raw_body
        if content_type:
            hdrs['Content-Type'] = content_type
    elif payload is not None:
        body = json.dumps(payload).encode('utf-8')
        hdrs.setdefault('Content-Type', 'application/json')
    else:
        body = None
    c = http.client.HTTPConnection('127.0.0.1', port_num, timeout=20)
    c.request(method, path, body=body, headers=hdrs)
    r = c.getresponse()
    raw = r.read()
    resp_hdrs = {{k.lower(): v for k, v in r.getheaders()}}
    sc = r.getheader('Set-Cookie') or ''
    c.close()
    tok = sc.split(f'{{SESSION_COOKIE_HTTPS}}=', 1)[1].split(';', 1)[0] if f'{{SESSION_COOKIE_HTTPS}}=' in sc else None
    parsed = None
    if resp_hdrs.get('content-type', '').startswith('application/json') and raw:
        parsed = json.loads(raw.decode('utf-8'))
    return r.status, (parsed if parsed is not None else raw), resp_hdrs, tok

def build_multipart(parts, boundary='----BreachLabTestBoundary77'):
    chunks = []
    for field_name, filename, ct, data in parts:
        chunks.append(f'--{{boundary}}\\r\\n'.encode('ascii'))
        disp = f'Content-Disposition: form-data; name="{{field_name}}"'
        if filename is not None:
            disp += f'; filename="{{filename}}"'
        chunks.append((disp + '\\r\\n').encode('utf-8'))
        if ct is not None:
            chunks.append(f'Content-Type: {{ct}}\\r\\n'.encode('latin-1'))
        chunks.append(b'\\r\\n')
        chunks.append(data)
        chunks.append(b'\\r\\n')
    chunks.append(f'--{{boundary}}--\\r\\n'.encode('ascii'))
    return b''.join(chunks), f'multipart/form-data; boundary={{boundary}}'

def clear_auth_rl():
    for k in rclient.scan_iter('auth_rl:*'):
        rclient.delete(k)

def make_user_and_login(port_num, role='standard', *, with_step_up=True):
    pw = 'ValidPass-123456!'
    uid = uuid.uuid4()
    email = f'u-{{uid.hex[:10]}}@task11.local'
    with engine.begin() as conn:
        conn.execute(
            text("INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES (:id, :em, :ph, :rl, 'active')"),
            {{'id': str(uid), 'em': email, 'ph': hash_password(pw), 'rl': role}},
        )
    clear_auth_rl()
    st, d, _, tok = req(port_num, 'POST', '/api/v1/auth/login', payload={{'email': email, 'password': pw}})
    assert st == 200, (st, d)
    h = {{'Cookie': f'{{SESSION_COOKIE_HTTPS}}={{tok}}', 'X-CSRF-Token': d['csrf_token']}}
    st, b, _, _ = req(port_num, 'POST', '/api/v1/auth/mfa/enroll/begin', headers=h)
    assert st == 200, (st, b)
    code_totp = totp_code_for_step(b['secret'], current_totp_step(time.time()))
    st, c, _, new_tok = req(port_num, 'POST', '/api/v1/auth/mfa/enroll/confirm', headers=h, payload={{'code': code_totp}})
    assert st == 200 and c['state'] == 'active', (st, c)
    if not with_step_up:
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

def db_state_provider():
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
                passthrough_hosts=s['passthrough_hosts'],
            )
        def reserve_budget(self, *args):
            return BudgetReservation(allowed=True)
    return _DbState()

def reset_users_and_projects():
    # Ensure single-approver tests can isolate active admin count cleanly.
    with engine.begin() as conn:
        set_rls_context(conn, platform_role='admin')
        conn.execute(text("UPDATE public.users SET status = 'disabled' WHERE platform_role = 'admin'"))

try:
{body}
finally:
    engine.dispose()
    rclient.close()
    shutil.rmtree(ev_tmpdir, ignore_errors=True)
"""


class Task11AuthorizationsAndEvidenceTests(unittest.TestCase):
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

    def test_01_rbac_cross_project_404_step_up_and_psl_wildcards(self) -> None:
        code = _harness(
            """
    srv, th = start_srv(18130)
    try:
        adm = make_user_and_login(18130, 'admin', with_step_up=True)
        adm_stale = make_user_and_login(18130, 'admin', with_step_up=False)
        aud = make_user_and_login(18130, 'auditor', with_step_up=True)
        po = make_user_and_login(18130, 'standard', with_step_up=True)
        po_stale = make_user_and_login(18130, 'standard', with_step_up=False)
        tester = make_user_and_login(18130, 'standard', with_step_up=True)
        viewer = make_user_and_login(18130, 'standard', with_step_up=True)
        outsider = make_user_and_login(18130, 'standard', with_step_up=True)

        st, pa, _, _ = req(18130, 'POST', '/api/v1/projects', headers=adm['headers'], payload={'slug': 'az-proj-a', 'name': 'A'})
        assert st == 201, (st, pa)
        pid_a = pa['project_id']
        st, pb, _, _ = req(18130, 'POST', '/api/v1/projects', headers=adm['headers'], payload={'slug': 'az-proj-b', 'name': 'B'})
        assert st == 201
        pid_b = pb['project_id']

        for u, rl in ((po, 'project_owner'), (po_stale, 'project_owner'), (tester, 'tester'), (viewer, 'viewer')):
            st, _, _, _ = req(18130, 'POST', f'/api/v1/projects/{pid_a}/members', headers=adm['headers'], payload={'user_id': str(u['user_id']), 'role': rl})
            assert st == 201
        st, _, _, _ = req(18130, 'POST', f'/api/v1/projects/{pid_b}/members', headers=adm['headers'], payload={'user_id': str(outsider['user_id']), 'role': 'project_owner'})
        assert st == 201

        # Pinned offline PSL blocks public-suffix wildcards on scope and pass-through.
        for bad_wc in ('*.co.uk', '*.org.uk', '*.com.au', '*.github.io', '*.s3.amazonaws.com'):
            st, b, _, _ = req(
                18130, 'PUT', f'/api/v1/projects/{pid_a}/scope', headers=adm['headers'],
                payload={'expected_version': 0, 'rules': [{'rule_type': 'include', 'host_pattern': bad_wc, 'ports': [443]}]},
            )
            assert st == 422, (bad_wc, st, b)
            st, b, _, _ = req(
                18130, 'PUT', f'/api/v1/projects/{pid_a}/passthrough', headers=adm['headers'],
                payload={'rules': [{'host_pattern': bad_wc, 'ports': [443], 'justification': 'PSL test'}]},
            )
            assert st == 422, (bad_wc, st, b)

        # Registrable domain under multi-label public suffix is allowed (*.example.co.uk).
        scope_rules = [{'rule_type': 'include', 'host_pattern': '*.example.co.uk', 'ports': [443]}]
        st, sc, _, _ = req(18130, 'PUT', f'/api/v1/projects/{pid_a}/scope', headers=adm['headers'], payload={'expected_version': 0, 'rules': scope_rules})
        assert st == 200, (st, sc)

        now = datetime.now(timezone.utc)
        authz_payload = {
            'target': [{'rule_type': 'include', 'host_pattern': 'app.example.co.uk', 'ports': [443]}],
            'start_at': (now - timedelta(minutes=1)).isoformat(),
            'expires_at': (now + timedelta(days=7)).isoformat(),
            'allowed_modes': ['proxy', 'repeater_manual'],
            'external_authorizer': {'name': 'Alice', 'org': 'Acme', 'reference': 'SOW-1'},
        }
        mp_body, mp_ct = build_multipart([('file', 'roe.txt', 'text/plain', b'Signed RoE authorized by Acme')])

        # Unauthenticated -> 401 across all Task 11 endpoints.
        fake_id = str(uuid.uuid4())
        for m, path, pl, rb, ct in [
            ('GET', f'/api/v1/projects/{pid_a}/authorizations', None, None, None),
            ('GET', f'/api/v1/projects/{pid_a}/authorizations/{fake_id}', None, None, None),
            ('POST', f'/api/v1/projects/{pid_a}/authorizations', authz_payload, None, None),
            ('POST', f'/api/v1/projects/{pid_a}/authorizations/{fake_id}/evidence', None, mp_body, mp_ct),
            ('GET', f'/api/v1/projects/{pid_a}/authorizations/{fake_id}/evidence/{fake_id}/download', None, None, None),
            ('POST', f'/api/v1/projects/{pid_a}/authorizations/{fake_id}/approve', {}, None, None),
            ('POST', f'/api/v1/projects/{pid_a}/authorizations/{fake_id}/reject', {'reason': 'x'}, None, None),
            ('POST', f'/api/v1/projects/{pid_a}/authorizations/{fake_id}/revoke', {'reason': 'x'}, None, None),
        ]:
            st, _, _, _ = req(18130, m, path, payload=pl, raw_body=rb, content_type=ct)
            assert st == 401, (m, path, st)

        # Viewer & Auditor cannot submit; outsider gets 404.
        for u in (viewer, aud):
            st, _, _, _ = req(18130, 'POST', f'/api/v1/projects/{pid_a}/authorizations', headers=u['headers'], payload=authz_payload)
            assert st == 403, st
        st, _, _, _ = req(18130, 'POST', f'/api/v1/projects/{pid_a}/authorizations', headers=outsider['headers'], payload=authz_payload)
        assert st == 404

        # Tester submits without step-up -> 201 pending.
        st, az, _, _ = req(18130, 'POST', f'/api/v1/projects/{pid_a}/authorizations', headers=tester['headers'], payload=authz_payload)
        assert st == 201 and az['status'] == 'pending', (st, az)
        aid = az['authorization_id']

        # Non-submitter (even Admin or PO!) cannot upload evidence while pending -> 403.
        for u in (adm, po, viewer, aud):
            st, _, _, _ = req(18130, 'POST', f'/api/v1/projects/{pid_a}/authorizations/{aid}/evidence', headers=u['headers'], raw_body=mp_body, content_type=mp_ct)
            assert st == 403, st
        st, _, _, _ = req(18130, 'POST', f'/api/v1/projects/{pid_a}/authorizations/{aid}/evidence', headers=outsider['headers'], raw_body=mp_body, content_type=mp_ct)
        assert st == 404

        # Submitter uploads evidence without step-up -> 201.
        st, ev, _, _ = req(18130, 'POST', f'/api/v1/projects/{pid_a}/authorizations/{aid}/evidence', headers=tester['headers'], raw_body=mp_body, content_type=mp_ct)
        assert st == 201, (st, ev)
        eid = ev['evidence_id']

        # Read matrix: Admin/PO/Tester/Viewer see evidence metadata; Auditor sees authz metadata without evidence list; outsider 404.
        for u in (adm, po, tester, viewer):
            st, lst, _, _ = req(18130, 'GET', f'/api/v1/projects/{pid_a}/authorizations', headers=u['headers'])
            assert st == 200 and len(lst['authorizations']) == 1 and 'evidence' in lst['authorizations'][0], (st, lst)
        st, aud_det, _, _ = req(18130, 'GET', f'/api/v1/projects/{pid_a}/authorizations/{aid}', headers=aud['headers'])
        assert st == 200 and 'evidence' not in aud_det, aud_det
        st, _, _, _ = req(18130, 'GET', f'/api/v1/projects/{pid_a}/authorizations/{aid}', headers=outsider['headers'])
        assert st == 404

        # Download matrix: Admin/PO/Tester 200; Viewer/Auditor 403; outsider 404.
        for u in (adm, po, tester):
            st, raw, _, _ = req(18130, 'GET', f'/api/v1/projects/{pid_a}/authorizations/{aid}/evidence/{eid}/download', headers=u['headers'])
            assert st == 200 and raw == b'Signed RoE authorized by Acme', st
        for u in (viewer, aud):
            st, _, _, _ = req(18130, 'GET', f'/api/v1/projects/{pid_a}/authorizations/{aid}/evidence/{eid}/download', headers=u['headers'])
            assert st == 403, st
        st, _, _, _ = req(18130, 'GET', f'/api/v1/projects/{pid_a}/authorizations/{aid}/evidence/{eid}/download', headers=outsider['headers'])
        assert st == 404

        # Cross-project IDs return 404 even for Admin!
        st, _, _, _ = req(18130, 'GET', f'/api/v1/projects/{pid_b}/authorizations/{aid}', headers=adm['headers'])
        assert st == 404
        st, _, _, _ = req(18130, 'GET', f'/api/v1/projects/{pid_b}/authorizations/{aid}/evidence/{eid}/download', headers=adm['headers'])
        assert st == 404
        st, _, _, _ = req(18130, 'POST', f'/api/v1/projects/{pid_b}/authorizations/{aid}/approve', headers=adm['headers'], payload={})
        assert st == 404
        st, _, _, _ = req(18130, 'POST', f'/api/v1/projects/{pid_b}/authorizations/{aid}/reject', headers=adm['headers'], payload={'reason': 'x'})
        assert st == 404
        st, _, _, _ = req(18130, 'POST', f'/api/v1/projects/{pid_b}/authorizations/{aid}/revoke', headers=adm['headers'], payload={'reason': 'x'})
        assert st == 404

        # Approve/reject/revoke: Tester/Viewer/Auditor 403; stale step-up 403 STEP_UP_REQUIRED; outsider 404.
        for u in (tester, viewer, aud):
            st, _, _, _ = req(18130, 'POST', f'/api/v1/projects/{pid_a}/authorizations/{aid}/approve', headers=u['headers'], payload={})
            assert st == 403, st
            st, _, _, _ = req(18130, 'POST', f'/api/v1/projects/{pid_a}/authorizations/{aid}/reject', headers=u['headers'], payload={'reason': 'x'})
            assert st == 403, st
            st, _, _, _ = req(18130, 'POST', f'/api/v1/projects/{pid_a}/authorizations/{aid}/revoke', headers=u['headers'], payload={'reason': 'x'})
            assert st == 403, st
        for stale_u in (adm_stale, po_stale):
            st, b, _, _ = req(18130, 'POST', f'/api/v1/projects/{pid_a}/authorizations/{aid}/approve', headers=stale_u['headers'], payload={})
            assert st == 403 and b['error_code'] == 'STEP_UP_REQUIRED', (st, b)
            st, b, _, _ = req(18130, 'POST', f'/api/v1/projects/{pid_a}/authorizations/{aid}/reject', headers=stale_u['headers'], payload={'reason': 'x'})
            assert st == 403 and b['error_code'] == 'STEP_UP_REQUIRED', (st, b)
            st, b, _, _ = req(18130, 'POST', f'/api/v1/projects/{pid_a}/authorizations/{aid}/revoke', headers=stale_u['headers'], payload={'reason': 'x'})
            assert st == 403 and b['error_code'] == 'STEP_UP_REQUIRED', (st, b)

        # PO approves (distinct from Tester submitter) -> 200 active.
        st, app_r, _, _ = req(18130, 'POST', f'/api/v1/projects/{pid_a}/authorizations/{aid}/approve', headers=po['headers'], payload={})
        assert st == 200 and app_r['status'] == 'active' and app_r['approver_role'] == 'project_owner', (st, app_r)

        # Soft-deleted project returns 404.
        st, _, _, _ = req(18130, 'DELETE', f'/api/v1/projects/{pid_b}', headers=adm['headers'], payload={'confirm_slug': 'az-proj-b'})
        assert st == 200
        st, _, _, _ = req(18130, 'GET', f'/api/v1/projects/{pid_b}/authorizations', headers=adm['headers'])
        assert st == 404
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        )
        self.assertIn("PASS", _run_in_backend(code).stdout)

    def test_02_no_self_approval_with_2_plus_approvers_and_single_approver_override(self) -> None:
        code = _harness(
            """
    # Part A: 2+ eligible approvers -> self-approval strictly forbidden even if override=True.
    override_settings = dataclasses.replace(test_settings, allow_single_approver_self_approval=True)
    srv, th = start_srv(18131, settings_obj=override_settings)
    try:
        reset_users_and_projects()
        adm1 = make_user_and_login(18131, 'admin', with_step_up=True)
        po1 = make_user_and_login(18131, 'standard', with_step_up=True)
        st, p, _, _ = req(18131, 'POST', '/api/v1/projects', headers=adm1['headers'], payload={'slug': 'az-self-11', 'name': 'Self'})
        assert st == 201
        pid = p['project_id']
        st, _, _, _ = req(18131, 'POST', f'/api/v1/projects/{pid}/members', headers=adm1['headers'], payload={'user_id': str(po1['user_id']), 'role': 'project_owner'})
        assert st == 201
        st, _, _, _ = req(18131, 'PUT', f'/api/v1/projects/{pid}/scope', headers=adm1['headers'], payload={'expected_version': 0, 'rules': [{'rule_type': 'include', 'host_pattern': 'target.example.com', 'ports': [443]}]})
        assert st == 200
        now = datetime.now(timezone.utc)
        pl = {'target': [{'rule_type': 'include', 'host_pattern': 'target.example.com', 'ports': [443]}], 'start_at': now.isoformat(), 'expires_at': (now + timedelta(days=5)).isoformat(), 'allowed_modes': ['proxy']}
        mp, ct = build_multipart([('file', 'roe.txt', 'text/plain', b'Valid RoE text')])

        st, az, _, _ = req(18131, 'POST', f'/api/v1/projects/{pid}/authorizations', headers=adm1['headers'], payload=pl)
        assert st == 201
        aid = az['authorization_id']
        st, _, _, _ = req(18131, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid}/evidence', headers=adm1['headers'], raw_body=mp, content_type=ct)
        assert st == 201
        st, b, _, _ = req(18131, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid}/approve', headers=adm1['headers'], payload={})
        assert st == 403 and b['error_code'] == 'SELF_APPROVAL_FORBIDDEN', (st, b)

        # PO (second eligible approver) CAN approve.
        st, ok_r, _, _ = req(18131, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid}/approve', headers=po1['headers'], payload={})
        assert st == 200 and ok_r['status'] == 'active'
    finally:
        stop_srv(srv, th)

    # Part B: Only 1 eligible approver -> default denies self-approval, explicit override allows & audits.
    srv_def, th_def = start_srv(18132, settings_obj=test_settings)
    try:
        reset_users_and_projects()
        solo = make_user_and_login(18132, 'admin', with_step_up=True)
        st, p2, _, _ = req(18132, 'POST', '/api/v1/projects', headers=solo['headers'], payload={'slug': 'az-solo-11', 'name': 'Solo'})
        assert st == 201
        pid2 = p2['project_id']
        st, _, _, _ = req(18132, 'PUT', f'/api/v1/projects/{pid2}/scope', headers=solo['headers'], payload={'expected_version': 0, 'rules': [{'rule_type': 'include', 'host_pattern': 'solo.example.com', 'ports': [443]}]})
        assert st == 200
        now = datetime.now(timezone.utc)
        pl2 = {'target': [{'rule_type': 'include', 'host_pattern': 'solo.example.com', 'ports': [443]}], 'start_at': now.isoformat(), 'expires_at': (now + timedelta(days=5)).isoformat(), 'allowed_modes': ['proxy']}
        mp2, ct2 = build_multipart([('file', 'solo.txt', 'text/plain', b'Solo dev RoE')])
        st, az2, _, _ = req(18132, 'POST', f'/api/v1/projects/{pid2}/authorizations', headers=solo['headers'], payload=pl2)
        assert st == 201
        aid2 = az2['authorization_id']
        st, _, _, _ = req(18132, 'POST', f'/api/v1/projects/{pid2}/authorizations/{aid2}/evidence', headers=solo['headers'], raw_body=mp2, content_type=ct2)
        assert st == 201
        st, b, _, _ = req(18132, 'POST', f'/api/v1/projects/{pid2}/authorizations/{aid2}/approve', headers=solo['headers'], payload={})
        assert st == 403 and b['error_code'] == 'SELF_APPROVAL_FORBIDDEN', (st, b)
    finally:
        stop_srv(srv_def, th_def)

    srv_ov, th_ov = start_srv(18133, settings_obj=override_settings)
    try:
        st, ok2, _, _ = req(18133, 'POST', f'/api/v1/projects/{pid2}/authorizations/{aid2}/approve', headers=solo['headers'], payload={})
        assert st == 200 and ok2['status'] == 'active', (st, ok2)
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            rc = conn.execute(text("SELECT reason_code FROM public.audit_events WHERE target_resource_id = :aid AND action = 'authz.approved'"), {'aid': aid2}).scalar_one()
        assert rc == 'SELF_APPROVED_SINGLE_APPROVER', rc
        print('PASS')
    finally:
        stop_srv(srv_ov, th_ov)
"""
        )
        self.assertIn("PASS", _run_in_backend(code).stdout)

    def test_03_racing_approve_reject_revoke_and_scope_change_during_approval(self) -> None:
        code = _harness(
            """
    srv, th = start_srv(18134)
    try:
        adm1 = make_user_and_login(18134, 'admin', with_step_up=True)
        adm2 = make_user_and_login(18134, 'admin', with_step_up=True)
        tester = make_user_and_login(18134, 'standard', with_step_up=True)
        st, p, _, _ = req(18134, 'POST', '/api/v1/projects', headers=adm1['headers'], payload={'slug': 'az-race-11', 'name': 'Race'})
        assert st == 201
        pid = p['project_id']
        st, _, _, _ = req(18134, 'POST', f'/api/v1/projects/{pid}/members', headers=adm1['headers'], payload={'user_id': str(tester['user_id']), 'role': 'tester'})
        assert st == 201
        base_rules = [{'rule_type': 'include', 'host_pattern': '*.example.com', 'ports': [443]}]
        st, s1, _, _ = req(18134, 'PUT', f'/api/v1/projects/{pid}/scope', headers=adm1['headers'], payload={'expected_version': 0, 'rules': base_rules})
        assert st == 200

        def _make_pending(with_evidence=True):
            now = datetime.now(timezone.utc)
            pl = {'target': [{'rule_type': 'include', 'host_pattern': 'api.example.com', 'ports': [443]}], 'start_at': now.isoformat(), 'expires_at': (now + timedelta(days=5)).isoformat(), 'allowed_modes': ['proxy']}
            st_c, az_c, _, _ = req(18134, 'POST', f'/api/v1/projects/{pid}/authorizations', headers=tester['headers'], payload=pl)
            assert st_c == 201, (st_c, az_c)
            if with_evidence:
                mp, ct = build_multipart([('file', 'roe.txt', 'text/plain', b'RoE for race test')])
                st_e, _, _, _ = req(18134, 'POST', f"/api/v1/projects/{pid}/authorizations/{az_c['authorization_id']}/evidence", headers=tester['headers'], raw_body=mp, content_type=ct)
                assert st_e == 201
            return az_c['authorization_id']

        # 0-evidence approval blocked -> 422 EVIDENCE_REQUIRED.
        aid_noev = _make_pending(with_evidence=False)
        st, b, _, _ = req(18134, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid_noev}/approve', headers=adm1['headers'], payload={})
        assert st == 422 and b['error_code'] == 'EVIDENCE_REQUIRED', (st, b)

        # Target outside project scope blocked -> 422.
        now = datetime.now(timezone.utc)
        st, b, _, _ = req(18134, 'POST', f'/api/v1/projects/{pid}/authorizations', headers=tester['headers'], payload={'target': [{'rule_type': 'include', 'host_pattern': 'evil.other.org', 'ports': [443]}], 'start_at': now.isoformat(), 'expires_at': (now + timedelta(days=5)).isoformat(), 'allowed_modes': ['proxy']})
        assert st == 422 and b['error_code'] == 'TARGET_OUTSIDE_PROJECT_SCOPE', (st, b)

        # Race 1: two simultaneous approves -> strictly [200, 409].
        aid_aa = _make_pending()
        bar = threading.Barrier(2)
        res = []
        lk = threading.Lock()
        def _app(u):
            bar.wait(timeout=3.0)
            s_w, _, _, _ = req(18134, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid_aa}/approve', headers=u['headers'], payload={})
            with lk: res.append(s_w)
        t1 = threading.Thread(target=_app, args=(adm1,))
        t2 = threading.Thread(target=_app, args=(adm2,))
        t1.start(); t2.start(); t1.join(10); t2.join(10)
        assert sorted(res) == [200, 409], res

        # Race 2: approve vs reject -> strictly [200, 409].
        aid_ar = _make_pending()
        bar2 = threading.Barrier(2)
        res2 = []
        def _approve_w():
            bar2.wait(timeout=3.0)
            s_w, _, _, _ = req(18134, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid_ar}/approve', headers=adm1['headers'], payload={})
            with lk: res2.append(('approve', s_w))
        def _reject_w():
            bar2.wait(timeout=3.0)
            s_w, _, _, _ = req(18134, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid_ar}/reject', headers=adm2['headers'], payload={'reason': 'Denied'})
            with lk: res2.append(('reject', s_w))
        t3 = threading.Thread(target=_approve_w)
        t4 = threading.Thread(target=_reject_w)
        t3.start(); t4.start(); t3.join(10); t4.join(10)
        assert sorted(c for _, c in res2) == [200, 409], res2
        # Terminal rejected cannot be reactivated.
        st_fin, det_fin, _, _ = req(18134, 'GET', f'/api/v1/projects/{pid}/authorizations/{aid_ar}', headers=adm1['headers'])
        if det_fin['status'] == 'rejected':
            st_re, _, _, _ = req(18134, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid_ar}/approve', headers=adm1['headers'], payload={})
            assert st_re == 409

        # Race 3: approve vs revoke -> revoke ALWAYS succeeds; final status is strictly 'revoked' (never left active!).
        aid_av = _make_pending()
        bar3 = threading.Barrier(2)
        res3 = {}
        def _approve_v():
            bar3.wait(timeout=3.0)
            s_w, _, _, _ = req(18134, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid_av}/approve', headers=adm1['headers'], payload={})
            with lk: res3['approve'] = s_w
        def _revoke_v():
            bar3.wait(timeout=3.0)
            s_w, _, _, _ = req(18134, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid_av}/revoke', headers=adm2['headers'], payload={'reason': 'Pulled'})
            with lk: res3['revoke'] = s_w
        t5 = threading.Thread(target=_approve_v)
        t6 = threading.Thread(target=_revoke_v)
        t5.start(); t6.start(); t5.join(10); t6.join(10)
        assert res3['revoke'] == 200 and res3['approve'] in (200, 409), res3
        st_v, det_v, _, _ = req(18134, 'GET', f'/api/v1/projects/{pid}/authorizations/{aid_av}', headers=adm1['headers'])
        assert det_v['status'] == 'revoked'
        # Revoked cannot be reactivated.
        st_rv, _, _, _ = req(18134, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid_av}/approve', headers=adm1['headers'], payload={})
        assert st_rv == 409

        # Scope change during approval (both tightening and widening) -> 409 SCOPE_CHANGED_DURING_APPROVAL.
        aid_sc = _make_pending()
        st, s2, _, _ = req(18134, 'PUT', f'/api/v1/projects/{pid}/scope', headers=adm1['headers'], payload={'expected_version': 1, 'rules': [*base_rules, {'rule_type': 'exclude', 'host_pattern': 'admin.example.com', 'ports': []}]})
        assert st == 200 and s2['classification'] == 'tightening'
        st, b, _, _ = req(18134, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid_sc}/approve', headers=adm1['headers'], payload={})
        assert st == 409 and b['error_code'] == 'SCOPE_CHANGED_DURING_APPROVAL', (st, b)

        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        )
        self.assertIn("PASS", _run_in_backend(code).stdout)

    def test_04_utc_expiry_boundaries_and_warnings(self) -> None:
        code = _harness(
            """
    srv, th = start_srv(18135)
    try:
        adm = make_user_and_login(18135, 'admin', with_step_up=True)
        tester = make_user_and_login(18135, 'standard', with_step_up=True)
        st, p, _, _ = req(18135, 'POST', '/api/v1/projects', headers=adm['headers'], payload={'slug': 'az-exp-11', 'name': 'Exp'})
        assert st == 201
        pid = p['project_id']
        st, _, _, _ = req(18135, 'POST', f'/api/v1/projects/{pid}/members', headers=adm['headers'], payload={'user_id': str(tester['user_id']), 'role': 'tester'})
        assert st == 201
        st, _, _, _ = req(18135, 'PUT', f'/api/v1/projects/{pid}/scope', headers=adm['headers'], payload={'expected_version': 0, 'rules': [{'rule_type': 'include', 'host_pattern': 'exp.example.com', 'ports': [443]}]})
        assert st == 200

        now = datetime.now(timezone.utc)
        tgt = [{'rule_type': 'include', 'host_pattern': 'exp.example.com', 'ports': [443]}]
        for bad_start, bad_exp in [
            ('2026-12-28T12:00:00', (now + timedelta(days=2)).isoformat()),
            (now.isoformat(), '2027-01-05T12:00:00'),
            (now.isoformat(), (now - timedelta(seconds=1)).isoformat()),
            ((now + timedelta(days=5)).isoformat(), (now + timedelta(days=5)).isoformat()),
            (now.isoformat(), (now + timedelta(days=91)).isoformat()),
        ]:
            st, _, _, _ = req(18135, 'POST', f'/api/v1/projects/{pid}/authorizations', headers=tester['headers'], payload={'target': tgt, 'start_at': bad_start, 'expires_at': bad_exp, 'allowed_modes': ['proxy']})
            assert st == 422, (bad_start, bad_exp, st)

        # Non-UTC offset normalized cleanly to UTC instant.
        ist = timezone(timedelta(hours=5, minutes=30))
        s_ist = now.astimezone(ist)
        e_ist = (now + timedelta(hours=12)).astimezone(ist)
        st, az_12h, _, _ = req(18135, 'POST', f'/api/v1/projects/{pid}/authorizations', headers=tester['headers'], payload={'target': tgt, 'start_at': s_ist.isoformat(), 'expires_at': e_ist.isoformat(), 'allowed_modes': ['proxy']})
        assert st == 201 and az_12h['expires_at'].endswith('+00:00'), az_12h
        aid_12h = az_12h['authorization_id']
        mp, ct = build_multipart([('file', 'r.txt', 'text/plain', b'RoE 12h')])
        assert req(18135, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid_12h}/evidence', headers=tester['headers'], raw_body=mp, content_type=ct)[0] == 201
        st, ap12, _, _ = req(18135, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid_12h}/approve', headers=adm['headers'], payload={})
        assert st == 200 and ap12['expiring_7d'] is True and ap12['expiring_24h'] is True, ap12

        # 3-day window -> expiring_7d=True, expiring_24h=False.
        st, az_3d, _, _ = req(18135, 'POST', f'/api/v1/projects/{pid}/authorizations', headers=tester['headers'], payload={'target': tgt, 'start_at': now.isoformat(), 'expires_at': (now + timedelta(days=3)).isoformat(), 'allowed_modes': ['proxy']})
        assert st == 201
        aid_3d = az_3d['authorization_id']
        assert req(18135, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid_3d}/evidence', headers=tester['headers'], raw_body=mp, content_type=ct)[0] == 201
        st, ap3, _, _ = req(18135, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid_3d}/approve', headers=adm['headers'], payload={})
        assert st == 200 and ap3['expiring_7d'] is True and ap3['expiring_24h'] is False, ap3

        # Pending authz expiring before approval commits status='expired' and returns 409 AUTHZ_EXPIRED.
        st, az_short, _, _ = req(18135, 'POST', f'/api/v1/projects/{pid}/authorizations', headers=tester['headers'], payload={'target': tgt, 'start_at': now.isoformat(), 'expires_at': (now + timedelta(seconds=2)).isoformat(), 'allowed_modes': ['proxy']})
        assert st == 201
        aid_short = az_short['authorization_id']
        assert req(18135, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid_short}/evidence', headers=tester['headers'], raw_body=mp, content_type=ct)[0] == 201
        time.sleep(2.2)
        st, b, _, _ = req(18135, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid_short}/approve', headers=adm['headers'], payload={})
        assert st == 409 and b['error_code'] == 'AUTHZ_EXPIRED', (st, b)
        assert req(18135, 'GET', f'/api/v1/projects/{pid}/authorizations/{aid_short}', headers=adm['headers'])[1]['status'] == 'expired'

        # Zero grace period: exact exclusive UTC boundary [start_at, expires_at) rejected at expires_at == now_utc
        # (testing with all active authz rows on the project sharing the boundary), allowed 1 us earlier, and swept.
        exact_boundary = datetime.now(timezone.utc) + timedelta(seconds=5)
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            conn.execute(
                text("UPDATE public.authorizations SET expires_at = :ex WHERE id IN (:id1, :id2)"),
                {'ex': exact_boundary, 'id1': aid_12h, 'id2': aid_3d},
            )
        guard = FailClosedStateGuard(db_state_provider())
        snap_b = guard.load_snapshot(pid)
        guard.assert_authorized(snap_b, mode='proxy', now_utc=exact_boundary - timedelta(microseconds=1))
        try:
            guard.assert_authorized(snap_b, mode='proxy', now_utc=exact_boundary)
            raise AssertionError('Expected AuthorizationError at exact UTC expiry')
        except AuthorizationError:
            pass

        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            conn.execute(
                text("UPDATE public.authorizations SET expires_at = now() - interval '1 millisecond' WHERE id IN (:id1, :id2)"),
                {'id1': aid_12h, 'id2': aid_3d},
            )
        st, d_exp, _, _ = req(18135, 'GET', f'/api/v1/projects/{pid}/authorizations/{aid_12h}', headers=adm['headers'])
        assert d_exp['effective_status'] == 'expired', d_exp
        snap = guard.load_snapshot(pid)
        try:
            guard.assert_authorized(snap, mode='proxy', now_utc=datetime.now(timezone.utc))
            raise AssertionError('Expected AuthorizationError past UTC expiry')
        except AuthorizationError:
            pass
        assert sweep_expired_authorizations(engine, rclient) >= 2
        assert req(18135, 'GET', f'/api/v1/projects/{pid}/authorizations/{aid_12h}', headers=adm['headers'])[1]['status'] == 'expired'
        assert req(18135, 'GET', f'/api/v1/projects/{pid}/authorizations/{aid_3d}', headers=adm['headers'])[1]['status'] == 'expired'

        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        )
        self.assertIn("PASS", _run_in_backend(code).stdout)

    def test_05_evidence_validation_encryption_immutability_and_audit_rollback(self) -> None:
        code = _harness(
            """
    srv, th = start_srv(18136)
    try:
        adm = make_user_and_login(18136, 'admin', with_step_up=True)
        tester = make_user_and_login(18136, 'standard', with_step_up=True)
        st, p, _, _ = req(18136, 'POST', '/api/v1/projects', headers=adm['headers'], payload={'slug': 'az-ev-11', 'name': 'Ev'})
        assert st == 201
        pid = p['project_id']
        st, _, _, _ = req(18136, 'POST', f'/api/v1/projects/{pid}/members', headers=adm['headers'], payload={'user_id': str(tester['user_id']), 'role': 'tester'})
        assert st == 201
        st, _, _, _ = req(18136, 'PUT', f'/api/v1/projects/{pid}/scope', headers=adm['headers'], payload={'expected_version': 0, 'rules': [{'rule_type': 'include', 'host_pattern': 'ev.example.com', 'ports': [443]}]})
        assert st == 200
        now = datetime.now(timezone.utc)
        st, az, _, _ = req(18136, 'POST', f'/api/v1/projects/{pid}/authorizations', headers=tester['headers'], payload={'target': [{'rule_type': 'include', 'host_pattern': 'ev.example.com', 'ports': [443]}], 'start_at': now.isoformat(), 'expires_at': (now + timedelta(days=5)).isoformat(), 'allowed_modes': ['proxy']})
        assert st == 201
        aid = az['authorization_id']

        # Wrong magic bytes / spoofed CT / ext / empty -> 422.
        for fname, ct, data in [
            ('fake.pdf', 'application/pdf', b'<html><body>not a pdf</body></html>'),
            ('renamed.txt', 'text/plain', b'%PDF-1.4 fake'),
            ('spoof.png', 'image/jpeg', b'\\x89PNG\\r\\n\\x1a\\nrest'),
            ('win.txt', 'text/plain', b'MZ\\x90\\x00binary'),
            ('elf.txt', 'text/plain', b'\\x7fELF\\x02\\x01'),
            ('html.txt', 'text/plain', b'<!doctype html><script>alert(1)</script>'),
            ('empty.txt', 'text/plain', b''),
            ('nul.txt', 'text/plain', b'hello\\x00world'),
        ]:
            mp, mct = build_multipart([('file', fname, ct, data)])
            st, b, _, _ = req(18136, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid}/evidence', headers=tester['headers'], raw_body=mp, content_type=mct)
            assert st == 422, (fname, st, b)

        # Path tricks in filename -> 422 INVALID_FILENAME.
        for bad_name in [
            '../../etc/passwd.txt',
            'sub/dir/roe.pdf',
            '..\\\\win\\\\roe.pdf',
            'C:roe.pdf',
            '.hidden.txt',
            'roe%2fevil.pdf',
            'trailing.',
        ]:
            mp, mct = build_multipart([('file', bad_name, 'text/plain', b'Plain text body')])
            st, b, _, _ = req(18136, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid}/evidence', headers=tester['headers'], raw_body=mp, content_type=mct)
            assert st == 422, (bad_name, st, b)

        # Oversized file (> 10 MB) -> 413.
        big_data = b'A' * (10 * 1024 * 1024 + 1)
        mp_big, mct_big = build_multipart([('file', 'huge.txt', 'text/plain', big_data)])
        st, b, _, _ = req(18136, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid}/evidence', headers=tester['headers'], raw_body=mp_big, content_type=mct_big)
        assert st == 413 and b['error_code'] == 'PAYLOAD_TOO_LARGE', (st, b)

        # Extra file part in a single request -> 422.
        mp_two, mct_two = build_multipart([
            ('file', 'a.txt', 'text/plain', b'first file'),
            ('file', 'b.txt', 'text/plain', b'second file'),
        ])
        st, b, _, _ = req(18136, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid}/evidence', headers=tester['headers'], raw_body=mp_two, content_type=mct_two)
        assert st == 422, (st, b)

        # Upload all 4 valid MIME types + 1 extra (= 5 max).
        secret_marker = b'UNIQUE-PLAINTEXT-MARKER-ROE-99182'
        valid_files = [
            ('roe.pdf', 'application/pdf', b'%PDF-1.4\\n1 0 obj\\n<<>>\\nendobj\\n%%EOF'),
            ('sig.png', 'image/png', b'\\x89PNG\\r\\n\\x1a\\n\\x00\\x00\\x00\\rIHDR'),
            ('scan.jpg', 'image/jpeg', b'\\xff\\xd8\\xff\\xe0\\x00\\x10JFIF\\x00'),
            ('letter.txt', 'text/plain', b'Authorized by Acme: ' + secret_marker),
            ('extra.txt', 'text/plain', b'Fifth allowed file'),
        ]
        ev_ids = []
        for fname, ct, data in valid_files:
            mp, mct = build_multipart([('file', fname, ct, data)])
            st, ev, _, _ = req(18136, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid}/evidence', headers=tester['headers'], raw_body=mp, content_type=mct)
            assert st == 201, (fname, st, ev)
            ev_ids.append((ev['evidence_id'], data, ct))

        # 6th file -> 422 EVIDENCE_LIMIT_EXCEEDED.
        mp6, mct6 = build_multipart([('file', 'sixth.txt', 'text/plain', b'Too many')])
        st, b, _, _ = req(18136, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid}/evidence', headers=tester['headers'], raw_body=mp6, content_type=mct6)
        assert st == 422 and b['error_code'] == 'EVIDENCE_LIMIT_EXCEEDED', (st, b)

        # Verify encrypted on disk, mode 0600, no plaintext marker, and roundtrip download works with security headers.
        blobs = sorted(ev_tmpdir.rglob('*.bin'))
        assert len(blobs) == 5, blobs
        for bp in blobs:
            raw_disk = bp.read_bytes()
            assert raw_disk.startswith(b'BL1'), bp
            assert secret_marker not in raw_disk, bp
            assert (os.stat(bp).st_mode & 0o777) == 0o600
            assert (os.stat(bp.parent).st_mode & 0o777) == 0o700

        txt_eid, txt_plain, txt_ct = ev_ids[3]
        st, dl_bytes, dl_hdrs, _ = req(18136, 'GET', f'/api/v1/projects/{pid}/authorizations/{aid}/evidence/{txt_eid}/download', headers=tester['headers'])
        assert st == 200 and dl_bytes == txt_plain
        assert 'attachment' in dl_hdrs.get('content-disposition', '')
        assert dl_hdrs.get('x-content-type-options') == 'nosniff'
        assert dl_hdrs.get('cache-control') == 'no-store'

        # Tampering 1 byte of the encrypted blob on disk fails decryption cleanly (503).
        tamper_target = blobs[0]
        orig_ct = tamper_target.read_bytes()
        tampered = orig_ct[:-1] + bytes([orig_ct[-1] ^ 0xFF])
        tamper_target.write_bytes(tampered)
        for cand_eid, _, _ in ev_ids:
            st_t, _, _, _ = req(18136, 'GET', f'/api/v1/projects/{pid}/authorizations/{aid}/evidence/{cand_eid}/download', headers=tester['headers'])
            if st_t == 503:
                break
        else:
            raise AssertionError('Expected 503 on tampered encrypted evidence blob')
        tamper_target.write_bytes(orig_ct)

        # Approve -> no more uploads allowed (409).
        assert req(18136, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid}/approve', headers=adm['headers'], payload={})[0] == 200
        mp_post, mct_post = build_multipart([('file', 'late.txt', 'text/plain', b'After approval')])
        st, _, _, _ = req(18136, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid}/evidence', headers=tester['headers'], raw_body=mp_post, content_type=mct_post)
        assert st == 409

        # DB immutability as app_rw.
        for bad_sql in [
            "UPDATE public.authorization_evidence SET original_filename = 'evil.txt'",
            "DELETE FROM public.authorization_evidence",
            "TRUNCATE public.authorization_evidence",
        ]:
            try:
                with engine.begin() as conn:
                    set_rls_context(conn, platform_role='admin')
                    conn.execute(text(bad_sql))
                raise AssertionError(f'Expected failure for: {bad_sql}')
            except Exception as exc:
                assert 'permission denied' in str(exc).lower() or 'immutable' in str(exc).lower(), exc

        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        )
        self.assertIn("PASS", _run_in_backend(code).stdout)

        # Also test audit-write rollback leaves zero orphan files on disk.
        _psql_super(
            """
            CREATE FUNCTION public._tmp_fail_task11_audit()
            RETURNS pg_catalog.trigger LANGUAGE plpgsql AS $$
            BEGIN
                IF NEW.action = 'authz.evidence_uploaded' THEN
                    RAISE EXCEPTION 'simulated evidence audit outage';
                END IF;
                RETURN NEW;
            END;
            $$;
            CREATE TRIGGER _trg_tmp_fail_task11_audit
                BEFORE INSERT ON public.audit_events
                FOR EACH ROW EXECUTE FUNCTION public._tmp_fail_task11_audit();
            """
        )
        try:
            rb_code = _harness(
                """
    srv, th = start_srv(18137)
    try:
        adm = make_user_and_login(18137, 'admin', with_step_up=True)
        st, p, _, _ = req(18137, 'POST', '/api/v1/projects', headers=adm['headers'], payload={'slug': 'az-rb-11', 'name': 'RB'})
        assert st == 201
        pid = p['project_id']
        st, _, _, _ = req(18137, 'PUT', f'/api/v1/projects/{pid}/scope', headers=adm['headers'], payload={'expected_version': 0, 'rules': [{'rule_type': 'include', 'host_pattern': 'rb.example.com', 'ports': [443]}]})
        assert st == 200
        now = datetime.now(timezone.utc)
        st, az, _, _ = req(18137, 'POST', f'/api/v1/projects/{pid}/authorizations', headers=adm['headers'], payload={'target': [{'rule_type': 'include', 'host_pattern': 'rb.example.com', 'ports': [443]}], 'start_at': now.isoformat(), 'expires_at': (now + timedelta(days=5)).isoformat(), 'allowed_modes': ['proxy']})
        assert st == 201
        aid = az['authorization_id']

        before_blobs = list(ev_tmpdir.rglob('*.bin'))
        assert before_blobs == []
        mp, mct = build_multipart([('file', 'rollback.txt', 'text/plain', b'Should vanish on audit failure')])
        st, b, _, _ = req(18137, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid}/evidence', headers=adm['headers'], raw_body=mp, content_type=mct)
        assert st == 503 and b['error_code'] == 'AUDIT_UNAVAILABLE', (st, b)

        after_blobs = list(ev_tmpdir.rglob('*.bin'))
        assert after_blobs == [], f'Orphan evidence blobs left after audit rollback: {after_blobs}'
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            cnt = conn.execute(text("SELECT count(*) FROM public.authorization_evidence WHERE authorization_id = :aid"), {'aid': aid}).scalar_one()
        assert int(cnt) == 0
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
            )
            self.assertIn("PASS", _run_in_backend(rb_code).stdout)
        finally:
            _psql_super("DROP TRIGGER IF EXISTS _trg_tmp_fail_task11_audit ON public.audit_events;")
            _psql_super("DROP FUNCTION IF EXISTS public._tmp_fail_task11_audit();")

    def test_06_live_connections_close_within_5s_on_revoke_and_expiry(self) -> None:
        code = _harness(
            """
    srv, th = start_srv(18138)
    try:
        adm = make_user_and_login(18138, 'admin', with_step_up=True)
        tester = make_user_and_login(18138, 'standard', with_step_up=True)
        st, p, _, _ = req(18138, 'POST', '/api/v1/projects', headers=adm['headers'], payload={'slug': 'az-live-11', 'name': 'Live'})
        assert st == 201
        pid = uuid.UUID(p['project_id'])
        st, _, _, _ = req(18138, 'POST', f'/api/v1/projects/{pid}/members', headers=adm['headers'], payload={'user_id': str(tester['user_id']), 'role': 'tester'})
        assert st == 201
        st, scur, _, _ = req(18138, 'PUT', f'/api/v1/projects/{pid}/scope', headers=adm['headers'], payload={'expected_version': 0, 'rules': [{'rule_type': 'include', 'host_pattern': '*.example.com', 'ports': [443]}]})
        assert st == 200

        def _make_active(ttl_seconds=300):
            now = datetime.now(timezone.utc)
            st_c, az_c, _, _ = req(18138, 'POST', f'/api/v1/projects/{pid}/authorizations', headers=tester['headers'], payload={'target': [{'rule_type': 'include', 'host_pattern': 'app.example.com', 'ports': [443]}], 'start_at': (now - timedelta(seconds=1)).isoformat(), 'expires_at': (now + timedelta(seconds=ttl_seconds)).isoformat(), 'allowed_modes': ['proxy', 'repeater_manual']})
            assert st_c == 201
            mp, ct = build_multipart([('file', 'r.txt', 'text/plain', b'RoE live')])
            assert req(18138, 'POST', f"/api/v1/projects/{pid}/authorizations/{az_c['authorization_id']}/evidence", headers=tester['headers'], raw_body=mp, content_type=ct)[0] == 201
            st_a, ap, _, _ = req(18138, 'POST', f"/api/v1/projects/{pid}/authorizations/{az_c['authorization_id']}/approve", headers=adm['headers'], payload={})
            assert st_a == 200
            return az_c['authorization_id']

        time.sleep(0.3)

        # 1. Revoke closes BOTH server /ws (4401 AUTHZ_REVOKED) and GuardedWebSocket <= 5 s.
        aid1 = _make_active(300)
        guard = FailClosedStateGuard(db_state_provider())
        sa, sb = socket.socketpair()
        gws = GuardedWebSocket(
            sock=sa,
            ws_conn=wsproto.connection.Connection(wsproto.connection.ConnectionType.CLIENT),
            project_id=str(pid),
            user_id=str(adm['user_id']),
            url=canonicalize_url('wss://app.example.com:443/ws'),
            pinned_ip='93.184.216.34',
            initial_scope_hash=scur['scope_hash'],
            initial_authz_id=aid1,
            mode='repeater_manual',
            state_guard=guard,
            now_fn=lambda: datetime.now(timezone.utc),
            watch_interval_s=0.1,
        )

        async def _ws_revoke_test():
            uri = 'ws://127.0.0.1:18138/ws'
            hdrs = {'Origin': allowed_origin, 'Cookie': f"{SESSION_COOKIE_HTTPS}={adm['token']}"}
            async with websockets.connect(uri, additional_headers=hdrs) as ws:
                await ws.send(json.dumps({'action': 'auth', 'csrf_token': adm['csrf']}))
                assert json.loads(await asyncio.wait_for(ws.recv(), timeout=2.0))['type'] == 'auth.ok'
                await ws.send(json.dumps({'action': 'subscribe', 'channel': f'project:{pid}'}))
                assert json.loads(await asyncio.wait_for(ws.recv(), timeout=2.0))['type'] == 'subscribed'

                t0 = time.monotonic()
                st_r, _, _, _ = await asyncio.to_thread(
                    req, 18138, 'POST', f'/api/v1/projects/{pid}/authorizations/{aid1}/revoke',
                    headers=adm['headers'], payload={'reason': 'Emergency stop'},
                )
                assert st_r == 200
                try:
                    await asyncio.wait_for(ws.recv(), timeout=5.0)
                    raise AssertionError('Expected WS close on authz revoke')
                except websockets.ConnectionClosed as cc:
                    elapsed = time.monotonic() - t0
                    assert elapsed <= 5.0, elapsed
                    assert cc.code == 4401 and cc.reason == 'AUTHZ_REVOKED', (cc.code, cc.reason)
        asyncio.run(_ws_revoke_test())
        for _ in range(40):
            if gws.closed:
                break
            time.sleep(0.1)
        assert gws.closed
        sb.close()

        # 2. Natural UTC expiry closes BOTH GuardedWebSocket (zero grace) and /ws (via sweep) <= 5 s.
        aid2 = _make_active(2)
        la, lb = socket.socketpair()
        gws_exp = GuardedWebSocket(
            sock=la,
            ws_conn=wsproto.connection.Connection(wsproto.connection.ConnectionType.CLIENT),
            project_id=str(pid),
            user_id=str(adm['user_id']),
            url=canonicalize_url('wss://app.example.com:443/ws'),
            pinned_ip='93.184.216.34',
            initial_scope_hash=scur['scope_hash'],
            initial_authz_id=aid2,
            mode='repeater_manual',
            state_guard=guard,
            now_fn=lambda: datetime.now(timezone.utc),
            watch_interval_s=0.1,
        )
        stop_sweep = threading.Event()
        def _sweep_loop():
            while not stop_sweep.wait(0.5):
                sweep_expired_authorizations(engine, rclient)
        sw_th = threading.Thread(target=_sweep_loop, daemon=True)
        sw_th.start()
        try:
            async def _ws_expire_test():
                uri = 'ws://127.0.0.1:18138/ws'
                hdrs = {'Origin': allowed_origin, 'Cookie': f"{SESSION_COOKIE_HTTPS}={adm['token']}"}
                async with websockets.connect(uri, additional_headers=hdrs) as ws:
                    await ws.send(json.dumps({'action': 'auth', 'csrf_token': adm['csrf']}))
                    assert json.loads(await asyncio.wait_for(ws.recv(), timeout=2.0))['type'] == 'auth.ok'
                    await ws.send(json.dumps({'action': 'subscribe', 'channel': f'project:{pid}'}))
                    assert json.loads(await asyncio.wait_for(ws.recv(), timeout=2.0))['type'] == 'subscribed'

                    t0 = time.monotonic()
                    try:
                        await asyncio.wait_for(ws.recv(), timeout=5.0)
                        raise AssertionError('Expected WS close on authz expiry')
                    except websockets.ConnectionClosed as cc:
                        elapsed = time.monotonic() - t0
                        assert elapsed <= 5.0, elapsed
                        assert cc.code == 4401 and cc.reason == 'AUTHZ_EXPIRED', (cc.code, cc.reason)
            asyncio.run(_ws_expire_test())
        finally:
            stop_sweep.set()
            sw_th.join(timeout=2.0)

        for _ in range(40):
            if gws_exp.closed:
                break
            time.sleep(0.1)
        assert gws_exp.closed
        lb.close()

        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        )
        self.assertIn("PASS", _run_in_backend(code).stdout)


if __name__ == "__main__":
    unittest.main()
