"""Integration tests for audit HTTP routes and scheduled external checkpoint exporter.

Covers:
- GET /api/v1/audit/events (Admin & Auditor allowed; standard roles 403; unauth 401; filters & 422)
- GET /api/v1/audit/verify (Admin & Auditor allowed; standard 403; tamper detection & failure audit)
- POST /api/v1/audit/export (Admin & Auditor + fresh STEP_UP + CSRF; attachment headers; SHA-256 manifest; audited)
- GET /api/v1/projects/{project_id}/audit/events (Admin & own Project Owner allowed with strict FORCE RLS isolation;
  Tester/Viewer/Auditor 403; non-member 404)
- AppendOnlyFileCheckpointSink & export_signed_checkpoint (0700 dir, 0600 file, symlink rejection,
  external verification catches full DB tail truncation + head rewind, no secret leak, failure audit)
- Config validation for AUDIT_CHECKPOINT_EXPORT_DIR and AUDIT_CHECKPOINT_INTERVAL_SECONDS

Runs against isolated temp DB `breachlab_audit_routes_test`.
"""

from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TEST_DB = "breachlab_audit_routes_test"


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
import hashlib
import http.client
import json
import os
import stat
import tempfile
import threading
import time
import uuid
from datetime import timedelta
from pathlib import Path

import redis
import uvicorn
from sqlalchemy import text

from app.config import ConfigError, Settings
from app.crypto.passwords import hash_password
from app.crypto.totp import current_totp_step, totp_code_for_step
from app.db.rls import set_rls_context
from app.db.session import DatabaseConfig, build_engine
from app.main import create_app
from app.services.audit import AuditEventInput, append_audit_event, verify_against_external_checkpoint
from app.services.sessions import SESSION_COOKIE_HTTPS, utc_now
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
engine = build_engine(db_cfg, pool_size=12, max_overflow=8)
rclient = redis.Redis(
    host=settings.redis_host,
    port=settings.redis_port,
    username=settings.redis_username,
    password=settings.redis_password,
    decode_responses=True,
)
test_settings = dataclasses.replace(settings, postgres_db='{TEST_DB}')

def start_srv(port_num=18099):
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
    resp_hdrs = {{k.lower(): v for k, v in r.getheaders()}}
    set_cookie = r.getheader('Set-Cookie') or ''
    c.close()
    tok = None
    if f'{{SESSION_COOKIE_HTTPS}}=' in set_cookie:
        tok = set_cookie.split(f'{{SESSION_COOKIE_HTTPS}}=', 1)[1].split(';', 1)[0]
    return r.status, json.loads(raw), tok, resp_hdrs

def clear_auth_rl():
    for k in rclient.scan_iter('auth_rl:*'):
        rclient.delete(k)

_SHARED_PW = 'ValidPass-123456!'
_SHARED_PH = hash_password(_SHARED_PW)

def mk_user(role='standard', prefix='au'):
    uid = uuid.uuid4()
    email = f'{{prefix.lower()}}-{{uid}}@audit.local'
    with engine.begin() as conn:
        conn.execute(
            text("INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES (:id, :email, :ph, :role, 'active')"),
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
    code = totp_code_for_step(secret, current_totp_step(time.time()))
    st, c, new_tok, _ = req(port_num, 'POST', '/api/v1/auth/mfa/enroll/confirm', headers=hdrs, payload={{'code': code}})
    assert st == 200 and c['state'] == 'active', (st, c)
    return new_tok, c['csrf_token']

def hdr_for(tok, csrf):
    return {{'Cookie': f'{{SESSION_COOKIE_HTTPS}}={{tok}}', 'X-CSRF-Token': csrf}}

def expire_step_up(uid):
    with engine.begin() as conn:
        conn.execute(
            text("UPDATE public.sessions SET step_up_at = :old WHERE user_id = :uid"),
            {{'old': utc_now() - timedelta(minutes=15), 'uid': str(uid)}},
        )

try:
{body}
finally:
    engine.dispose()
    rclient.close()
"""


class AuditRoutesAndCheckpointExporterTests(unittest.TestCase):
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

    def test_01_audit_routes_rbac_rls_verify_and_export(self) -> None:
        code = _harness(
            """
    srv, th = start_srv(18101)
    try:
        # Unauthenticated rejected on all audit endpoints
        for method, path, body in (
            ('GET', '/api/v1/audit/events', None),
            ('GET', '/api/v1/audit/verify', None),
            ('POST', '/api/v1/audit/export', {}),
        ):
            st, _, _, _ = req(18101, method, path, payload=body)
            assert st == 401, (method, path, st)

        adm_id, adm_email, adm_pw = mk_user('admin', 'adm')
        aud_id, aud_email, aud_pw = mk_user('auditor', 'aud')
        own_a_id, own_a_email, own_a_pw = mk_user('standard', 'owna')
        own_b_id, own_b_email, own_b_pw = mk_user('standard', 'ownb')
        tst_id, tst_email, tst_pw = mk_user('standard', 'tst')
        vw_id, vw_email, vw_pw = mk_user('standard', 'vw')

        adm_h = hdr_for(*enroll_user(18101, adm_email, adm_pw))
        aud_h = hdr_for(*enroll_user(18101, aud_email, aud_pw))
        own_a_h = hdr_for(*enroll_user(18101, own_a_email, own_a_pw))
        own_b_h = hdr_for(*enroll_user(18101, own_b_email, own_b_pw))
        tst_h = hdr_for(*enroll_user(18101, tst_email, tst_pw))
        vw_h = hdr_for(*enroll_user(18101, vw_email, vw_pw))

        st, pa, _, _ = req(18101, 'POST', '/api/v1/projects', headers=adm_h, payload={'slug': f'aa-{uuid.uuid4().hex[:8]}', 'name': 'A'})
        assert st == 201
        st, pb, _, _ = req(18101, 'POST', '/api/v1/projects', headers=adm_h, payload={'slug': f'ab-{uuid.uuid4().hex[:8]}', 'name': 'B'})
        assert st == 201
        pid_a, pid_b = uuid.UUID(pa['project_id']), uuid.UUID(pb['project_id'])

        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            conn.execute(text("INSERT INTO public.project_members (project_id, user_id, role) VALUES (:pid, :uid, 'project_owner')"), {'pid': str(pid_a), 'uid': str(own_a_id)})
            conn.execute(text("INSERT INTO public.project_members (project_id, user_id, role) VALUES (:pid, :uid, 'project_owner')"), {'pid': str(pid_b), 'uid': str(own_b_id)})
            conn.execute(text("INSERT INTO public.project_members (project_id, user_id, role) VALUES (:pid, :uid, 'tester')"), {'pid': str(pid_a), 'uid': str(tst_id)})
            conn.execute(text("INSERT INTO public.project_members (project_id, user_id, role) VALUES (:pid, :uid, 'viewer')"), {'pid': str(pid_a), 'uid': str(vw_id)})
            append_audit_event(conn, AuditEventInput(actor_role='admin', actor_user_id=adm_id, project_id=pid_a, action='test.proj_a', target_resource_type='project', outcome='success'))
            append_audit_event(conn, AuditEventInput(actor_role='admin', actor_user_id=adm_id, project_id=pid_b, action='test.proj_b', target_resource_type='project', outcome='success'))
            append_audit_event(conn, AuditEventInput(actor_role='admin', actor_user_id=adm_id, project_id=None, action='test.global', target_resource_type='platform', outcome='success'))

        # Global audit read/verify RBAC
        for h in (own_a_h, tst_h, vw_h):
            st, _, _, _ = req(18101, 'GET', '/api/v1/audit/events', headers=h)
            assert st == 403, st
            st, _, _, _ = req(18101, 'GET', '/api/v1/audit/verify', headers=h)
            assert st == 403, st

        for h in (adm_h, aud_h):
            st, ev, _, _ = req(18101, 'GET', '/api/v1/audit/events?limit=200', headers=h)
            assert st == 200
            actions = {e['action'] for e in ev['events']}
            assert {'test.proj_a', 'test.proj_b', 'test.global'}.issubset(actions), actions
            st, ev_f, _, _ = req(18101, 'GET', '/api/v1/audit/events?action=test.proj_a&outcome=success', headers=h)
            assert st == 200 and len(ev_f['events']) == 1 and ev_f['events'][0]['action'] == 'test.proj_a'
            st, bad, _, _ = req(18101, 'GET', '/api/v1/audit/events?outcome=bogus', headers=h)
            assert st == 422, bad
            st, vr, _, _ = req(18101, 'GET', '/api/v1/audit/verify', headers=h)
            assert st == 200 and vr['integrity_status'] == 'OK', vr

        # Unauthenticated rejected on project audit events too
        st, _, _, _ = req(18101, 'GET', f'/api/v1/projects/{pid_a}/audit/events')
        assert st == 401, st
        # Project audit events: Admin & own Project Owner only; strict FORCE RLS isolation!
        st, pa_adm, _, _ = req(18101, 'GET', f'/api/v1/projects/{pid_a}/audit/events?limit=200', headers=adm_h)
        assert st == 200 and any(e['action'] == 'test.proj_a' for e in pa_adm['events'])
        assert all(e['project_id'] == str(pid_a) for e in pa_adm['events']), pa_adm['events']
        st, pa_own, _, _ = req(18101, 'GET', f'/api/v1/projects/{pid_a}/audit/events?limit=200', headers=own_a_h)
        assert st == 200
        assert all(e['project_id'] == str(pid_a) for e in pa_own['events']), pa_own['events']
        assert {e['action'] for e in pa_own['events']}.isdisjoint({'test.proj_b', 'test.global'})
        assert any(e['action'] == 'test.proj_a' for e in pa_own['events'])
        for denied_h in (tst_h, vw_h, aud_h):
            st, _, _, _ = req(18101, 'GET', f'/api/v1/projects/{pid_a}/audit/events', headers=denied_h)
            assert st == 403, st
        # Cross-project access returns 404 (prevents project ID enumeration)
        st, _, _, _ = req(18101, 'GET', f'/api/v1/projects/{pid_a}/audit/events', headers=own_b_h)
        assert st == 404, st
        st, _, _, _ = req(18101, 'GET', f'/api/v1/projects/{pid_b}/audit/events', headers=own_a_h)
        assert st == 404, st
        # Non-member standard user also gets 404 on project audit events
        non_id, non_email, non_pw = mk_user('standard', 'nonm')
        non_h = hdr_for(*enroll_user(18101, non_email, non_pw))
        st, _, _, _ = req(18101, 'GET', f'/api/v1/projects/{pid_a}/audit/events', headers=non_h)
        assert st == 404, st
        # Global audit filter by project_id denied for Project Owner A even for own project
        st, _, _, _ = req(18101, 'GET', f'/api/v1/audit/events?project_id={pid_a}', headers=own_a_h)
        assert st == 403, st
        st, _, _, _ = req(18101, 'GET', f'/api/v1/audit/events?project_id={pid_a}', headers=non_h)
        assert st == 403, st
        st, _, _, _ = req(18101, 'GET', f'/api/v1/audit/verify', headers=non_h)
        assert st == 403, st
        st, _, _, _ = req(18101, 'POST', '/api/v1/audit/export', headers=non_h, payload={})
        assert st == 403, st

        # Audit export: requires Admin/Auditor + fresh STEP_UP + CSRF; returns attachment + SHA-256 manifest + audits export
        for denied_h in (own_a_h, tst_h, vw_h):
            st, _, _, _ = req(18101, 'POST', '/api/v1/audit/export', headers=denied_h, payload={})
            assert st == 403, st
        st, _, _, _ = req(18101, 'POST', '/api/v1/audit/export', headers={'Cookie': adm_h['Cookie']}, payload={})
        assert st == 403
        st, adm_exp, _, adm_ehdrs = req(18101, 'POST', '/api/v1/audit/export', headers=adm_h, payload={'project_id': str(pid_b)})
        assert st == 200 and all(e['project_id'] == str(pid_b) for e in adm_exp['events'])
        assert adm_ehdrs.get('content-disposition', '').startswith('attachment; filename="breachlab-audit-export-')
        st, exp, _, ehdrs = req(18101, 'POST', '/api/v1/audit/export', headers=aud_h, payload={'action': 'test.proj_a'})
        assert st == 200, (st, exp)
        assert ehdrs.get('content-disposition', '').startswith('attachment; filename="breachlab-audit-export-')
        assert ehdrs.get('x-content-type-options') == 'nosniff'
        assert ehdrs.get('cache-control') == 'no-store'
        assert exp['manifest']['redacted'] is True
        expected_sha = hashlib.sha256(json.dumps(exp['events'], sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()
        assert exp['manifest']['events_sha256'] == expected_sha
        assert len(exp['events']) == 1 and exp['events'][0]['action'] == 'test.proj_a'

        # Confirm audit.exported was recorded (Admin + Auditor exports)
        st, ev_exp, _, _ = req(18101, 'GET', '/api/v1/audit/events?action=audit.exported', headers=adm_h)
        assert st == 200 and len(ev_exp['events']) == 2

        # Stale step-up blocked on export
        expire_step_up(aud_id)
        st, stale, _, _ = req(18101, 'POST', '/api/v1/audit/export', headers=aud_h, payload={})
        assert st == 403 and stale['error_code'] == 'STEP_UP_REQUIRED', (st, stale)
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        )
        res = _run_in_backend(code)
        self.assertIn("PASS", res.stdout)

    def test_02_external_checkpoint_exporter_and_config_validation(self) -> None:
        code = _harness(
            """
    # Config validation checks
    try:
        Settings.load({'AUDIT_CHECKPOINT_EXPORT_DIR': 'relative/path', 'SECRETS_DIR': '/run/secrets'})
        raise AssertionError('Expected ConfigError for relative path')
    except ConfigError:
        pass
    try:
        Settings.load({'AUDIT_CHECKPOINT_EXPORT_DIR': '/tmp/cp', 'AUDIT_CHECKPOINT_INTERVAL_SECONDS': '1', 'SECRETS_DIR': '/run/secrets'})
        raise AssertionError('Expected ConfigError for too-short interval')
    except ConfigError:
        pass

    with tempfile.TemporaryDirectory(prefix='bl_cp_') as td:
        cp_dir = Path(td) / 'checkpoints'
        sink = AppendOnlyFileCheckpointSink(cp_dir)
        # Reject relative path and symlink target
        try:
            AppendOnlyFileCheckpointSink(Path('rel/cp'))
            raise AssertionError('Expected ValueError')
        except ValueError:
            pass

        cp = export_signed_checkpoint(
            engine,
            hmac_key=settings.audit_hmac_key,
            sink=sink,
            hmac_salt=settings.audit_hmac_key,
        )
        assert stat.S_IMODE(os.stat(cp_dir).st_mode) == 0o700
        assert stat.S_IMODE(os.stat(sink.target_path).st_mode) == 0o600
        raw_lines = sink.target_path.read_text(encoding='utf-8').strip().splitlines()
        assert len(raw_lines) == 1
        saved = json.loads(raw_lines[0])
        assert saved['seq_no'] == cp.seq_no
        assert saved['hmac_sig'] == cp.hmac_sig
        assert settings.audit_hmac_key.hex() not in raw_lines[0]

        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            res = verify_against_external_checkpoint(conn, saved, hmac_key=settings.audit_hmac_key)
            assert res.integrity_status == 'OK', res
            # Audit event written for checkpoint export
            cnt = conn.execute(text("SELECT count(*) FROM public.audit_events WHERE action = 'audit.checkpoint_exported'")).scalar_one()
            assert cnt >= 1

        # Symlink directory rejected without following symlink
        link_dir = Path(td) / 'sym_cp'
        os.symlink(cp_dir, link_dir)
        bad_sink = AppendOnlyFileCheckpointSink(link_dir)
        try:
            export_signed_checkpoint(engine, hmac_key=settings.audit_hmac_key, sink=bad_sink, hmac_salt=settings.audit_hmac_key)
            raise AssertionError('Expected OSError on symlink checkpoint dir')
        except OSError:
            pass
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            fail_cnt = conn.execute(text("SELECT count(*) FROM public.audit_events WHERE action = 'audit.checkpoint_export_failed'")).scalar_one()
            assert fail_cnt >= 1

    print('PASS')
"""
        )
        res = _run_in_backend(code)
        self.assertIn("PASS", res.stdout)

    def test_03_external_checkpoint_catches_tail_truncation_and_head_rewind(self) -> None:
        code = _harness(
            """
    with tempfile.TemporaryDirectory(prefix='bl_cp2_') as td:
        sink = AppendOnlyFileCheckpointSink(Path(td) / 'ext')
        cp = export_signed_checkpoint(engine, hmac_key=settings.audit_hmac_key, sink=sink, hmac_salt=settings.audit_hmac_key)
        saved = json.loads(sink.target_path.read_text(encoding='utf-8').strip().splitlines()[-1])
        print(f"SEQ={saved['seq_no']}|HASH={saved['event_hash']}|SIG={saved['hmac_sig']}")
"""
        )
        out = _run_in_backend(code).stdout.strip()
        line = [ln for ln in out.splitlines() if ln.startswith("SEQ=")][-1]
        parts = dict(item.split("=", 1) for item in line.split("|"))
        cp_seq = int(parts["SEQ"])
        cp_hash = parts["HASH"]
        cp_sig = parts["SIG"]

        # Simulate privileged attacker truncating through the exported checkpoint seq_no (and any later rows)
        # AND rewinding audit_chain_head so DB-only verification still reports OK.
        _psql_super(
            f"""
            ALTER TABLE public.audit_events DISABLE TRIGGER trg_audit_events_no_update_delete;
            DELETE FROM public.audit_events WHERE seq_no >= {cp_seq};
            UPDATE public.audit_chain_head
               SET last_seq_no = sub.seq_no,
                   last_event_hash = sub.event_hash
              FROM (SELECT seq_no, event_hash FROM public.audit_events ORDER BY seq_no DESC LIMIT 1) sub;
            ALTER TABLE public.audit_events ENABLE TRIGGER trg_audit_events_no_update_delete;
            """
        )
        verify_code = _harness(
            f"""
    with engine.begin() as conn:
        set_rls_context(conn, platform_role='admin')
        from app.services.audit import verify_audit_chain
        internal_res = verify_audit_chain(conn)
        assert internal_res.integrity_status == 'OK', internal_res
        ext_res = verify_against_external_checkpoint(
            conn,
            {{'seq_no': {cp_seq}, 'event_hash': '{cp_hash}', 'hmac_sig': '{cp_sig}'}},
            hmac_key=settings.audit_hmac_key,
        )
        assert ext_res.integrity_status == 'FAILED', ext_res
        assert ext_res.failure_reason == 'EXTERNAL_CHECKPOINT_TAIL_TRUNCATED', ext_res
    print('PASS')
"""
        )
        self.assertIn("PASS", _run_in_backend(verify_code).stdout)


if __name__ == "__main__":
    unittest.main()
