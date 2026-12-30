"""Named integration tests for Phase 2 Task 7: Intercept service, queue API, egress_guard re-check & fail-closed rules.

Runs on isolated temporary PostgreSQL database `breachlab_p2t7_test` + ephemeral in-process uvicorn server.
Never modifies or deletes any row in the primary `breachlab` database.
"""

from __future__ import annotations

import base64
import concurrent.futures
import http.client
import io
import json
import logging
import subprocess
import textwrap
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TEST_DB = "breachlab_p2t7_test"


def _run(
    cmd: list[str], *, check: bool = True, input_text: str | None = None, timeout: float = 120.0
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=str(ROOT), input=input_text, capture_output=True, text=True, check=False, timeout=timeout)
    if check and proc.returncode != 0:
        raise AssertionError(f"Command failed (rc={proc.returncode}): {cmd[:8]}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
    return proc


def _psql_super(sql: str, *, db: str = TEST_DB, check: bool = True) -> subprocess.CompletedProcess[str]:
    return _run(
        [
            "docker", "compose", "exec", "-T", "postgres", "sh", "-c",
            f"PGPASSWORD=\"$(cat /run/secrets/pg_superuser_password)\" psql -v ON_ERROR_STOP=1 -U postgres -d {db} -At -F '|'",
        ],
        input_text=sql,
        check=check,
    )


_HARNESS_PREAMBLE = r"""
import base64, concurrent.futures, http.client, io, json, logging, threading, time, uuid
from datetime import timedelta
import redis
import uvicorn
from sqlalchemy import text
from egress_guard import ScopeRule, compute_scope_hash

from app.config import Settings
from app.crypto.envelope import CryptoError
from app.db.rls import set_rls_context
from app.db.session import DatabaseConfig, build_engine
from app.main import create_app
from app.schemas.errors import AppError
from app.services.internal_control import enqueue_intercept_item, get_intercept_item_decision
from app.services.intercept import (
    INTERCEPT_ENVELOPE_CONTENT_TYPE,
    get_intercept_settings,
    update_intercept_settings,
)
from app.services.kill_switch import set_global_kill_switch, set_project_kill_switch
from app.services.proxy_credentials import authenticate_proxy_credential, mint_proxy_credential
from app.services.sessions import ActiveSession, create_session, utc_now
from app.workers.intercept_expiry import sweep_expired_intercept_items

def mk_env_req(host='app.example', port=443, scheme='https', method='POST', path='/api/pay?api_key=icQsSec77', body=b'{"password":"icBodySec99"}', hdrs=None):
    h = hdrs if hdrs is not None else [['Host', host], ['Authorization', 'Bearer icHdrSec88'], ['Content-Type', 'application/json']]
    return {
        'v': 1, 'kind': 'http_request', 'method': method, 'scheme': scheme,
        'host': host, 'port': port, 'path': path, 'headers': h,
        'body_b64': base64.b64encode(body).decode() if body else '', 'truncated': False,
    }

def mk_env_resp(status=200, reason='OK', body=b'{"token":"icRespSec55"}', hdrs=None):
    h = hdrs if hdrs is not None else [['Content-Type', 'application/json'], ['Set-Cookie', 'session=icRespCookie44']]
    return {
        'v': 1, 'kind': 'http_response', 'status_code': status, 'reason': reason,
        'headers': h, 'body_b64': base64.b64encode(body).decode() if body else '', 'truncated': False,
    }

def mk_env_ws(kind='ws_client_to_server', opcode='text', data=b'{"secret":"icWsSec66"}'):
    return {
        'v': 1, 'kind': kind, 'opcode': opcode,
        'payload_b64': base64.b64encode(data).decode() if data else '',
    }

class _Resp:
    def __init__(self, status_code, headers, raw):
        self.status_code = status_code
        self.headers = {k.lower(): v for k, v in headers}
        self.text = raw.decode('utf-8', errors='replace')
    def json(self):
        return json.loads(self.text) if self.text else {}

class _Client:
    def __init__(self, port):
        self._port = port
    def _call(self, method, path, headers=None, json_body=None):
        c = http.client.HTTPConnection('127.0.0.1', self._port, timeout=10.0)
        h = dict(headers or {})
        body = None
        if json_body is not None:
            body = json.dumps(json_body).encode('utf-8')
            h['Content-Type'] = 'application/json'
        c.request(method, path, body=body, headers=h)
        r = c.getresponse(); raw = r.read(); hdrs = r.getheaders(); c.close()
        return _Resp(r.status, hdrs, raw)
    def get(self, path, headers=None): return self._call('GET', path, headers=headers)
    def put(self, path, headers=None, json=None): return self._call('PUT', path, headers=headers, json_body=json)
    def post(self, path, headers=None, json=None): return self._call('POST', path, headers=headers, json_body=json)

def setup_fixture(port=18107):
    s = Settings.load()
    engine = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, s.postgres_db, s.postgres_user, s.postgres_password))
    r = redis.Redis(host=s.redis_host, port=s.redis_port, username=s.redis_username, password=s.redis_password, decode_responses=True)
    now = utc_now()
    tag = uuid.uuid4().hex[:8]
    with engine.begin() as conn:
        set_rls_context(conn, platform_role='admin')
        def mk_user(prefix, role='standard'):
            uid = uuid.uuid4()
            conn.execute(text("INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES (:id, :em, 'h', :pr, 'active')"),
                         {'id': str(uid), 'em': f'{prefix}-{tag}@test.local', 'pr': role})
            return uid
        u_adm = mk_user('adm', 'admin')
        u_own = mk_user('own')
        u_tst = mk_user('tst')
        u_vw  = mk_user('vw')
        u_aud = mk_user('aud', 'auditor')
        u_out = mk_user('out')
        pid_a, pid_b, pid_arch, pid_del = uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        for pid, slug, st in (
            (pid_a, f't7a-{tag}', 'active'),
            (pid_b, f't7b-{tag}', 'active'),
            (pid_arch, f't7r-{tag}', 'archived'),
            (pid_del, f't7d-{tag}', 'soft_deleted'),
        ):
            conn.execute(text("INSERT INTO public.projects (id, slug, name, status, scope_hash, created_by) VALUES (:id, :sl, :sl, :st, :sh, :cb)"),
                         {'id': str(pid), 'sl': slug, 'st': st, 'sh': '0'*64, 'cb': str(u_adm)})
        for pid, uid, role in (
            (pid_a, u_own, 'project_owner'),
            (pid_a, u_tst, 'tester'),
            (pid_a, u_vw, 'viewer'),
            (pid_b, u_out, 'project_owner'),
            (pid_arch, u_own, 'project_owner'),
        ):
            conn.execute(text("INSERT INTO public.project_members (project_id, user_id, role) VALUES (:p, :u, :r)"), {'p': str(pid), 'u': str(uid), 'r': role})
        for pid, hosts in ((pid_a, ('app.example', 'api2.example')), (pid_b, ('b.example',)), (pid_arch, ('arch.example',))):
            for h in hosts:
                for sch in ('https', 'wss'):
                    conn.execute(text("INSERT INTO public.scope_rules (id, project_id, rule_type, scheme, host_pattern, is_wildcard, ports, path_prefix, created_by) VALUES (:id, :p, 'include', :sch, :h, false, ARRAY[443], '/', :cb)"),
                                 {'id': str(uuid.uuid4()), 'p': str(pid), 'sch': sch, 'h': h, 'cb': str(u_adm)})
        conn.execute(text("INSERT INTO public.passthrough_rules (id, project_id, host_pattern, is_wildcard, ports, justification, created_by) VALUES (:id, :p, 'pt.example', false, ARRAY[443], 't7', :cb)"),
                     {'id': str(uuid.uuid4()), 'p': str(pid_a), 'cb': str(u_adm)})
        authz_ids = {}
        scope_hashes = {}
        for pid in (pid_a, pid_b, pid_arch):
            srows = conn.execute(text("SELECT id, rule_type, scheme, host_pattern, ports, path_prefix FROM public.scope_rules WHERE project_id = :p"), {'p': str(pid)}).all()
            srules = [ScopeRule(str(x.id), x.rule_type, x.host_pattern, x.scheme, tuple(x.ports), x.path_prefix) for x in srows]
            sh = compute_scope_hash(srules, ())
            scope_hashes[pid] = sh
            conn.execute(text("UPDATE public.projects SET target_scope_version = 1, scope_hash = :sh WHERE id = :p"), {'sh': sh, 'p': str(pid)})
            aid = uuid.uuid4()
            conn.execute(text("INSERT INTO public.authorizations (id, project_id, target_canonical, approved_scope_version, approved_scope_hash, effective_scope_version, effective_scope_hash, requester_id, requester_role, approver_id, approver_email, approver_role, start_at, expires_at, allowed_modes, status) VALUES (:id, :p, '{}'::jsonb, 1, :sh, 1, :sh, :rq, 'tester', :ap, 'a@t.local', 'admin', :st, :ex, ARRAY['proxy'], 'active')"),
                         {'id': str(aid), 'p': str(pid), 'sh': sh, 'rq': str(u_tst), 'ap': str(u_adm), 'st': now - timedelta(minutes=5), 'ex': now + timedelta(days=1)})
            authz_ids[pid] = aid
            conn.execute(text("INSERT INTO public.kill_switch_state (scope_key, stopped) VALUES (:sk, false) ON CONFLICT (scope_key) DO UPDATE SET stopped = false"), {'sk': f'project:{pid}'})
            r.set(f'proj:{pid}:kill_switch', '0')
        conn.execute(text("INSERT INTO public.kill_switch_state (scope_key, stopped) VALUES ('global', false) ON CONFLICT (scope_key) DO UPDATE SET stopped = false"))
        r.set('global:kill_switch', '0')

        sess_map = {}
        for name, uid, pr in (('adm', u_adm, 'admin'), ('own', u_own, 'standard'), ('tst', u_tst, 'standard'), ('vw', u_vw, 'standard'), ('aud', u_aud, 'auditor'), ('out', u_out, 'standard')):
            ss = create_session(conn, r, user_id=uid, platform_role=pr, state='active', salt=s.session_hash_salt, mfa_verified_at=now, step_up_at=now, now=now)
            sess_map[name] = (ss, ActiveSession(ss.session_id, ss.token_hash, uid, ss.csrf_token_hash, 'active', pr, now, now, ss.expires_at, now, now))

    cred_a = mint_proxy_credential(engine, r, actor=sess_map['tst'][1], project_id=pid_a, salt=s.session_hash_salt)
    cred_b = mint_proxy_credential(engine, r, actor=sess_map['out'][1], project_id=pid_b, salt=s.session_hash_salt)
    with engine.begin() as conn:
        vcred_a = authenticate_proxy_credential(conn, r, secret=cred_a['secret'], salt=s.session_hash_salt)
        vcred_b = authenticate_proxy_credential(conn, r, secret=cred_b['secret'], salt=s.session_hash_salt)

    def enq(vcred, kind, env, host='app.example', port=443, scheme=None, raw_url=None, aid=None, sh=None):
        sch = scheme or ('wss' if kind.startswith('ws_') else 'https')
        ru = raw_url or (f'{sch}://{host}:{port}/ws?api_key=icQsSec77' if kind.startswith('ws_') else f'{sch}://{host}:{port}/api/pay?api_key=icQsSec77')
        return enqueue_intercept_item(
            engine, r, s, cred=vcred, item_kind=kind,
            method=env.get('method') if kind == 'http_request' else None,
            target_host=host, target_port=port, scheme=sch, raw_url=ru,
            scope_hash_at_capture=sh or scope_hashes[vcred.project_id], authz_id=aid or authz_ids[vcred.project_id],
            lab_override=False, content_type=INTERCEPT_ENVELOPE_CONTENT_TYPE, content_encoding=None,
            payload_b64=base64.b64encode(json.dumps(env).encode()).decode(),
        )

    def hdrs(who, csrf=False):
        ss = sess_map[who][0]
        h = {'Origin': s.allowed_origins[0], 'Cookie': f'__Host-bl_session={ss.session_token}'}
        if csrf:
            h['X-CSRF-Token'] = ss.csrf_token
        return h

    log_buf = io.StringIO()
    log_handler = logging.StreamHandler(log_buf)
    root_log = logging.getLogger()
    root_log.addHandler(log_handler)
    app = create_app(s)
    uv_cfg = uvicorn.Config(app, host='127.0.0.1', port=port, log_level='info')
    uv_srv = uvicorn.Server(uv_cfg)
    uv_thr = threading.Thread(target=uv_srv.run, daemon=True)
    uv_thr.start()
    for _ in range(50):
        if uv_srv.started:
            break
        time.sleep(0.1)
    assert uv_srv.started, 'uvicorn failed to start'
    def close():
        uv_srv.should_exit = True
        uv_thr.join(timeout=5.0)
        root_log.removeHandler(log_handler)
    return dict(
        s=s, engine=engine, r=r, u_adm=u_adm, pid_a=pid_a, pid_b=pid_b, pid_arch=pid_arch, pid_del=pid_del,
        authz_ids=authz_ids, sess_map=sess_map, cred_a=cred_a, cred_b=cred_b, vcred_a=vcred_a, vcred_b=vcred_b,
        enq=enq, hdrs=hdrs, client=_Client(port), log_buf=log_buf, close=close,
    )
"""


class Task7InterceptIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _psql_super(f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{TEST_DB}' AND pid <> pg_backend_pid();", db="postgres")
        _psql_super(f"DROP DATABASE IF EXISTS {TEST_DB};", db="postgres")
        _psql_super(f"CREATE DATABASE {TEST_DB} OWNER migrator;", db="postgres")
        _psql_super(
            "GRANT USAGE, CREATE ON SCHEMA public TO migrator, audit_chain_owner; GRANT USAGE ON SCHEMA public TO app_rw, audit_append;",
            db=TEST_DB,
        )
        _run(["docker", "compose", "--profile", "migrate", "run", "--rm", "--no-deps", "-e", f"POSTGRES_DB={TEST_DB}", "migrator", "alembic", "upgrade", "head"])

    @classmethod
    def tearDownClass(cls) -> None:
        _psql_super(f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{TEST_DB}' AND pid <> pg_backend_pid();", db="postgres", check=False)
        _psql_super(f"DROP DATABASE IF EXISTS {TEST_DB};", db="postgres", check=False)

    def _run_in_backend(self, body: str) -> None:
        code = _HARNESS_PREAMBLE + "\n" + textwrap.dedent(body)
        res = _run(
            ["docker", "compose", "exec", "-T", "-e", f"POSTGRES_DB={TEST_DB}", "backend", "python", "-c", code],
            timeout=120.0,
        )
        self.assertIn("TEST_OK", res.stdout)

    def test_01_rbac_all_roles_and_unauth_req_resp_ws(self) -> None:
        self._run_in_backend(
            """
            f = setup_fixture(18111)
            try:
                c, h, pid_a = f['client'], f['hdrs'], f['pid_a']
                items = [
                    ('http_request', f['enq'](f['vcred_a'], 'http_request', mk_env_req())['item_id']),
                    ('http_response', f['enq'](f['vcred_a'], 'http_response', mk_env_resp())['item_id']),
                    ('ws_client_to_server', f['enq'](f['vcred_a'], 'ws_client_to_server', mk_env_ws())['item_id']),
                ]
                assert c.get(f'/api/v1/projects/{pid_a}/intercept/settings').status_code == 401
                assert c.put(f'/api/v1/projects/{pid_a}/intercept/settings', json={'intercept_http_requests': True, 'intercept_http_responses': False, 'intercept_ws_messages': False}).status_code == 401
                for denied in ('vw', 'aud'):
                    assert c.get(f'/api/v1/projects/{pid_a}/intercept/settings', headers=h(denied)).status_code == 403
                    assert c.put(f'/api/v1/projects/{pid_a}/intercept/settings', headers=h(denied, True), json={'intercept_http_requests': True, 'intercept_http_responses': False, 'intercept_ws_messages': False}).status_code == 403
                    assert c.get(f'/api/v1/projects/{pid_a}/intercept/items', headers=h(denied)).status_code == 403
                    assert c.post(f'/api/v1/projects/{pid_a}/intercept/drop-all', headers=h(denied, True)).status_code == 403
                    for _k, iid in items:
                        assert c.get(f'/api/v1/projects/{pid_a}/intercept/items/{iid}', headers=h(denied)).status_code == 403
                        assert c.post(f'/api/v1/projects/{pid_a}/intercept/items/{iid}/forward', headers=h(denied, True), json={}).status_code == 403
                        assert c.post(f'/api/v1/projects/{pid_a}/intercept/items/{iid}/drop', headers=h(denied, True)).status_code == 403
                for ok_role in ('adm', 'own', 'tst'):
                    assert c.get(f'/api/v1/projects/{pid_a}/intercept/settings', headers=h(ok_role)).status_code == 200
                    li = c.get(f'/api/v1/projects/{pid_a}/intercept/items', headers=h(ok_role))
                    assert li.status_code == 200 and len(li.json()['items']) == 3
                    for _k, iid in items:
                        d = c.get(f'/api/v1/projects/{pid_a}/intercept/items/{iid}', headers=h(ok_role))
                        assert d.status_code == 200 and d.headers.get('cache-control') == 'no-store' and d.headers.get('x-content-type-options') == 'nosniff'
                # Allowed forward/drop per role across req, resp, ws
                assert c.post(f'/api/v1/projects/{pid_a}/intercept/items/{items[0][1]}/forward', headers=h('adm', True), json={}).status_code == 200
                assert c.post(f'/api/v1/projects/{pid_a}/intercept/items/{items[1][1]}/forward', headers=h('own', True), json={}).status_code == 200
                assert c.post(f'/api/v1/projects/{pid_a}/intercept/items/{items[2][1]}/drop', headers=h('tst', True)).status_code == 200
                print('TEST_OK')
            finally:
                f['close']()
            """
        )

    def test_02_cross_project_404_soft_deleted_404_archived_409_req_resp_ws(self) -> None:
        self._run_in_backend(
            """
            f = setup_fixture(18112)
            try:
                c, h, pid_a, pid_b, pid_arch, pid_del = f['client'], f['hdrs'], f['pid_a'], f['pid_b'], f['pid_arch'], f['pid_del']
                b_items = [
                    f['enq'](f['vcred_b'], 'http_request', mk_env_req(host='b.example'), host='b.example')['item_id'],
                    f['enq'](f['vcred_b'], 'http_response', mk_env_resp(), host='b.example')['item_id'],
                    f['enq'](f['vcred_b'], 'ws_client_to_server', mk_env_ws(), host='b.example')['item_id'],
                ]
                for iid_b in b_items:
                    assert c.get(f'/api/v1/projects/{pid_a}/intercept/items/{iid_b}', headers=h('own')).status_code == 404
                    assert c.post(f'/api/v1/projects/{pid_a}/intercept/items/{iid_b}/forward', headers=h('own', True), json={}).status_code == 404
                    assert c.post(f'/api/v1/projects/{pid_a}/intercept/items/{iid_b}/drop', headers=h('own', True)).status_code == 404
                assert c.get(f'/api/v1/projects/{pid_b}/intercept/settings', headers=h('tst')).status_code == 404
                assert c.get(f'/api/v1/projects/{pid_del}/intercept/settings', headers=h('adm')).status_code == 404
                assert c.put(f'/api/v1/projects/{pid_arch}/intercept/settings', headers=h('own', True), json={'intercept_http_requests': True, 'intercept_http_responses': False, 'intercept_ws_messages': False}).status_code == 409
                print('TEST_OK')
            finally:
                f['close']()
            """
        )

    def test_03_out_of_scope_edit_blocked_http_request(self) -> None:
        self._run_in_backend(
            """
            f = setup_fixture(18113)
            try:
                c, h, pid_a = f['client'], f['hdrs'], f['pid_a']
                iid = f['enq'](f['vcred_a'], 'http_request', mk_env_req())['item_id']
                for bad_host in ('evil.example', 'app.example.evil.example', 'sub.app.example'):
                    r = c.post(f'/api/v1/projects/{pid_a}/intercept/items/{iid}/forward', headers=h('tst', True),
                               json={'payload': mk_env_req(host=bad_host, hdrs=[['Host', bad_host]])})
                    assert r.status_code == 403, (bad_host, r.status_code, r.text)
                assert c.get(f'/api/v1/projects/{pid_a}/intercept/items/{iid}', headers=h('tst')).json()['status'] == 'held'
                ok = c.post(f'/api/v1/projects/{pid_a}/intercept/items/{iid}/forward', headers=h('tst', True),
                            json={'payload': mk_env_req(host='api2.example', hdrs=[['Host', 'api2.example']])})
                assert ok.status_code == 200 and ok.json()['was_modified'] is True and ok.json()['target_host'] == 'api2.example'
                print('TEST_OK')
            finally:
                f['close']()
            """
        )

    def test_04_blocked_address_and_header_integrity_edits_http_request(self) -> None:
        self._run_in_backend(
            """
            f = setup_fixture(18114)
            try:
                c, h, pid_a = f['client'], f['hdrs'], f['pid_a']
                iid = f['enq'](f['vcred_a'], 'http_request', mk_env_req())['item_id']
                bad_edits = [
                    mk_env_req(host='metadata.google.internal', hdrs=[['Host', 'metadata.google.internal']]),
                    mk_env_req(host='169.254.169.254', hdrs=[['Host', '169.254.169.254']]),
                    mk_env_req(host='127.0.0.1', hdrs=[['Host', '127.0.0.1']]),
                    mk_env_req(host='172.30.12.10', hdrs=[['Host', '172.30.12.10']]),
                    mk_env_req(host='pt.example', hdrs=[['Host', 'pt.example']]),
                    mk_env_req(hdrs=[['Host', 'app.example'], ['X-Evil\\r\\nInject', '1']]),
                    mk_env_req(hdrs=[['Host', 'app.example'], ['Transfer-Encoding', 'chunked'], ['Content-Length', '2']]),
                    mk_env_req(hdrs=[['Host', 'app.example'], ['Content-Length', '999']], body=b'hi'),
                ]
                for be in bad_edits:
                    r = c.post(f'/api/v1/projects/{pid_a}/intercept/items/{iid}/forward', headers=h('tst', True), json={'payload': be})
                    assert r.status_code in (400, 403, 422), (be, r.status_code, r.text)
                assert c.get(f'/api/v1/projects/{pid_a}/intercept/items/{iid}', headers=h('tst')).json()['status'] == 'held'
                print('TEST_OK')
            finally:
                f['close']()
            """
        )

    def test_05_response_edit_validation_and_valid_forward(self) -> None:
        self._run_in_backend(
            """
            f = setup_fixture(18115)
            try:
                c, h, pid_a = f['client'], f['hdrs'], f['pid_a']
                iid = f['enq'](f['vcred_a'], 'http_response', mk_env_resp())['item_id']
                assert c.post(f'/api/v1/projects/{pid_a}/intercept/items/{iid}/forward', headers=h('tst', True),
                              json={'payload': mk_env_resp(hdrs=[['Transfer-Encoding', 'chunked']])}).status_code == 400
                assert c.post(f'/api/v1/projects/{pid_a}/intercept/items/{iid}/forward', headers=h('tst', True),
                              json={'payload': mk_env_resp(reason='OK\\r\\nX-Bad: 1')}).status_code == 400
                assert c.post(f'/api/v1/projects/{pid_a}/intercept/items/{iid}/forward', headers=h('tst', True),
                              json={'payload': mk_env_resp(status=999)}).status_code == 422
                ok = c.post(f'/api/v1/projects/{pid_a}/intercept/items/{iid}/forward', headers=h('tst', True),
                            json={'payload': mk_env_resp(status=201, body=b'{"token":"icRespEdited"}')})
                assert ok.status_code == 200 and ok.json()['was_modified'] is True
                print('TEST_OK')
            finally:
                f['close']()
            """
        )

    def test_06_ws_edit_validation_and_valid_forward(self) -> None:
        self._run_in_backend(
            """
            f = setup_fixture(18116)
            try:
                c, h, pid_a = f['client'], f['hdrs'], f['pid_a']
                iid = f['enq'](f['vcred_a'], 'ws_client_to_server', mk_env_ws())['item_id']
                assert c.post(f'/api/v1/projects/{pid_a}/intercept/items/{iid}/forward', headers=h('tst', True),
                              json={'payload': {'v': 1, 'kind': 'ws_client_to_server', 'opcode': 'text', 'payload_b64': base64.b64encode(b'\\xff\\xfe').decode()}}).status_code == 422
                assert c.post(f'/api/v1/projects/{pid_a}/intercept/items/{iid}/forward', headers=h('tst', True),
                              json={'payload': {'v': 1, 'kind': 'ws_client_to_server', 'opcode': 'binary', 'payload_b64': base64.b64encode(b'x' * (1024*1024 + 1)).decode()}}).status_code == 413
                assert c.post(f'/api/v1/projects/{pid_a}/intercept/items/{iid}/forward', headers=h('tst', True),
                              json={'payload': {'v': 1, 'kind': 'http_request'}}).status_code == 422
                ok = c.post(f'/api/v1/projects/{pid_a}/intercept/items/{iid}/forward', headers=h('tst', True),
                            json={'payload': mk_env_ws(data=b'{"secret":"icWsEdited"}')})
                assert ok.status_code == 200 and ok.json()['was_modified'] is True
                print('TEST_OK')
            finally:
                f['close']()
            """
        )

    def test_07_timeout_drops_fail_closed_req_resp_and_ws(self) -> None:
        self._run_in_backend(
            """
            f = setup_fixture(18117)
            try:
                engine, r, s, vcred_a = f['engine'], f['r'], f['s'], f['vcred_a']
                items = [
                    f['enq'](vcred_a, 'http_request', mk_env_req())['item_id'],
                    f['enq'](vcred_a, 'http_response', mk_env_resp())['item_id'],
                    f['enq'](vcred_a, 'ws_client_to_server', mk_env_ws())['item_id'],
                ]
                with engine.begin() as conn:
                    set_rls_context(conn, platform_role='admin')
                    for iid in items:
                        conn.execute(text("UPDATE public.intercept_items SET created_at = :old, expires_at = :past WHERE id = CAST(:id AS pg_catalog.uuid)"),
                                     {'old': utc_now() - timedelta(seconds=60), 'past': utc_now() - timedelta(seconds=5), 'id': iid})
                assert sweep_expired_intercept_items(engine, r) >= 3
                for iid in items:
                    dec = get_intercept_item_decision(engine, r, s, cred=vcred_a, item_id=uuid.UUID(iid))
                    assert dec['decision'] == 'drop' and dec['status'] == 'expired_dropped', (iid, dec)
                print('TEST_OK')
            finally:
                f['close']()
            """
        )

    def test_08_full_queue_drops_fail_closed_req_resp_and_ws(self) -> None:
        self._run_in_backend(
            """
            f = setup_fixture(18118)
            try:
                c, h, pid_a, vcred_a = f['client'], f['hdrs'], f['pid_a'], f['vcred_a']
                assert c.put(f'/api/v1/projects/{pid_a}/intercept/settings', headers=h('own', True),
                             json={'intercept_http_requests': True, 'intercept_http_responses': True, 'intercept_ws_messages': True,
                                   'queue_soft_cap': 2, 'queue_hard_cap': 2, 'hold_timeout_seconds': 30}).status_code == 200
                for kind, env in (('http_request', mk_env_req()), ('http_response', mk_env_resp()), ('ws_client_to_server', mk_env_ws())):
                    q1 = f['enq'](vcred_a, kind, env)
                    q2 = f['enq'](vcred_a, kind, env)
                    try:
                        f['enq'](vcred_a, kind, env)
                        raise AssertionError(f'Expected 503 INTERCEPT_QUEUE_FULL for {kind}')
                    except AppError as exc:
                        assert exc.status_code == 503 and exc.error_code == 'INTERCEPT_QUEUE_FULL', (kind, exc)
                    assert c.post(f'/api/v1/projects/{pid_a}/intercept/drop-all', headers=h('own', True)).status_code == 200
                print('TEST_OK')
            finally:
                f['close']()
            """
        )

    def test_09_forward_drop_race_executes_once_req_resp_and_ws(self) -> None:
        self._run_in_backend(
            """
            f = setup_fixture(18119)
            try:
                c, h, pid_a, vcred_a = f['client'], f['hdrs'], f['pid_a'], f['vcred_a']
                for kind, env in (('http_request', mk_env_req()), ('http_response', mk_env_resp()), ('ws_client_to_server', mk_env_ws())):
                    iid = f['enq'](vcred_a, kind, env)['item_id']
                    barrier = threading.Barrier(2)
                    def _fwd():
                        barrier.wait(5.0)
                        return c.post(f'/api/v1/projects/{pid_a}/intercept/items/{iid}/forward', headers=h('own', True), json={}).status_code
                    def _drp():
                        barrier.wait(5.0)
                        return c.post(f'/api/v1/projects/{pid_a}/intercept/items/{iid}/drop', headers=h('tst', True)).status_code
                    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
                        f1 = ex.submit(_fwd)
                        f2 = ex.submit(_drp)
                        codes = sorted([f1.result(), f2.result()])
                    assert codes == [200, 409], (kind, codes)
                print('TEST_OK')
            finally:
                f['close']()
            """
        )

    def test_10_explicit_single_drop_sets_purge_deadlines_req_resp_and_ws(self) -> None:
        self._run_in_backend(
            """
            f = setup_fixture(18120)
            try:
                c, h, pid_a, engine, vcred_a = f['client'], f['hdrs'], f['pid_a'], f['engine'], f['vcred_a']
                for kind, env in (('http_request', mk_env_req()), ('http_response', mk_env_resp()), ('ws_server_to_client', mk_env_ws('ws_server_to_client'))):
                    iid = f['enq'](vcred_a, kind, env)['item_id']
                    r_drp = c.post(f'/api/v1/projects/{pid_a}/intercept/items/{iid}/drop', headers=h('tst', True))
                    assert r_drp.status_code == 200 and r_drp.json()['status'] == 'dropped'
                    with engine.begin() as conn:
                        set_rls_context(conn, platform_role='admin')
                        row = conn.execute(text("SELECT body_purge_after, metadata_purge_after FROM public.intercept_items WHERE id = CAST(:id AS pg_catalog.uuid)"), {'id': iid}).one()
                        assert row.body_purge_after is not None and row.metadata_purge_after is not None
                print('TEST_OK')
            finally:
                f['close']()
            """
        )

    def test_11_authz_and_proxy_cred_revoke_while_held_req_resp_and_ws(self) -> None:
        self._run_in_backend(
            """
            f = setup_fixture(18121)
            try:
                engine, r, s, pid_a, vcred_a = f['engine'], f['r'], f['s'], f['pid_a'], f['vcred_a']
                aid = f['authz_ids'][pid_a]
                # A. Authz revocation drops held req, resp, and ws.
                items = [
                    f['enq'](vcred_a, 'http_request', mk_env_req())['item_id'],
                    f['enq'](vcred_a, 'http_response', mk_env_resp())['item_id'],
                    f['enq'](vcred_a, 'ws_client_to_server', mk_env_ws())['item_id'],
                ]
                with engine.begin() as conn:
                    set_rls_context(conn, platform_role='admin')
                    conn.execute(text("UPDATE public.authorizations SET status = 'revoked' WHERE id = :id"), {'id': str(aid)})
                for iid in items:
                    dec = get_intercept_item_decision(engine, r, s, cred=vcred_a, item_id=uuid.UUID(iid))
                    assert dec['decision'] == 'drop', (iid, dec)
                # B. Proxy credential revocation rejects polling immediately with 401.
                with engine.begin() as conn:
                    set_rls_context(conn, platform_role='admin')
                    conn.execute(text("UPDATE public.authorizations SET status = 'active' WHERE id = :id"), {'id': str(aid)})
                    conn.execute(text("UPDATE public.proxy_credentials SET revoked_at = :now WHERE id = :cid"), {'now': utc_now(), 'cid': str(vcred_a.credential_id)})
                    try:
                        authenticate_proxy_credential(conn, r, secret=f['cred_a']['secret'], salt=s.session_hash_salt)
                        raise AssertionError('Expected 401 for revoked proxy credential')
                    except AppError as exc:
                        assert exc.status_code == 401, exc
                print('TEST_OK')
            finally:
                f['close']()
            """
        )

    def test_12_scope_change_while_held_drops_req_resp_and_ws(self) -> None:
        self._run_in_backend(
            """
            f = setup_fixture(18122)
            try:
                engine, r, s, pid_a, u_adm, vcred_a = f['engine'], f['r'], f['s'], f['pid_a'], f['u_adm'], f['vcred_a']
                items = [
                    f['enq'](vcred_a, 'http_request', mk_env_req())['item_id'],
                    f['enq'](vcred_a, 'http_response', mk_env_resp())['item_id'],
                    f['enq'](vcred_a, 'ws_client_to_server', mk_env_ws())['item_id'],
                ]
                with engine.begin() as conn:
                    set_rls_context(conn, platform_role='admin')
                    conn.execute(text("INSERT INTO public.scope_rules (id, project_id, rule_type, scheme, host_pattern, is_wildcard, ports, path_prefix, created_by) VALUES (:id, :p, 'exclude', 'https', 'app.example', false, ARRAY[443], '/', :cb)"),
                                 {'id': str(uuid.uuid4()), 'p': str(pid_a), 'cb': str(u_adm)})
                    conn.execute(text("INSERT INTO public.scope_rules (id, project_id, rule_type, scheme, host_pattern, is_wildcard, ports, path_prefix, created_by) VALUES (:id, :p, 'exclude', 'wss', 'app.example', false, ARRAY[443], '/', :cb)"),
                                 {'id': str(uuid.uuid4()), 'p': str(pid_a), 'cb': str(u_adm)})
                for iid in items:
                    dec = get_intercept_item_decision(engine, r, s, cred=vcred_a, item_id=uuid.UUID(iid))
                    assert dec['decision'] == 'drop', (iid, dec)
                print('TEST_OK')
            finally:
                f['close']()
            """
        )

    def test_13_stop_all_project_and_global_drops_held_req_resp_and_ws(self) -> None:
        self._run_in_backend(
            """
            f = setup_fixture(18123)
            try:
                engine, r, s, pid_a, pid_b, vcred_a, vcred_b = f['engine'], f['r'], f['s'], f['pid_a'], f['pid_b'], f['vcred_a'], f['vcred_b']
                p_items = [
                    f['enq'](vcred_a, 'http_request', mk_env_req())['item_id'],
                    f['enq'](vcred_a, 'http_response', mk_env_resp())['item_id'],
                    f['enq'](vcred_a, 'ws_client_to_server', mk_env_ws())['item_id'],
                ]
                set_project_kill_switch(engine, r, actor=f['sess_map']['tst'][1], project_id=pid_a, stopped=True, reason='t7-pks')
                for iid in p_items:
                    dec = get_intercept_item_decision(engine, r, s, cred=vcred_a, item_id=uuid.UUID(iid))
                    assert dec['decision'] == 'drop' and dec['status'] == 'kill_switch_dropped', dec
                set_project_kill_switch(engine, r, actor=f['sess_map']['own'][1], project_id=pid_a, stopped=False, reason='t7-presume')

                g_items = [
                    f['enq'](vcred_b, 'http_request', mk_env_req(host='b.example'), host='b.example')['item_id'],
                    f['enq'](vcred_b, 'http_response', mk_env_resp(), host='b.example')['item_id'],
                    f['enq'](vcred_b, 'ws_server_to_client', mk_env_ws('ws_server_to_client'), host='b.example')['item_id'],
                ]
                set_global_kill_switch(engine, r, actor=f['sess_map']['adm'][1], stopped=True, reason='t7-gks')
                for iid in g_items:
                    dec = get_intercept_item_decision(engine, r, s, cred=vcred_b, item_id=uuid.UUID(iid))
                    assert dec['decision'] == 'drop' and dec['status'] == 'kill_switch_dropped', dec
                set_global_kill_switch(engine, r, actor=f['sess_map']['adm'][1], stopped=False, reason='t7-gresume')
                print('TEST_OK')
            finally:
                f['close']()
            """
        )

    def test_14_intercept_off_drains_valid_and_drops_invalid_req_resp_and_ws(self) -> None:
        self._run_in_backend(
            """
            f = setup_fixture(18124)
            try:
                c, h, pid_a, engine, r, s, vcred_a = f['client'], f['hdrs'], f['pid_a'], f['engine'], f['r'], f['s'], f['vcred_a']
                assert c.put(f'/api/v1/projects/{pid_a}/intercept/settings', headers=h('own', True),
                             json={'intercept_http_requests': True, 'intercept_http_responses': True, 'intercept_ws_messages': True,
                                   'queue_soft_cap': 20, 'queue_hard_cap': 50, 'hold_timeout_seconds': 30}).status_code == 200
                valid_ids = [
                    f['enq'](vcred_a, 'http_request', mk_env_req())['item_id'],
                    f['enq'](vcred_a, 'http_response', mk_env_resp())['item_id'],
                    f['enq'](vcred_a, 'ws_client_to_server', mk_env_ws())['item_id'],
                ]
                bad_req = f['enq'](vcred_a, 'http_request', mk_env_req(host='evil.example', hdrs=[['Host', 'evil.example']]), host='evil.example')['item_id']
                bad_resp = f['enq'](vcred_a, 'http_response', mk_env_resp(), host='evil.example')['item_id']
                bad_ws = f['enq'](vcred_a, 'ws_client_to_server', mk_env_ws(), host='evil.example')['item_id']
                res = c.put(f'/api/v1/projects/{pid_a}/intercept/settings', headers=h('own', True),
                            json={'intercept_http_requests': False, 'intercept_http_responses': False, 'intercept_ws_messages': False,
                                  'queue_soft_cap': 20, 'queue_hard_cap': 50, 'hold_timeout_seconds': 30})
                assert res.status_code == 200
                dj = res.json()
                assert dj['drained_forwarded'] == 3 and dj['drained_dropped'] == 3, dj
                for iid in valid_ids:
                    assert get_intercept_item_decision(engine, r, s, cred=vcred_a, item_id=uuid.UUID(iid))['decision'] == 'forward'
                for iid in (bad_req, bad_resp, bad_ws):
                    assert get_intercept_item_decision(engine, r, s, cred=vcred_a, item_id=uuid.UUID(iid))['decision'] == 'drop'
                print('TEST_OK')
            finally:
                f['close']()
            """
        )

    def test_15_encryption_at_rest_and_aad_tamper_req_resp_and_ws(self) -> None:
        self._run_in_backend(
            """
            f = setup_fixture(18125)
            try:
                engine, r, s, vcred_a = f['engine'], f['r'], f['s'], f['vcred_a']
                cases = [
                    ('http_request', mk_env_req(), (b'icQsSec77', b'icHdrSec88', b'icBodySec99')),
                    ('http_response', mk_env_resp(), (b'icRespSec55', b'icRespCookie44')),
                    ('ws_client_to_server', mk_env_ws(), (b'icWsSec66',)),
                ]
                for kind, env, secret_bytes in cases:
                    iid = f['enq'](vcred_a, kind, env)['item_id']
                    with engine.begin() as conn:
                        set_rls_context(conn, platform_role='admin')
                        row = conn.execute(text("SELECT encrypted_payload, url_redacted, redacted_preview FROM public.intercept_items WHERE id = CAST(:id AS pg_catalog.uuid)"), {'id': iid}).one()
                        ct = bytearray(bytes(row.encrypted_payload))
                        for sb in secret_bytes:
                            assert sb not in ct, f'Plaintext secret stored for {kind}'
                            assert sb.decode() not in row.url_redacted
                            assert sb.decode() not in (row.redacted_preview or '')
                        # Flip 1 ciphertext byte -> decrypt fails closed (dropped!)
                        ct[-1] ^= 0x01
                        conn.execute(text("UPDATE public.intercept_items SET encrypted_payload = :ct WHERE id = CAST(:id AS pg_catalog.uuid)"), {'ct': bytes(ct), 'id': iid})
                    dec = get_intercept_item_decision(engine, r, s, cred=vcred_a, item_id=uuid.UUID(iid))
                    assert dec['decision'] == 'drop', (kind, dec)
                print('TEST_OK')
            finally:
                f['close']()
            """
        )

    def test_16_redaction_in_queue_preview_audit_and_backend_logs_req_resp_and_ws(self) -> None:
        self._run_in_backend(
            """
            f = setup_fixture(18126)
            try:
                c, h, pid_a, engine = f['client'], f['hdrs'], f['pid_a'], f['engine']
                req_id = f['enq'](f['vcred_a'], 'http_request', mk_env_req())['item_id']
                resp_id = f['enq'](f['vcred_a'], 'http_response', mk_env_resp())['item_id']
                ws_id = f['enq'](f['vcred_a'], 'ws_client_to_server', mk_env_ws())['item_id']
                li = c.get(f'/api/v1/projects/{pid_a}/intercept/items', headers=h('tst'))
                assert li.status_code == 200
                list_txt = json.dumps(li.json())
                # Forward edited items carrying distinct secrets to verify edit redaction too.
                c.post(f'/api/v1/projects/{pid_a}/intercept/items/{req_id}/forward', headers=h('tst', True),
                       json={'payload': mk_env_req(path='/v2?token=editReqQs11', body=b'{"password":"editReqBody22"}')})
                c.post(f'/api/v1/projects/{pid_a}/intercept/items/{resp_id}/forward', headers=h('tst', True),
                       json={'payload': mk_env_resp(body=b'{"token":"editRespBody33"}')})
                c.post(f'/api/v1/projects/{pid_a}/intercept/items/{ws_id}/forward', headers=h('tst', True),
                       json={'payload': mk_env_ws(data=b'{"secret":"editWsBody44"}')})
                with engine.begin() as conn:
                    set_rls_context(conn, platform_role='admin')
                    aud_txt = '\\n'.join(f'{a.action} {a.metadata}' for a in conn.execute(text("SELECT action, metadata::text FROM public.audit_events")).all())
                log_txt = f['log_buf'].getvalue()
                for sec in ('icQsSec77', 'icHdrSec88', 'icBodySec99', 'icRespSec55', 'icRespCookie44', 'icWsSec66',
                            'editReqQs11', 'editReqBody22', 'editRespBody33', 'editWsBody44'):
                    assert sec not in list_txt, f'Secret leaked in queue list: {sec}'
                    assert sec not in aud_txt, f'Secret leaked in audit metadata: {sec}'
                    assert sec not in log_txt, f'Secret leaked in backend logs: {sec}'
                print('TEST_OK')
            finally:
                f['close']()
            """
        )

    def test_17_audit_failure_rolls_back_intercept_settings(self) -> None:
        _psql_super(
            "CREATE OR REPLACE FUNCTION public._t7_fail_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'boom'; END $$;"
            "DROP TRIGGER IF EXISTS trg_t7_fail_audit ON public.audit_events;"
            "CREATE TRIGGER trg_t7_fail_audit BEFORE INSERT ON public.audit_events FOR EACH ROW EXECUTE FUNCTION public._t7_fail_audit();"
        )
        try:
            self._run_in_backend(
                """
                s = Settings.load()
                engine = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, s.postgres_db, s.postgres_user, s.postgres_password))
                r = redis.Redis(host=s.redis_host, port=s.redis_port, username=s.redis_username, password=s.redis_password, decode_responses=True)
                now = utc_now()
                with engine.begin() as conn:
                    set_rls_context(conn, platform_role='admin')
                    uid = uuid.uuid4(); pid = uuid.uuid4()
                    conn.execute(text("INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES (:u, 't7-rb@test.local', 'h', 'admin', 'active')"), {'u': str(uid)})
                    conn.execute(text("INSERT INTO public.projects (id, slug, name, status, scope_hash, created_by) VALUES (:p, 't7-rb-proj', 'RB', 'active', :sh, :u)"), {'p': str(pid), 'sh': '0'*64, 'u': str(uid)})
                act = ActiveSession(uuid.uuid4(), 'h', uid, 'c', 'active', 'admin', now, now, now, now, now)
                try:
                    update_intercept_settings(engine, r, settings=s, actor=act, project_id=pid,
                        intercept_http_requests=True, intercept_http_responses=False, intercept_ws_messages=False)
                    raise AssertionError('Expected 503 AUDIT_UNAVAILABLE')
                except AppError as exc:
                    assert exc.status_code == 503 and exc.error_code == 'AUDIT_UNAVAILABLE', exc
                assert get_intercept_settings(engine, actor=act, project_id=pid)['intercept_http_requests'] is False
                print('TEST_OK')
                """
            )
        finally:
            _psql_super("DROP TRIGGER IF EXISTS trg_t7_fail_audit ON public.audit_events; DROP FUNCTION IF EXISTS public._t7_fail_audit();", check=False)


if __name__ == "__main__":
    unittest.main()
