"""Integration tests for Phase 2 Task 9: searchable history, reveal, deletion, legal hold, capacity & retention.

Runs strictly against an isolated temporary database (`breachlab_p2t9_test`) and temporary
HISTORY_STORAGE_DIR inside the backend container. Never modifies or deletes primary `breachlab` data.
"""

from __future__ import annotations

import os
import subprocess
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TEST_DB = "breachlab_p2t9_test"


def _run(cmd: list[str], *, check: bool = True, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(cmd, cwd=ROOT, check=check, capture_output=True, env=env)


def _psql_super(sql: str, *, db: str = TEST_DB, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    return _run(
        [
            "docker",
            "compose",
            "exec",
            "-T",
            "postgres",
            "sh",
            "-lc",
            f'PGPASSWORD="$(cat /run/secrets/pg_superuser_password)" psql -h 127.0.0.1 -v ON_ERROR_STOP=1 -U postgres -d {db} -Atc "$1"',
            "sh",
            sql,
        ],
        check=check,
    )


def _run_in_backend(py_code: str, *, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    env_script = f"""
import os, sys
from pathlib import Path
os.environ['POSTGRES_DB'] = '{TEST_DB}'
sys.path.insert(0, '/app')
{py_code}
"""
    proc = subprocess.run(
        ["docker", "compose", "exec", "-T", "backend", "python", "-c", env_script],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"Backend test script failed (rc={proc.returncode}):\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


_HARNESS_PREAMBLE = textwrap.dedent(
    """
    import base64
    import hashlib
    import http.client
    import json
    import shutil
    import socket
    import tempfile
    import threading
    import time
    import uuid
    from dataclasses import replace
    from datetime import datetime, timedelta, timezone
    from unittest import mock

    import redis
    import uvicorn
    from sqlalchemy import text

    from app.config import Settings
    from app.db.rls import set_rls_context
    from app.db.session import DatabaseConfig, build_engine
    from app.main import create_app
    from app.services.audit import AuditEventInput, AuditWriteError, append_audit_event
    from app.services.internal_control import (
        persist_proxy_history,
        persist_proxy_history_begin_batch,
        persist_proxy_history_complete_batch,
        persist_proxy_ws_message,
        persist_proxy_ws_messages_batch,
    )
    from app.services.projects import add_project_member, archive_project, create_project, set_legal_hold, soft_delete_project
    from app.services.proxy_credentials import authenticate_proxy_credential, mint_proxy_credential
    from app.services.sessions import WS_REVOCATION_CHANNEL, cookie_name, create_session, utc_now, validate_session
    from app.workers.history_retention import run_history_retention_purge

    def make_settings(hist_dir: Path, evid_dir: Path) -> Settings:
        base = Settings.load()
        return replace(
            base,
            postgres_db='breachlab_p2t9_test',
            history_storage_dir=hist_dir,
            evidence_storage_dir=evid_dir,
        )

    def make_engine(s: Settings):
        return build_engine(
            DatabaseConfig(
                host=s.postgres_host, port=s.postgres_port, dbname=s.postgres_db,
                user=s.postgres_user, password=s.postgres_password,
            ),
            pool_size=6, max_overflow=6,
        )

    def make_redis(s: Settings) -> redis.Redis:
        return redis.Redis(
            host=s.redis_host, port=s.redis_port, username=s.redis_username,
            password=s.redis_password, socket_connect_timeout=2.0, socket_timeout=2.0, decode_responses=True,
        )

    def start_srv(app, port: int):
        cfg = uvicorn.Config(app, host='127.0.0.1', port=port, log_level='error', lifespan='on')
        srv = uvicorn.Server(cfg)
        th = threading.Thread(target=srv.run, daemon=True)
        th.start()
        deadline = time.monotonic() + 15.0
        while not srv.started and time.monotonic() < deadline:
            time.sleep(0.05)
        if not srv.started:
            raise RuntimeError(f'uvicorn failed to start on {port}')
        return srv, th

    def stop_srv(srv, th):
        srv.should_exit = True
        th.join(timeout=10.0)

    def req(port: int, method: str, path: str, *, hdrs=None, body=None):
        conn = http.client.HTTPConnection('127.0.0.1', port, timeout=30)
        h = dict(hdrs or {})
        raw = None
        if body is not None:
            raw = json.dumps(body).encode('utf-8')
            h['Content-Type'] = 'application/json'
        conn.request(method, path, body=raw, headers=h)
        resp = conn.getresponse()
        data = resp.read().decode('utf-8', errors='replace')
        rh = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        try:
            parsed = json.loads(data) if data else {}
        except Exception:
            parsed = {'_raw': data}
        return resp.status, parsed, rh

    def enroll_and_login(engine, rclient, settings, email: str, role: str, *, step_up: bool = True):
        uid = uuid.uuid4()
        now = utc_now()
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            conn.execute(
                text("INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES (CAST(:id AS uuid), :e, 'h', :r, 'active')"),
                {'id': str(uid), 'e': email, 'r': role},
            )
            cs = create_session(
                conn, rclient, user_id=uid, platform_role=role, state='active',
                salt=settings.session_hash_salt, ip_address='127.0.0.1', user_agent='test',
                mfa_verified_at=now,
            )
            if step_up:
                conn.execute(
                    text("UPDATE public.sessions SET step_up_at = CAST(:ts AS timestamptz) WHERE id = CAST(:sid AS uuid)"),
                    {'ts': now, 'sid': str(cs.session_id)},
                )
            sess = validate_session(conn, rclient, session_token=cs.session_token, salt=settings.session_hash_salt, require_state='active', touch=False)
        cname = cookie_name(dev_allow_insecure_localhost=settings.dev_allow_insecure_localhost)
        hdrs = {'Cookie': f'{cname}={cs.session_token}', 'X-CSRF-Token': cs.csrf_token, 'Origin': list(settings.allowed_origins)[0]}
        return {'user_id': uid, 'token': cs.session_token, 'csrf': cs.csrf_token, 'headers': hdrs, 'session': sess}

    def mint_and_verify_cred(engine, rclient, settings, actor, project_id):
        minted = mint_proxy_credential(engine, rclient, actor=actor, project_id=project_id, salt=settings.session_hash_salt)
        raw_secret = minted['proxy_password'] if 'proxy_password' in minted else minted['secret']
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            return authenticate_proxy_credential(conn, rclient, secret=raw_secret, salt=settings.session_hash_salt)

    def bootstrap_world(engine, rclient, settings):
        sfx = uuid.uuid4().hex[:8]
        admin = enroll_and_login(engine, rclient, settings, f'adm-{sfx}@test.local', 'admin', step_up=True)
        auditor = enroll_and_login(engine, rclient, settings, f'aud-{sfx}@test.local', 'auditor', step_up=False)
        owner = enroll_and_login(engine, rclient, settings, f'own-{sfx}@test.local', 'standard', step_up=True)
        tester = enroll_and_login(engine, rclient, settings, f'tst-{sfx}@test.local', 'standard', step_up=False)
        viewer = enroll_and_login(engine, rclient, settings, f'vwr-{sfx}@test.local', 'standard', step_up=False)
        other_owner = enroll_and_login(engine, rclient, settings, f'oth-{sfx}@test.local', 'standard', step_up=True)

        p1 = uuid.UUID(create_project(engine, actor=admin['session'], slug=f'p1-{sfx}', name='Proj One', description='d', actor_ip='127.0.0.1', user_agent='test')['project_id'])
        p2 = uuid.UUID(create_project(engine, actor=admin['session'], slug=f'p2-{sfx}', name='Proj Two', description='d', actor_ip='127.0.0.1', user_agent='test')['project_id'])
        p_arch = uuid.UUID(create_project(engine, actor=admin['session'], slug=f'pa-{sfx}', name='Proj Arch', description='d', actor_ip='127.0.0.1', user_agent='test')['project_id'])
        p_del = uuid.UUID(create_project(engine, actor=admin['session'], slug=f'pd-{sfx}', name='Proj Del', description='d', actor_ip='127.0.0.1', user_agent='test')['project_id'])

        add_project_member(engine, actor=admin['session'], project_id=p1, target_user_id=owner['user_id'], role='project_owner')
        add_project_member(engine, actor=admin['session'], project_id=p1, target_user_id=tester['user_id'], role='tester')
        add_project_member(engine, actor=admin['session'], project_id=p1, target_user_id=viewer['user_id'], role='viewer')
        add_project_member(engine, actor=admin['session'], project_id=p2, target_user_id=other_owner['user_id'], role='project_owner')
        add_project_member(engine, actor=admin['session'], project_id=p_arch, target_user_id=owner['user_id'], role='project_owner')
        add_project_member(engine, actor=admin['session'], project_id=p_del, target_user_id=owner['user_id'], role='project_owner')

        cred_p1_v = mint_and_verify_cred(engine, rclient, settings, tester['session'], p1)
        cred_p2_v = mint_and_verify_cred(engine, rclient, settings, other_owner['session'], p2)
        archive_project(engine, rclient, actor=admin['session'], project_id=p_arch)
        soft_delete_project(engine, rclient, actor=admin['session'], project_id=p_del, confirm_slug=f'pd-{sfx}')
        return {
            'admin': admin, 'auditor': auditor, 'owner': owner, 'tester': tester, 'viewer': viewer,
            'other_owner': other_owner, 'p1': p1, 'p2': p2, 'p_arch': p_arch, 'p_del': p_del,
            'cred_p1': cred_p1_v, 'cred_p2': cred_p2_v,
        }
    """
)


class HistoryCapacityRetentionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _psql_super(
            f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{TEST_DB}' AND pid <> pg_backend_pid();",
            db="postgres",
        )
        _psql_super(f"DROP DATABASE IF EXISTS {TEST_DB};", db="postgres")
        _psql_super(f"CREATE DATABASE {TEST_DB} OWNER migrator;", db="postgres")
        _psql_super(
            "GRANT USAGE, CREATE ON SCHEMA public TO migrator, audit_chain_owner; GRANT USAGE ON SCHEMA public TO app_rw, audit_append;",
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

    def test_01_roles_cross_project_redacted_search_pagination_and_reveal(self) -> None:
        code = _HARNESS_PREAMBLE + textwrap.dedent(
            """
            with tempfile.TemporaryDirectory() as td:
                hist_dir = Path(td) / 'history'
                evid_dir = Path(td) / 'evidence'
                hist_dir.mkdir(mode=0o700); evid_dir.mkdir(mode=0o700)
                s = make_settings(hist_dir, evid_dir)
                engine = make_engine(s)
                rclient = make_redis(s)
                app = create_app(s)
                srv, th = start_srv(app, 18211)
                try:
                    w = bootstrap_world(engine, rclient, s)
                    p1, p2 = w['p1'], w['p2']

                    # Set custom redacted header on p1.
                    with engine.begin() as conn:
                        set_rls_context(conn, platform_role='admin')
                        conn.execute(text("UPDATE public.projects SET custom_redacted_headers = ARRAY['x-custom-secret'] WHERE id = CAST(:p AS uuid)"), {'p': str(p1)})

                    bearer_secret = 'sk_live_TopSecretBearerValue987654'
                    json_secret = 'UltraSecretPasswordValueXYZ123!'
                    custom_hdr_secret = 'CustomHeaderSecretABC777'
                    ws_secret = 'WsFrameSecretToken555666'
                    packed_secret = 'PackedBodySecret999888'
                    large_req = (b'{"action":"upload","password":"' + packed_secret.encode() + b'","pad":"' + (b'A' * 70000) + b'"}')
                    large_resp = (b'{"status":"ok","needle":"packneedle","blob":"' + (b'B' * 70000) + b'"}')

                    # 1. Seed inline item (begin-batch + complete-batch) with secrets + WS message.
                    h_inline = uuid.uuid4()
                    persist_proxy_history_begin_batch(
                        engine, s, cred=w['cred_p1'], rclient=rclient,
                        items=[{
                            'history_id': h_inline, 'protocol': 'http/1.1', 'method': 'POST',
                            'scheme': 'https', 'host': 'app.example', 'port': 443,
                            'raw_url': f'https://app.example/api/login?api_key={json_secret}&q=alpha',
                            'request_headers': [('Authorization', f'Bearer {bearer_secret}'), ('X-Custom-Secret', custom_hdr_secret), ('Content-Type', 'application/json')],
                            'request_body_b64': base64.b64encode(json.dumps({'username': 'alice', 'password': json_secret, 'marker': 'loginmarker'}).encode()).decode(),
                            'request_truncated': False, 'tls_version': 'TLSv1.3', 'scope_rule_id': None, 'authz_id': None, 'lab_override': False,
                        }],
                    )
                    persist_proxy_history_complete_batch(
                        engine, s, cred=w['cred_p1'], rclient=rclient,
                        items=[{
                            'history_id': h_inline,
                            'raw_url': f'https://app.example/api/login?api_key={json_secret}&q=alpha',
                            'status_code': 200, 'mime_type': 'application/json',
                            'response_headers': [('Content-Type', 'application/json'), ('Set-Cookie', f'sid={bearer_secret}; HttpOnly')],
                            'response_body_b64': base64.b64encode(json.dumps({'ok': True, 'word': 'respword'}).encode()).decode(),
                            'response_truncated': False, 'duration_ms': 12, 'tls_version': 'TLSv1.3',
                        }],
                    )
                    persist_proxy_ws_messages_batch(
                        engine, s, cred=w['cred_p1'], rclient=rclient,
                        items=[{
                            'history_id': h_inline, 'seq_no': 1, 'direction': 'client_to_server',
                            'opcode': 'text', 'compressed': False,
                            'payload_b64': base64.b64encode(json.dumps({'token': ws_secret, 'msg': 'hello'}).encode()).decode(),
                        }],
                    )

                    # 2. Seed packed (>64KB) item + single-file persist_proxy_history item + p2 item.
                    h_pack = uuid.uuid4()
                    persist_proxy_history_begin_batch(
                        engine, s, cred=w['cred_p1'], rclient=rclient,
                        items=[{
                            'history_id': h_pack, 'protocol': 'h2', 'method': 'PUT',
                            'scheme': 'https', 'host': 'cdn.example', 'port': 443,
                            'raw_url': 'https://cdn.example/upload',
                            'request_headers': [('Content-Type', 'application/json')],
                            'request_body_b64': base64.b64encode(large_req).decode(),
                            'request_truncated': False, 'tls_version': 'TLSv1.3', 'scope_rule_id': None, 'authz_id': None, 'lab_override': True,
                        }],
                    )
                    persist_proxy_history_complete_batch(
                        engine, s, cred=w['cred_p1'], rclient=rclient,
                        items=[{
                            'history_id': h_pack, 'raw_url': 'https://cdn.example/upload',
                            'status_code': 201, 'mime_type': 'application/json',
                            'response_headers': [('Content-Type', 'application/json')],
                            'response_body_b64': base64.b64encode(large_resp).decode(),
                            'response_truncated': False, 'duration_ms': 25, 'tls_version': 'TLSv1.3',
                        }],
                    )
                    h_single_res = persist_proxy_history(
                        engine, s, cred=w['cred_p1'], rclient=rclient,
                        protocol='http/1.1', method='GET', scheme='http', host='lab.example', port=80,
                        raw_url='http://lab.example/items/42',
                        request_headers=[('Accept', 'text/plain')], request_body_b64=None, request_truncated=False,
                        status_code=404, mime_type='text/plain', response_headers=[('Content-Type', 'text/plain')],
                        response_body_b64=base64.b64encode(b'notfoundbody').decode(), response_truncated=False,
                        duration_ms=5, tls_version=None, scope_rule_id=None, authz_id=None, lab_override=False,
                    )
                    h_single = uuid.UUID(h_single_res['history_id'])
                    h_p2 = uuid.UUID(persist_proxy_history(
                        engine, s, cred=w['cred_p2'], rclient=rclient,
                        protocol='http/1.1', method='GET', scheme='https', host='p2.example', port=443,
                        raw_url='https://p2.example/private',
                        request_headers=[], request_body_b64=None, request_truncated=False,
                        status_code=200, mime_type='text/plain', response_headers=[],
                        response_body_b64=base64.b64encode(b'p2onlydata').decode(), response_truncated=False,
                        duration_ms=3, tls_version='TLSv1.3', scope_rule_id=None, authz_id=None, lab_override=False,
                    )['history_id'])

                    # Fetch WS message ID for reveal test.
                    st, det, _ = req(18211, 'GET', f'/api/v1/projects/{p1}/history/{h_inline}', hdrs=w['tester']['headers'])
                    assert st == 200 and len(det['ws_messages']) == 1, (st, det)
                    ws_msg_id = det['ws_messages'][0]['message_id']

                    # 3. Roles matrix across ALL endpoints.
                    for role_name, expected_read, expected_write, expected_bulk in (
                        ('admin', 200, 200, 200),
                        ('owner', 200, 200, 200),
                        ('tester', 200, 200, 403),
                        ('viewer', 200, 403, 403),
                        ('auditor', 403, 403, 403),
                    ):
                        hdr = w[role_name]['headers']
                        st, body, _ = req(18211, 'GET', f'/api/v1/projects/{p1}/history', hdrs=hdr)
                        assert st == expected_read, (role_name, 'list', st, body)
                        st, body, _ = req(18211, 'GET', f'/api/v1/projects/{p1}/history/storage', hdrs=hdr)
                        assert st == expected_read, (role_name, 'storage', st, body)
                        st, body, _ = req(18211, 'GET', f'/api/v1/projects/{p1}/history/{h_inline}', hdrs=hdr)
                        assert st == expected_read, (role_name, 'detail', st, body)
                        st, body, _ = req(18211, 'PATCH', f'/api/v1/projects/{p1}/history/{h_inline}', hdrs=hdr, body={'notes': f'note from {role_name}'})
                        assert st == expected_write, (role_name, 'patch', st, body)
                        st, body, rh = req(18211, 'POST', f'/api/v1/projects/{p1}/history/{h_inline}/reveal', hdrs=hdr, body={'part': 'request'})
                        assert st == expected_write, (role_name, 'reveal', st, body)
                        if expected_write == 200:
                            assert 'no-store' in rh.get('cache-control', '')
                            assert rh.get('x-content-type-options') == 'nosniff'
                            assert body['remask_after_seconds'] == 60
                            assert json_secret in body['content_utf8']
                        else:
                            assert json_secret not in json.dumps(body)
                            assert bearer_secret not in json.dumps(body)
                        # Bulk delete probe with confirm_count=999 (never deletes here; checks RBAC before count).
                        if role_name == 'owner':
                            st, body, _ = req(18211, 'POST', f'/api/v1/projects/{p1}/history/bulk-delete', hdrs=hdr, body={'confirm_count': 999, 'host': 'no-such.example'})
                            assert st == 422 and body['error_code'] == 'CONFIRMATION_MISMATCH', (role_name, st, body)
                        elif role_name in ('tester', 'viewer', 'auditor'):
                            # Tester/viewer/auditor lack step-up or role -> 403.
                            st, body, _ = req(18211, 'POST', f'/api/v1/projects/{p1}/history/bulk-delete', hdrs=hdr, body={'confirm_count': 0, 'host': 'no-such.example'})
                            assert st == 403, (role_name, 'bulk-delete', st, body)

                    # Unauthenticated -> 401.
                    for m, path, b in (
                        ('GET', f'/api/v1/projects/{p1}/history', None),
                        ('GET', f'/api/v1/projects/{p1}/history/storage', None),
                        ('GET', f'/api/v1/projects/{p1}/history/{h_inline}', None),
                        ('POST', f'/api/v1/projects/{p1}/history/{h_inline}/reveal', {'part': 'request'}),
                        ('DELETE', f'/api/v1/projects/{p1}/history/{h_inline}', None),
                        ('POST', f'/api/v1/projects/{p1}/history/bulk-delete', {'confirm_count': 0}),
                    ):
                        st, _, _ = req(18211, m, path, body=b)
                        assert st == 401, (m, path, st)

                    # 4. Cross-project 404, soft-deleted 404, archived 409.
                    st, _, _ = req(18211, 'GET', f'/api/v1/projects/{p1}/history/{h_p2}', hdrs=w['owner']['headers'])
                    assert st == 404
                    st, _, _ = req(18211, 'GET', f'/api/v1/projects/{p2}/history', hdrs=w['owner']['headers'])
                    assert st == 404
                    st, _, _ = req(18211, 'POST', f'/api/v1/projects/{p1}/history/{h_p2}/reveal', hdrs=w['owner']['headers'], body={'part': 'request'})
                    assert st == 404
                    st, _, _ = req(18211, 'DELETE', f'/api/v1/projects/{p1}/history/{h_p2}', hdrs=w['owner']['headers'])
                    assert st == 404
                    st, _, _ = req(18211, 'GET', f'/api/v1/projects/{w["p_del"]}/history', hdrs=w['owner']['headers'])
                    assert st == 404
                    st, _, _ = req(18211, 'PATCH', f'/api/v1/projects/{w["p_arch"]}/history/{uuid.uuid4()}', hdrs=w['owner']['headers'], body={'pinned': True})
                    assert st == 409

                    # 5. Redacted search: zero secrets matched or leaked; positive matches work.
                    st, all_list, _ = req(18211, 'GET', f'/api/v1/projects/{p1}/history', hdrs=w['viewer']['headers'])
                    blob_dump = json.dumps(all_list)
                    for secret in (bearer_secret, json_secret, custom_hdr_secret, ws_secret, packed_secret):
                        assert secret not in blob_dump, f'Secret leaked in list response: {secret}'
                        search_tok = secret.rstrip('!')
                        st_s, sres, _ = req(18211, 'GET', f'/api/v1/projects/{p1}/history?q={search_tok}', hdrs=w['viewer']['headers'])
                        assert st_s == 200 and len(sres['items']) == 0, f'Secret matched search: {search_tok} -> {sres}'

                    # Positive searches & filters.
                    st, s1, _ = req(18211, 'GET', f'/api/v1/projects/{p1}/history?q=loginmarker', hdrs=w['viewer']['headers'])
                    assert st == 200 and [i['history_id'] for i in s1['items']] == [str(h_inline)], s1
                    st, s2, _ = req(18211, 'GET', f'/api/v1/projects/{p1}/history?status_min=400&status_max=499', hdrs=w['viewer']['headers'])
                    assert st == 200 and [i['history_id'] for i in s2['items']] == [str(h_single)], s2
                    st, s3, _ = req(18211, 'GET', f'/api/v1/projects/{p1}/history?has_ws=true', hdrs=w['viewer']['headers'])
                    assert st == 200 and [i['history_id'] for i in s3['items']] == [str(h_inline)], s3
                    st, s4, _ = req(18211, 'GET', f'/api/v1/projects/{p1}/history?lab_override=true', hdrs=w['viewer']['headers'])
                    assert st == 200 and [i['history_id'] for i in s4['items']] == [str(h_pack)], s4
                    st, s5, _ = req(18211, 'GET', f'/api/v1/projects/{p1}/history?mime_type=text/plain', hdrs=w['viewer']['headers'])
                    assert st == 200 and [i['history_id'] for i in s5['items']] == [str(h_single)], s5

                    # Invalid search syntax -> 400; invalid cursor -> 400; mixed naive/aware -> 422.
                    for bad_q in ('(unclosed', 'foo && bar', 'foo | bar', '!foo', 'or foo', 'foo "bar', '-'):
                        from urllib.parse import quote
                        st, bq, _ = req(18211, 'GET', f'/api/v1/projects/{p1}/history?q={quote(bad_q)}', hdrs=w['viewer']['headers'])
                        assert st == 400 and bq['error_code'] == 'INVALID_SEARCH_QUERY', (bad_q, st, bq)
                    st, bc, _ = req(18211, 'GET', f'/api/v1/projects/{p1}/history?cursor=not_valid_cursor', hdrs=w['viewer']['headers'])
                    assert st == 400 and bc['error_code'] == 'INVALID_CURSOR', (st, bc)
                    st, bt, _ = req(18211, 'GET', f'/api/v1/projects/{p1}/history?since=2026-01-01T00:00:00&until=2026-01-02T00:00:00Z', hdrs=w['viewer']['headers'])
                    assert st == 422, (st, bt)

                    # Cursor pagination covers all 3 p1 rows without dup/gap.
                    seen_ids = []
                    cur = None
                    for _ in range(5):
                        qs = '?limit=2' + (f'&cursor={cur}' if cur else '')
                        st, pg, _ = req(18211, 'GET', f'/api/v1/projects/{p1}/history{qs}', hdrs=w['viewer']['headers'])
                        assert st == 200
                        seen_ids.extend(it['history_id'] for it in pg['items'])
                        if not pg['has_more']:
                            break
                        cur = pg['next_cursor']
                    assert len(seen_ids) == 3 and set(seen_ids) == {str(h_inline), str(h_pack), str(h_single)}, seen_ids

                    # Secret scrubbed in notes too.
                    st, upd_n, _ = req(18211, 'PATCH', f'/api/v1/projects/{p1}/history/{h_single}', hdrs=w['tester']['headers'], body={'notes': f'pasted Bearer {bearer_secret}', 'tags': ['auth', 'triage']})
                    assert st == 200 and bearer_secret not in upd_n['notes_redacted'] and 'auth' in upd_n['tags'], upd_n
                    st, stag, _ = req(18211, 'GET', f'/api/v1/projects/{p1}/history?tag=triage', hdrs=w['viewer']['headers'])
                    assert st == 200 and [i['history_id'] for i in stag['items']] == [str(h_single)], stag

                    # 6. Reveal inline resp, packed (>64KB), single-file, and WS message.
                    st, rv_resp, _ = req(18211, 'POST', f'/api/v1/projects/{p1}/history/{h_inline}/reveal', hdrs=w['tester']['headers'], body={'part': 'response'})
                    assert st == 200 and 'respword' in rv_resp['content_utf8'], rv_resp
                    st, rv_pack, _ = req(18211, 'POST', f'/api/v1/projects/{p1}/history/{h_pack}/reveal', hdrs=w['tester']['headers'], body={'part': 'request'})
                    assert st == 200 and packed_secret in rv_pack['content_utf8'], rv_pack
                    st, rv_s, _ = req(18211, 'POST', f'/api/v1/projects/{p1}/history/{h_single}/reveal', hdrs=w['tester']['headers'], body={'part': 'response'})
                    assert st == 200 and rv_s['content_utf8'] == 'notfoundbody', rv_s
                    st, rv_ws, _ = req(18211, 'POST', f'/api/v1/projects/{p1}/history/{h_inline}/reveal', hdrs=w['tester']['headers'], body={'part': 'ws_message', 'ws_message_id': ws_msg_id})
                    assert st == 200 and ws_secret in rv_ws['content_utf8'], rv_ws

                    # Audit-failure rollback on reveal -> 503, zero plaintext leaked.
                    with mock.patch('app.services.history.append_audit_event', side_effect=AuditWriteError('simulated')):
                        st, rv_err, _ = req(18211, 'POST', f'/api/v1/projects/{p1}/history/{h_inline}/reveal', hdrs=w['tester']['headers'], body={'part': 'request'})
                    assert st == 503 and rv_err['error_code'] == 'AUDIT_UNAVAILABLE' and json_secret not in json.dumps(rv_err), (st, rv_err)

                    # Verify history.unredacted_viewed audit events recorded.
                    with engine.begin() as conn:
                        set_rls_context(conn, platform_role='admin')
                        cnt_rev = conn.execute(text("SELECT count(*) FROM public.audit_events WHERE project_id = CAST(:p AS uuid) AND action = 'history.unredacted_viewed'"), {'p': str(p1)}).scalar_one()
                    assert cnt_rev >= 7, cnt_rev
                finally:
                    stop_srv(srv, th)
            print('TASK9_TEST01_OK')
            """
        )
        proc = _run_in_backend(code)
        self.assertIn("TASK9_TEST01_OK", proc.stdout)

    def test_02_delete_pack_gc_audit_rollback_bulk_step_up_and_legal_hold(self) -> None:
        code = _HARNESS_PREAMBLE + textwrap.dedent(
            """
            with tempfile.TemporaryDirectory() as td:
                hist_dir = Path(td) / 'history'
                evid_dir = Path(td) / 'evidence'
                hist_dir.mkdir(mode=0o700); evid_dir.mkdir(mode=0o700)
                s = make_settings(hist_dir, evid_dir)
                engine = make_engine(s)
                rclient = make_redis(s)
                app = create_app(s)
                srv, th = start_srv(app, 18212)
                try:
                    w = bootstrap_world(engine, rclient, s)
                    p1 = w['p1']

                    # Create 2 >64KB items in ONE begin-batch so they SHARE a single pack file.
                    hp1, hp2 = uuid.uuid4(), uuid.uuid4()
                    p_secret_1 = 'SharedPackSecretOne111'
                    p_secret_2 = 'SharedPackSecretTwo222'
                    persist_proxy_history_begin_batch(
                        engine, s, cred=w['cred_p1'], rclient=rclient,
                        items=[
                            {
                                'history_id': hp1, 'protocol': 'http/1.1', 'method': 'POST',
                                'scheme': 'https', 'host': 'pack.example', 'port': 443,
                                'raw_url': 'https://pack.example/one', 'request_headers': [],
                                'request_body_b64': base64.b64encode((p_secret_1 + 'X' * 70000).encode()).decode(),
                                'request_truncated': False, 'tls_version': 'TLSv1.3', 'scope_rule_id': None, 'authz_id': None, 'lab_override': False,
                            },
                            {
                                'history_id': hp2, 'protocol': 'http/1.1', 'method': 'POST',
                                'scheme': 'https', 'host': 'pack.example', 'port': 443,
                                'raw_url': 'https://pack.example/two', 'request_headers': [],
                                'request_body_b64': base64.b64encode((p_secret_2 + 'Y' * 70000).encode()).decode(),
                                'request_truncated': False, 'tls_version': 'TLSv1.3', 'scope_rule_id': None, 'authz_id': None, 'lab_override': False,
                            },
                        ],
                    )
                    pack_files_before = list((hist_dir / str(p1)).glob('pack-*.bin'))
                    assert len(pack_files_before) == 1, pack_files_before
                    pack_file = pack_files_before[0]

                    # Single-file item.
                    hs_res = persist_proxy_history(
                        engine, s, cred=w['cred_p1'], rclient=rclient,
                        protocol='http/1.1', method='GET', scheme='https', host='single.example', port=443,
                        raw_url='https://single.example/secret-path', request_headers=[],
                        request_body_b64=base64.b64encode(b'SingleFileSecret999').decode(), request_truncated=False,
                        status_code=200, mime_type='text/plain', response_headers=[],
                        response_body_b64=base64.b64encode(b'ok').decode(), response_truncated=False,
                        duration_ms=2, tls_version='TLSv1.3', scope_rule_id=None, authz_id=None, lab_override=False,
                    )
                    hs_id = uuid.UUID(hs_res['history_id'])
                    single_bins_before = [p for p in (hist_dir / str(p1)).glob('*.bin') if not p.name.startswith('pack-')]
                    assert len(single_bins_before) == 2, single_bins_before

                    # Inline item (tests tester delete cascading proxy_history_inline_blobs!).
                    hi_id = uuid.uuid4()
                    persist_proxy_history_begin_batch(
                        engine, s, cred=w['cred_p1'], rclient=rclient,
                        items=[{
                            'history_id': hi_id, 'protocol': 'http/1.1', 'method': 'POST',
                            'scheme': 'https', 'host': 'inl.example', 'port': 443,
                            'raw_url': 'https://inl.example/a', 'request_headers': [],
                            'request_body_b64': base64.b64encode(b'InlineCascadeSecret777').decode(),
                            'request_truncated': False, 'tls_version': 'TLSv1.3', 'scope_rule_id': None, 'authz_id': None, 'lab_override': False,
                        }],
                    )

                    # Audit failure during single delete rolls back DB row AND keeps files on disk.
                    with mock.patch('app.services.history.append_audit_event', side_effect=AuditWriteError('sim')):
                        st, derr, _ = req(18212, 'DELETE', f'/api/v1/projects/{p1}/history/{hs_id}', hdrs=w['tester']['headers'])
                    assert st == 503 and derr['error_code'] == 'AUDIT_UNAVAILABLE'
                    assert all(p.exists() for p in single_bins_before)

                    # Tester deletes inline item -> cascade succeeds, inline blob gone.
                    st, d_in, _ = req(18212, 'DELETE', f'/api/v1/projects/{p1}/history/{hi_id}', hdrs=w['tester']['headers'])
                    assert st == 200 and d_in['deleted_history_count'] == 1, (st, d_in)
                    with engine.begin() as conn:
                        set_rls_context(conn, platform_role='admin')
                        left_in = conn.execute(text("SELECT count(*) FROM public.proxy_history_inline_blobs WHERE history_id = CAST(:h AS uuid)"), {'h': str(hi_id)}).scalar_one()
                    assert left_in == 0

                    # Delete first packed item -> pack file MUST stay alive for hp2!
                    st, dp1, _ = req(18212, 'DELETE', f'/api/v1/projects/{p1}/history/{hp1}', hdrs=w['tester']['headers'])
                    assert st == 200 and dp1['deleted_history_count'] == 1
                    assert pack_file.exists(), 'Shared pack file was prematurely unlinked!'
                    st, rv2, _ = req(18212, 'POST', f'/api/v1/projects/{p1}/history/{hp2}/reveal', hdrs=w['tester']['headers'], body={'part': 'request'})
                    assert st == 200 and p_secret_2 in rv2['content_utf8'], (st, rv2)

                    # Enable legal_hold -> single AND bulk delete blocked with 423.
                    set_legal_hold(engine, actor=w['admin']['session'], project_id=p1, enabled=True, reason='litigation')
                    st, lh1, _ = req(18212, 'DELETE', f'/api/v1/projects/{p1}/history/{hp2}', hdrs=w['admin']['headers'])
                    assert st == 423 and lh1['error_code'] == 'LEGAL_HOLD_ACTIVE', (st, lh1)
                    st, lh2, _ = req(18212, 'POST', f'/api/v1/projects/{p1}/history/bulk-delete', hdrs=w['owner']['headers'], body={'confirm_count': 2})
                    assert st == 423 and lh2['error_code'] == 'LEGAL_HOLD_ACTIVE', (st, lh2)
                    assert pack_file.exists()

                    # Lift legal_hold; delete hp2 -> NOW pack file must be unlinked!
                    set_legal_hold(engine, actor=w['admin']['session'], project_id=p1, enabled=False, reason='hold lifted')
                    st, dp2, _ = req(18212, 'DELETE', f'/api/v1/projects/{p1}/history/{hp2}', hdrs=w['owner']['headers'])
                    assert st == 200 and dp2['deleted_history_count'] == 1
                    assert not pack_file.exists(), 'Unreferenced pack file was not unlinked!'

                    # Bulk delete: pin one item and add two unprotected items; verify stale step-up rejected,
                    # mismatch 422, protected preserved when include_protected=False.
                    b_ids = [uuid.uuid4() for _ in range(3)]
                    persist_proxy_history_begin_batch(
                        engine, s, cred=w['cred_p1'], rclient=rclient,
                        items=[{
                            'history_id': bid, 'protocol': 'http/1.1', 'method': 'GET',
                            'scheme': 'https', 'host': 'bulk.example', 'port': 443,
                            'raw_url': f'https://bulk.example/{idx}', 'request_headers': [],
                            'request_body_b64': base64.b64encode(f'BulkSecret{idx}'.encode()).decode(),
                            'request_truncated': False, 'tls_version': 'TLSv1.3', 'scope_rule_id': None, 'authz_id': None, 'lab_override': False,
                        } for idx, bid in enumerate(b_ids)],
                    )
                    st, _, _ = req(18212, 'PATCH', f'/api/v1/projects/{p1}/history/{b_ids[0]}', hdrs=w['owner']['headers'], body={'pinned': True})
                    assert st == 200

                    # Stale step-up on owner -> 403 STEP_UP_REQUIRED.
                    with engine.begin() as conn:
                        set_rls_context(conn, platform_role='admin')
                        conn.execute(text("UPDATE public.sessions SET step_up_at = pg_catalog.now() - interval '20 minutes' WHERE id = CAST(:sid AS uuid)"), {'sid': str(w['owner']['session'].session_id)})
                    st, su_err, _ = req(18212, 'POST', f'/api/v1/projects/{p1}/history/bulk-delete', hdrs=w['owner']['headers'], body={'confirm_count': 2, 'host': 'bulk.example'})
                    assert st == 403 and su_err['error_code'] == 'STEP_UP_REQUIRED', (st, su_err)
                    with engine.begin() as conn:
                        set_rls_context(conn, platform_role='admin')
                        conn.execute(text("UPDATE public.sessions SET step_up_at = pg_catalog.now() WHERE id = CAST(:sid AS uuid)"), {'sid': str(w['owner']['session'].session_id)})

                    # Mismatch -> 422 CONFIRMATION_MISMATCH.
                    st, mm, _ = req(18212, 'POST', f'/api/v1/projects/{p1}/history/bulk-delete', hdrs=w['owner']['headers'], body={'confirm_count': 3, 'host': 'bulk.example', 'include_protected': False})
                    assert st == 422 and mm['error_code'] == 'CONFIRMATION_MISMATCH' and 'Matched 2' in mm['details'][0]['message'], (st, mm)

                    # Valid bulk delete -> deletes 2 unprotected, preserves pinned b_ids[0].
                    st, bd_ok, _ = req(18212, 'POST', f'/api/v1/projects/{p1}/history/bulk-delete', hdrs=w['owner']['headers'], body={'confirm_count': 2, 'host': 'bulk.example', 'include_protected': False, 'reason': 'cleanup'})
                    assert st == 200 and bd_ok['deleted_history_count'] == 2, (st, bd_ok)
                    st, rem, _ = req(18212, 'GET', f'/api/v1/projects/{p1}/history?host=bulk.example', hdrs=w['owner']['headers'])
                    assert st == 200 and [r['history_id'] for r in rem['items']] == [str(b_ids[0])], rem

                    # Single-file delete via bulk_delete clears the single .bin files.
                    st, bd_s, _ = req(18212, 'POST', f'/api/v1/projects/{p1}/history/bulk-delete', hdrs=w['owner']['headers'], body={'confirm_count': 1, 'host': 'single.example'})
                    assert st == 200 and bd_s['deleted_history_count'] == 1
                    assert all(not p.exists() for p in single_bins_before), 'Single-file bins were not unlinked!'

                    # Audit deletion.completed contains zero deleted payload secrets.
                    with engine.begin() as conn:
                        set_rls_context(conn, platform_role='admin')
                        ev_rows = conn.execute(text("SELECT metadata::text FROM public.audit_events WHERE project_id = CAST(:p AS uuid) AND action = 'deletion.completed'"), {'p': str(p1)}).all()
                    assert len(ev_rows) >= 4
                    ev_blob = ' '.join(r[0] for r in ev_rows)
                    for needle in (p_secret_1, p_secret_2, 'SingleFileSecret999', 'InlineCascadeSecret777', 'BulkSecret1'):
                        assert needle not in ev_blob, f'Deleted secret leaked in audit: {needle}'
                finally:
                    stop_srv(srv, th)
            print('TASK9_TEST02_OK')
            """
        )
        proc = _run_in_backend(code)
        self.assertIn("TASK9_TEST02_OK", proc.stdout)

    def test_03_capacity_80_warn_95_fifo_100_block_legal_hold_and_recovery(self) -> None:
        code = _HARNESS_PREAMBLE + textwrap.dedent(
            """
            with tempfile.TemporaryDirectory() as td:
                hist_dir = Path(td) / 'history'
                evid_dir = Path(td) / 'evidence'
                hist_dir.mkdir(mode=0o700); evid_dir.mkdir(mode=0o700)
                s = make_settings(hist_dir, evid_dir)
                engine = make_engine(s)
                rclient = make_redis(s)
                w = bootstrap_world(engine, rclient, s)
                p1, p2 = w['p1'], w['p2']

                def insert_one(cred, hid, idx, body_bytes=b'x'):
                    return persist_proxy_history_begin_batch(
                        engine, s, cred=cred, rclient=rclient,
                        now=datetime(2026, 12, 1, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=idx),
                        items=[{
                            'history_id': hid, 'protocol': 'http/1.1', 'method': 'GET',
                            'scheme': 'https', 'host': 'cap.example', 'port': 443,
                            'raw_url': f'https://cap.example/{idx}', 'request_headers': [],
                            'request_body_b64': base64.b64encode(body_bytes).decode() if body_bytes else None,
                            'request_truncated': False, 'tls_version': 'TLSv1.3', 'scope_rule_id': None, 'authz_id': None, 'lab_override': False,
                        }],
                    )

                # --- Part A: Item cap = 20 (80%=16 warn once, 95%=19 FIFO preserving pinned & organizer_linked) ---
                with engine.begin() as conn:
                    set_rls_context(conn, platform_role='admin')
                    conn.execute(text("INSERT INTO public.project_storage_usage (project_id, max_history_items, max_history_bytes) VALUES (CAST(:p AS uuid), 20, 100000000)"), {'p': str(p1)})

                ids = [uuid.uuid4() for _ in range(25)]
                # Capture Redis WS events during warn & block.
                ps = rclient.pubsub()
                ps.subscribe(WS_REVOCATION_CHANNEL, 'scope:events')
                for _ in range(4):
                    ps.get_message(timeout=0.05)

                for i in range(15):
                    insert_one(w['cred_p1'], ids[i], i)
                with engine.begin() as conn:
                    set_rls_context(conn, platform_role='admin')
                    u15 = conn.execute(text("SELECT history_item_count, warn_80_emitted_at, capacity_blocked FROM public.project_storage_usage WHERE project_id = CAST(:p AS uuid)"), {'p': str(p1)}).one()
                assert u15.history_item_count == 15 and u15.warn_80_emitted_at is None and not u15.capacity_blocked, u15

                # Item #16 hits 80% -> emits warning once.
                insert_one(w['cred_p1'], ids[15], 15)
                insert_one(w['cred_p1'], ids[16], 16)
                with engine.begin() as conn:
                    set_rls_context(conn, platform_role='admin')
                    w_cnt = conn.execute(text("SELECT count(*) FROM public.audit_events WHERE project_id = CAST(:p AS uuid) AND action = 'history.capacity_warning'"), {'p': str(p1)}).scalar_one()
                    assert w_cnt == 1, f'Expected 1 warn_80 event, got {w_cnt}'
                    # Protect ids[0] (pinned) and ids[1] (organizer_linked).
                    conn.execute(text("UPDATE public.proxy_history SET pinned = true WHERE id = CAST(:h AS uuid)"), {'h': str(ids[0])})
                    conn.execute(text("UPDATE public.proxy_history SET organizer_linked = true WHERE id = CAST(:h AS uuid)"), {'h': str(ids[1])})

                # Items #18..#22 push past 95% -> FIFO deletes oldest unprotected (ids[2], ids[3], ...) while keeping ids[0], ids[1].
                for i in range(17, 22):
                    insert_one(w['cred_p1'], ids[i], i)
                with engine.begin() as conn:
                    set_rls_context(conn, platform_role='admin')
                    kept_ids = {str(r[0]) for r in conn.execute(text("SELECT id FROM public.proxy_history WHERE project_id = CAST(:p AS uuid)"), {'p': str(p1)}).all()}
                    u_after = conn.execute(text("SELECT history_item_count, capacity_blocked FROM public.project_storage_usage WHERE project_id = CAST(:p AS uuid)"), {'p': str(p1)}).one()
                    fifo_ev = conn.execute(text("SELECT count(*) FROM public.audit_events WHERE project_id = CAST(:p AS uuid) AND action = 'history.fifo_evicted'"), {'p': str(p1)}).scalar_one()
                assert str(ids[0]) in kept_ids, 'Pinned item was FIFO-deleted!'
                assert str(ids[1]) in kept_ids, 'Organizer-linked item was FIFO-deleted!'
                assert str(ids[2]) not in kept_ids, 'Oldest unprotected item should have been FIFO-deleted!'
                assert u_after.history_item_count < 19 and not u_after.capacity_blocked, u_after
                assert fifo_ev >= 1, fifo_ev

                # --- Part B: legal_hold pauses FIFO so project hits 100%, blocks 503 HISTORY_CAPACITY_FULL + audit ---
                with engine.begin() as conn:
                    set_rls_context(conn, platform_role='admin')
                    conn.execute(text("INSERT INTO public.project_storage_usage (project_id, max_history_items, max_history_bytes) VALUES (CAST(:p AS uuid), 10, 100000000)"), {'p': str(p2)})
                set_legal_hold(engine, actor=w['admin']['session'], project_id=p2, enabled=True, reason='hold test')

                p2_ids = [uuid.uuid4() for _ in range(12)]
                for i in range(10):
                    insert_one(w['cred_p2'], p2_ids[i], i)
                # Item #11 MUST fail with 503 HISTORY_CAPACITY_FULL and commit capacity_blocked=true + audit!
                from app.schemas.errors import AppError
                try:
                    insert_one(w['cred_p2'], p2_ids[10], 10)
                    raise AssertionError('Expected 503 HISTORY_CAPACITY_FULL')
                except AppError as exc:
                    assert exc.status_code == 503 and exc.error_code == 'HISTORY_CAPACITY_FULL', exc

                with engine.begin() as conn:
                    set_rls_context(conn, platform_role='admin')
                    u_b = conn.execute(text("SELECT history_item_count, capacity_blocked FROM public.project_storage_usage WHERE project_id = CAST(:p AS uuid)"), {'p': str(p2)}).one()
                    stop_ev = conn.execute(text("SELECT count(*) FROM public.audit_events WHERE project_id = CAST(:p AS uuid) AND action = 'history.capture_stopped_capacity'"), {'p': str(p2)}).scalar_one()
                assert u_b.history_item_count == 10 and u_b.capacity_blocked is True, u_b
                assert stop_ev == 1, f'Expected history.capture_stopped_capacity audit, got {stop_ev}'

                # Collect published Redis events.
                seen_ws, seen_scope = [], []
                for _ in range(30):
                    m = ps.get_message(ignore_subscribe_messages=True, timeout=0.05)
                    if not m:
                        continue
                    data = json.loads(m['data'])
                    if m['channel'] == WS_REVOCATION_CHANNEL:
                        seen_ws.append(data.get('type'))
                    elif m['channel'] == 'scope:events':
                        seen_scope.append((data.get('type'), data.get('blocked')))
                ps.close()
                assert 'history.capacity_warning' in seen_ws, seen_ws
                assert 'history.capacity_blocked' in seen_ws, seen_ws
                assert ('history_capacity_updated', True) in seen_scope, seen_scope

                # Lift legal_hold and delete 2 items -> clears capacity_blocked and allows writes again!
                set_legal_hold(engine, actor=w['admin']['session'], project_id=p2, enabled=False, reason='done')
                from app.services.history import delete_history_item
                delete_history_item(engine, rclient, s, actor=w['admin']['session'], project_id=p2, history_id=p2_ids[0])
                delete_history_item(engine, rclient, s, actor=w['admin']['session'], project_id=p2, history_id=p2_ids[1])
                with engine.begin() as conn:
                    set_rls_context(conn, platform_role='admin')
                    u_rec = conn.execute(text("SELECT history_item_count, capacity_blocked FROM public.project_storage_usage WHERE project_id = CAST(:p AS uuid)"), {'p': str(p2)}).one()
                    res_ev = conn.execute(text("SELECT count(*) FROM public.audit_events WHERE project_id = CAST(:p AS uuid) AND action = 'history.capacity_resumed'"), {'p': str(p2)}).scalar_one()
                assert u_rec.history_item_count == 8 and not u_rec.capacity_blocked, u_rec
                assert res_ev == 1, res_ev
                insert_one(w['cred_p2'], p2_ids[11], 11)

                # --- Part C: Byte cap (all items pinned -> cannot FIFO -> 503 HISTORY_CAPACITY_FULL) ---
                p3 = uuid.UUID(create_project(engine, actor=w['admin']['session'], slug=f'p3-{uuid.uuid4().hex[:8]}', name='ByteCap', description='d', actor_ip='127.0.0.1', user_agent='test')['project_id'])
                add_project_member(engine, actor=w['admin']['session'], project_id=p3, target_user_id=w['admin']['user_id'], role='project_owner')
                c3 = mint_and_verify_cred(engine, rclient, s, w['admin']['session'], p3)
                with engine.begin() as conn:
                    set_rls_context(conn, platform_role='admin')
                    conn.execute(text("INSERT INTO public.project_storage_usage (project_id, max_history_items, max_history_bytes) VALUES (CAST(:p AS uuid), 1000, 1000)"), {'p': str(p3)})
                bp1 = uuid.uuid4()
                insert_one(c3, bp1, 0, b'A' * 600)
                with engine.begin() as conn:
                    set_rls_context(conn, platform_role='admin')
                    conn.execute(text("UPDATE public.proxy_history SET pinned = true WHERE id = CAST(:h AS uuid)"), {'h': str(bp1)})
                try:
                    insert_one(c3, uuid.uuid4(), 1, b'B' * 600)
                    raise AssertionError('Expected 503 HISTORY_CAPACITY_FULL on byte cap')
                except AppError as exc:
                    assert exc.status_code == 503 and exc.error_code == 'HISTORY_CAPACITY_FULL', exc
            print('TASK9_TEST03_OK')
            """
        )
        proc = _run_in_backend(code)
        self.assertIn("TASK9_TEST03_OK", proc.stdout)

    def test_04_retention_purge_worker_and_legal_hold_pause(self) -> None:
        code = _HARNESS_PREAMBLE + textwrap.dedent(
            """
            with tempfile.TemporaryDirectory() as td:
                hist_dir = Path(td) / 'history'
                evid_dir = Path(td) / 'evidence'
                hist_dir.mkdir(mode=0o700); evid_dir.mkdir(mode=0o700)
                s = make_settings(hist_dir, evid_dir)
                engine = make_engine(s)
                rclient = make_redis(s)
                w = bootstrap_world(engine, rclient, s)
                p1, p2 = w['p1'], w['p2']

                now = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
                old_ts = now - timedelta(days=95)
                fresh_ts = now - timedelta(days=5)

                # Seed old + fresh history rows in p1 (not held) and p2 (held).
                h_old_1, h_fresh_1 = uuid.uuid4(), uuid.uuid4()
                h_old_2 = uuid.uuid4()
                for cred, hid, ts in (
                    (w['cred_p1'], h_old_1, old_ts),
                    (w['cred_p1'], h_fresh_1, fresh_ts),
                    (w['cred_p2'], h_old_2, old_ts),
                ):
                    persist_proxy_history_begin_batch(
                        engine, s, cred=cred, rclient=rclient, now=ts,
                        items=[{
                            'history_id': hid, 'protocol': 'http/1.1', 'method': 'GET',
                            'scheme': 'https', 'host': 'ret.example', 'port': 443,
                            'raw_url': 'https://ret.example/r', 'request_headers': [],
                            'request_body_b64': base64.b64encode(b'RetentionPayload').decode(),
                            'request_truncated': False, 'tls_version': 'TLSv1.3', 'scope_rule_id': None, 'authz_id': None, 'lab_override': False,
                        }],
                    )

                # Seed intercept items in p1 and p2: (a) dropped >24h (body nulled, meta kept), (b) dropped >7d (meta deleted), (c) held (untouched).
                def seed_ic(pid, status, body_after, meta_after):
                    iid = uuid.uuid4()
                    with engine.begin() as conn:
                        set_rls_context(conn, platform_role='admin')
                        key_id = conn.execute(text("SELECT key_id FROM public.encryption_keys WHERE scope = 'project' AND project_id = CAST(:p AS uuid) LIMIT 1"), {'p': str(pid)}).scalar_one()
                        conn.execute(
                            text(
                                "INSERT INTO public.intercept_items ("
                                "id, project_id, user_id, item_kind, status, method, target_host, target_port, scheme, "
                                "url_redacted, scope_hash_at_capture, key_id, encrypted_payload, payload_sha256, payload_size_bytes, "
                                "created_at, expires_at, body_purge_after, metadata_purge_after) VALUES ("
                                "CAST(:id AS uuid), CAST(:p AS uuid), CAST(:u AS uuid), 'http_request', :st, 'GET', 'ret.example', 443, 'https', "
                                "'https://ret.example/ic', repeat('a', 64), :kid, decode('aabbcc', 'hex'), repeat('b', 64), 3, "
                                ":cat, :eat, :bpa, :mpa)"
                            ),
                            {
                                'id': str(iid), 'p': str(pid), 'u': str(w['tester']['user_id']), 'st': status,
                                'kid': key_id, 'cat': now - timedelta(days=10), 'eat': now - timedelta(days=9),
                                'bpa': body_after, 'mpa': meta_after,
                            },
                        )
                    return iid

                ic_p1_24h = seed_ic(p1, 'dropped', now - timedelta(hours=1), now + timedelta(days=5))
                ic_p1_7d = seed_ic(p1, 'expired_dropped', now - timedelta(days=6), now - timedelta(hours=1))
                ic_p1_held = seed_ic(p1, 'held', now - timedelta(days=5), now - timedelta(days=5))

                set_legal_hold(engine, actor=w['admin']['session'], project_id=p2, enabled=True, reason='preserve')
                ic_p2_7d = seed_ic(p2, 'dropped', now - timedelta(days=6), now - timedelta(hours=1))

                summary = run_history_retention_purge(engine, rclient, s, now=now)
                assert summary['skipped_legal_hold'] >= 1, summary

                with engine.begin() as conn:
                    set_rls_context(conn, platform_role='admin')
                    p1_h = {str(r[0]) for r in conn.execute(text("SELECT id FROM public.proxy_history WHERE project_id = CAST(:p AS uuid)"), {'p': str(p1)}).all()}
                    p2_h = {str(r[0]) for r in conn.execute(text("SELECT id FROM public.proxy_history WHERE project_id = CAST(:p AS uuid)"), {'p': str(p2)}).all()}
                    assert str(h_old_1) not in p1_h and str(h_fresh_1) in p1_h, p1_h
                    assert str(h_old_2) in p2_h, 'legal_hold did not pause history retention purge!'

                    r_24h = conn.execute(text("SELECT encrypted_payload, payload_sha256, key_id FROM public.intercept_items WHERE id = CAST(:i AS uuid)"), {'i': str(ic_p1_24h)}).one()
                    assert r_24h.encrypted_payload is None and r_24h.payload_sha256 is None and r_24h.key_id is None, r_24h
                    assert conn.execute(text("SELECT count(*) FROM public.intercept_items WHERE id = CAST(:i AS uuid)"), {'i': str(ic_p1_7d)}).scalar_one() == 0
                    assert conn.execute(text("SELECT encrypted_payload FROM public.intercept_items WHERE id = CAST(:i AS uuid)"), {'i': str(ic_p1_held)}).scalar_one() is not None
                    assert conn.execute(text("SELECT encrypted_payload FROM public.intercept_items WHERE id = CAST(:i AS uuid)"), {'i': str(ic_p2_7d)}).scalar_one() is not None, 'legal_hold did not pause intercept purge!'

                    aud_cnt = conn.execute(text("SELECT count(*) FROM public.audit_events WHERE project_id = CAST(:p AS uuid) AND action = 'retention.purge_completed'"), {'p': str(p1)}).scalar_one()
                    assert aud_cnt == 1
            print('TASK9_TEST04_OK')
            """
        )
        proc = _run_in_backend(code)
        self.assertIn("TASK9_TEST04_OK", proc.stdout)

    def test_05_100k_row_search_benchmark_p95_under_500ms(self) -> None:
        code = _HARNESS_PREAMBLE + textwrap.dedent(
            """
            import statistics
            from app.services.history import search_history

            with tempfile.TemporaryDirectory() as td:
                hist_dir = Path(td) / 'history'
                evid_dir = Path(td) / 'evidence'
                hist_dir.mkdir(mode=0o700); evid_dir.mkdir(mode=0o700)
                s = make_settings(hist_dir, evid_dir)
                engine = make_engine(s)
                rclient = make_redis(s)
                w = bootstrap_world(engine, rclient, s)
                p_bench = uuid.UUID(create_project(engine, actor=w['admin']['session'], slug=f'pb-{uuid.uuid4().hex[:8]}', name='Bench100k', description='d', actor_ip='127.0.0.1', user_agent='test')['project_id'])
                add_project_member(engine, actor=w['admin']['session'], project_id=p_bench, target_user_id=w['tester']['user_id'], role='tester')

                # Ensure a project DEK key_id exists for FK.
                with engine.begin() as conn:
                    set_rls_context(conn, platform_role='admin')
                    from app.storage.evidence import get_or_create_project_dek
                    key_id, _dek = get_or_create_project_dek(conn, s.kek, p_bench)
                    # Bulk-insert 100,000 realistic history rows into temp DB project.
                    conn.execute(
                        text(
                            \"\"\"
                            INSERT INTO public.proxy_history (
                                id, project_id, user_id, protocol, method, scheme, host, port,
                                path_redacted, url_redacted, status_code, mime_type, duration_ms,
                                request_bytes, response_bytes, encrypted_bytes, key_id,
                                request_preview_redacted, response_preview_redacted,
                                search_text_redacted, captured_at, expires_at
                            )
                            SELECT
                                pg_catalog.gen_random_uuid(),
                                CAST(:pid AS pg_catalog.uuid),
                                CAST(:uid AS pg_catalog.uuid),
                                CASE WHEN (g % 5 = 0) THEN 'h2' ELSE 'http/1.1' END,
                                (ARRAY['GET','POST','PUT','DELETE'])[1 + (g % 4)],
                                'https',
                                'svc' || (g % 20) || '.bench.example',
                                443,
                                '/api/v1/resource/' || g,
                                'https://svc' || (g % 20) || '.bench.example/api/v1/resource/' || g,
                                (ARRAY[200,201,204,400,404,500])[1 + (g % 6)],
                                CASE WHEN (g % 3 = 0) THEN 'application/json' ELSE 'text/html' END,
                                (g % 250),
                                128,
                                512,
                                640,
                                CAST(:kid AS pg_catalog.text),
                                'req preview item ' || g,
                                CASE WHEN (g % 500 = 0) THEN 'rareneedle invoice approved' ELSE 'ok standard body ' || (g % 100) END,
                                CASE WHEN (g % 500 = 0) THEN 'rareneedle invoice approved token_[REDACTED:hmac]' ELSE 'standard catalog page ' || (g % 100) END,
                                pg_catalog.now() - ((100000 - g) || ' milliseconds')::pg_catalog.interval,
                                pg_catalog.now() + interval '90 days'
                            FROM pg_catalog.generate_series(1, 100000) AS g
                            \"\"\"
                        ),
                        {'pid': str(p_bench), 'uid': str(w['tester']['user_id']), 'kid': key_id},
                    )
                with engine.connect().execution_options(isolation_level='AUTOCOMMIT') as aconn:
                    aconn.execute(text('ANALYZE public.proxy_history;'))

                with engine.begin() as conn:
                    set_rls_context(conn, user_id=w['tester']['user_id'], project_id=p_bench, platform_role='standard', project_role='tester')
                    plan = '\\n'.join(r[0] for r in conn.execute(
                        text(
                            "EXPLAIN SELECT id FROM public.proxy_history "
                            "WHERE project_id = CAST(:pid AS uuid) "
                            "AND search_tsv @@ pg_catalog.websearch_to_tsquery('simple', 'rareneedle') "
                            "ORDER BY captured_at DESC, seq_no DESC LIMIT 50"
                        ),
                        {'pid': str(p_bench)},
                    ).all())
                    print('EXPLAIN_PLAN:', plan)
                    assert 'Seq Scan' not in plan, plan
                    assert any(idx in plan for idx in ('ix_proxy_history_tsv', 'ix_proxy_history_cursor', 'Bitmap')), plan

                # Warm up once, then measure 40 search + filter + cursor + zero-match queries.
                warm = search_history(engine, actor=w['tester']['session'], project_id=p_bench, q='rareneedle', limit=50)
                assert len(warm['items']) == 50 and warm['has_more'] is True
                zero = search_history(engine, actor=w['tester']['session'], project_id=p_bench, q='zzznomatch999', limit=50)
                assert len(zero['items']) == 0

                lat_ms = []
                for i in range(40):
                    t0 = time.perf_counter()
                    if i % 5 == 0:
                        res = search_history(engine, actor=w['tester']['session'], project_id=p_bench, q='rareneedle', limit=50)
                        assert len(res['items']) == 50
                    elif i % 5 == 1:
                        res = search_history(engine, actor=w['tester']['session'], project_id=p_bench, q='rareneedle', status_code=200, limit=50)
                    elif i % 5 == 2:
                        res = search_history(engine, actor=w['tester']['session'], project_id=p_bench, host='svc3.bench.example', status_min=400, status_max=599, limit=50)
                        assert len(res['items']) == 50
                    elif i % 5 == 3:
                        res = search_history(engine, actor=w['tester']['session'], project_id=p_bench, q='rareneedle', cursor=warm['next_cursor'], limit=50)
                        assert len(res['items']) == 50
                    else:
                        res = search_history(engine, actor=w['tester']['session'], project_id=p_bench, q='zzznomatch999', limit=50)
                        assert len(res['items']) == 0
                    lat_ms.append((time.perf_counter() - t0) * 1000.0)

                lat_sorted = sorted(lat_ms)
                p50 = statistics.median(lat_sorted)
                p95 = lat_sorted[int(len(lat_sorted) * 0.95) - 1]
                p99 = lat_sorted[-1]
                print(f'BENCH_100K_SEARCH p50={p50:.2f}ms p95={p95:.2f}ms max={p99:.2f}ms')
                assert p95 <= 500.0, f'100k search p95={p95:.2f}ms exceeded 500ms SLA'
            print('TASK9_TEST05_OK')
            """
        )
        proc = _run_in_backend(code, timeout=300)
        for line in proc.stdout.splitlines():
            if "BENCH_100K_SEARCH" in line:
                print(line, flush=True)
        self.assertIn("TASK9_TEST05_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
