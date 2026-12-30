"""Integration tests for Phase 2 Task 4: project CA lifecycle, encryption binding, PAC, and invalid-upstream-TLS."""

from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TEST_DB = "breachlab_p2t4_test"


def _run(cmd: list[str], *, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=str(ROOT), input=input_text, capture_output=True, text=True, check=False)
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


def _run_in_backend(code: str) -> subprocess.CompletedProcess[str]:
    return _run(["docker", "compose", "exec", "-T", "-e", f"POSTGRES_DB={TEST_DB}", "backend", "python", "-c", code])


def _harness(body: str) -> str:
    return f"""
import asyncio, hashlib, io, json, logging, threading, time, urllib.error, urllib.request, uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
import redis, uvicorn, websockets
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import text
from app.config import Settings
from app.crypto.envelope import CryptoError
from app.crypto.passwords import hash_password
from app.db.rls import set_rls_context
from app.db.session import DatabaseConfig, build_engine
from app.main import create_app
from app.schemas.errors import AppError
from app.services.audit import AuditWriteError
from app.services.project_ca import (
    CA_EVENTS_CHANNEL,
    CA_ROOT_KEY_BITS,
    CA_ROOT_VALIDITY_DAYS,
    decrypt_project_ca_material,
    get_project_ca,
)
from app.services.sessions import create_session, utc_now

settings = Settings.load()
test_settings = Settings(
    env='test',
    role='api',
    allowed_origins=settings.allowed_origins,
    dev_allow_insecure_localhost=False,
    postgres_host=settings.postgres_host,
    postgres_port=settings.postgres_port,
    postgres_db='{TEST_DB}',
    postgres_user=settings.postgres_user,
    postgres_password=settings.postgres_password,
    redis_host=settings.redis_host,
    redis_port=settings.redis_port,
    redis_username=settings.redis_username,
    redis_password=settings.redis_password,
    kek=settings.kek,
    audit_hmac_key=settings.audit_hmac_key,
    session_hash_salt=settings.session_hash_salt,
    platform_self_hosts=settings.platform_self_hosts,
    platform_reserved_cidrs=settings.platform_reserved_cidrs,
    evidence_storage_dir=settings.evidence_storage_dir,
    allow_single_approver_self_approval=False,
    proxy_listen_host='127.0.0.1',
    proxy_listen_port=8888,
)
engine = build_engine(DatabaseConfig(settings.postgres_host, settings.postgres_port, '{TEST_DB}', settings.postgres_user, settings.postgres_password))
r_app = redis.Redis(host=settings.redis_host, port=settings.redis_port, username=settings.redis_username, password=settings.redis_password, decode_responses=True, socket_timeout=3.0)
origin = settings.allowed_origins[0]

def start_srv(app, port):
    cfg = uvicorn.Config(app, host='127.0.0.1', port=port, log_level='warning')
    srv = uvicorn.Server(cfg)
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    for _ in range(50):
        if srv.started: return srv, th
        time.sleep(0.05)
    raise RuntimeError('server failed to start')

def stop_srv(srv, th):
    srv.should_exit = True
    th.join(timeout=5.0)

def req_raw(port, method, path, *, headers=None, payload=None):
    hdrs = dict(headers or {{}})
    data = None
    if payload is not None:
        data = json.dumps(payload).encode('utf-8')
        hdrs['Content-Type'] = 'application/json'
    r = urllib.request.Request(f'http://127.0.0.1:{{port}}{{path}}', data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            return resp.status, resp.read(), dict(resp.headers.items())
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers.items())

def req(port, method, path, *, headers=None, payload=None):
    st, raw, hdrs = req_raw(port, method, path, headers=headers, payload=payload)
    try:
        body = json.loads(raw.decode('utf-8')) if raw else {{}}
    except Exception:
        body = {{'raw': raw.decode('utf-8', errors='replace')}}
    return st, body, hdrs

def create_enrolled_user(email, platform_role='standard', *, step_up_age_s=0):
    pw = 'Str0ng-P@ssw0rd-' + uuid.uuid4().hex[:8]
    with engine.begin() as conn:
        set_rls_context(conn, platform_role='admin')
        uid = uuid.uuid4()
        conn.execute(
            text("INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES (:id, :e, :h, :r, 'active')"),
            {{'id': str(uid), 'e': email, 'h': hash_password(pw), 'r': platform_role}},
        )
        now = utc_now()
        step_at = now - timedelta(seconds=step_up_age_s) if step_up_age_s is not None else None
        issued = create_session(
            conn, r_app, user_id=uid, platform_role=platform_role, state='active',
            salt=settings.session_hash_salt, ip_address='127.0.0.1', user_agent='test',
            mfa_verified_at=now, step_up_at=step_at,
        )
    hdrs = {{
        'Cookie': f'__Host-bl_session={{issued.session_token}}',
        'X-CSRF-Token': issued.csrf_token,
        'Origin': origin,
    }}
    return uid, hdrs, issued.session_token, issued.csrf_token

def setup_project(port, h_adm, slug, members):
    st, p, _ = req(port, 'POST', '/api/v1/projects', headers=h_adm, payload={{'slug': slug, 'name': f'Proj {{slug}}'}})
    assert st == 201, (st, p)
    pid = p['project_id']
    for uid, role in members:
        sm, _, _ = req(port, 'POST', f'/api/v1/projects/{{pid}}/members', headers=h_adm, payload={{'user_id': str(uid), 'role': role}})
        assert sm == 201
    return pid

try:
{body}
finally:
    r_app.close()
    engine.dispose()
"""


class ProjectCaPacAndTlsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _psql_super(
            f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{TEST_DB}' AND pid <> pg_backend_pid();"
            f" DROP DATABASE IF EXISTS {TEST_DB};"
            f" CREATE DATABASE {TEST_DB};",
            db="postgres",
        )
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
            f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{TEST_DB}' AND pid <> pg_backend_pid();"
            f" DROP DATABASE IF EXISTS {TEST_DB};",
            db="postgres",
            check=False,
        )

    def test_01_rbac_cross_project_404_private_key_never_leaked_and_cert_formats(self) -> None:
        body = """
    buf = io.StringIO()
    handler = logging.StreamHandler(buf)
    root_log = logging.getLogger()
    root_log.addHandler(handler)
    srv, th = start_srv(create_app(settings_override=test_settings), 18141)
    try:
        adm, h_adm, _, _ = create_enrolled_user('ca1-adm@test.local', 'admin', step_up_age_s=0)
        aud, h_aud, _, _ = create_enrolled_user('ca1-aud@test.local', 'auditor', step_up_age_s=0)
        own, h_own, _, _ = create_enrolled_user('ca1-own@test.local', 'standard', step_up_age_s=0)
        tst, h_tst, _, _ = create_enrolled_user('ca1-tst@test.local', 'standard', step_up_age_s=0)
        vwr, h_vwr, _, _ = create_enrolled_user('ca1-vwr@test.local', 'standard', step_up_age_s=0)
        non, h_non, _, _ = create_enrolled_user('ca1-non@test.local', 'standard', step_up_age_s=0)

        pid_a = setup_project(18141, h_adm, 'ca-rbac-a', [(own, 'project_owner'), (tst, 'tester'), (vwr, 'viewer')])
        pid_b = setup_project(18141, h_adm, 'ca-rbac-b', [])

        # Unauthenticated -> 401 on every endpoint.
        for meth, path in (
            ('GET', f'/api/v1/projects/{pid_a}/ca'),
            ('POST', f'/api/v1/projects/{pid_a}/ca'),
            ('GET', f'/api/v1/projects/{pid_a}/ca/download?format=pem'),
            ('POST', f'/api/v1/projects/{pid_a}/ca/rotate'),
            ('GET', f'/api/v1/projects/{pid_a}/proxy/pac'),
            ('GET', f'/api/v1/projects/{pid_a}/proxy/tls-settings'),
            ('PUT', f'/api/v1/projects/{pid_a}/proxy/tls-settings'),
        ):
            assert req(18141, meth, path)[0] == 401, (meth, path)

        # Non-member / cross-project -> 404 everywhere.
        for meth, path, pl in (
            ('GET', f'/api/v1/projects/{pid_a}/ca', None),
            ('POST', f'/api/v1/projects/{pid_a}/ca', None),
            ('GET', f'/api/v1/projects/{pid_a}/ca/download?format=pem', None),
            ('POST', f'/api/v1/projects/{pid_a}/ca/rotate', None),
            ('GET', f'/api/v1/projects/{pid_a}/proxy/pac', None),
            ('GET', f'/api/v1/projects/{pid_a}/proxy/tls-settings', None),
            ('PUT', f'/api/v1/projects/{pid_a}/proxy/tls-settings', {'allow_invalid_upstream_tls': True, 'reason': 'x'}),
        ):
            assert req(18141, meth, path, headers=h_non, payload=pl)[0] == 404, (meth, path)

        # Generate denied for Tester, Viewer, Auditor; allowed for Project Owner.
        for h in (h_tst, h_vwr, h_aud):
            assert req(18141, 'POST', f'/api/v1/projects/{pid_a}/ca', headers=h)[0] == 403
        st_gen, d_gen, _ = req(18141, 'POST', f'/api/v1/projects/{pid_a}/ca', headers=h_own)
        assert st_gen == 201 and d_gen['ca']['algorithm'] == 'RSA-3072', (st_gen, d_gen)
        assert 'private' not in json.dumps(d_gen).lower() and 'encrypted_private_key' not in json.dumps(d_gen).lower()
        assert d_gen['ca']['days_remaining'] >= 364 and d_gen['ca']['expires_soon'] is False

        # Decrypt in-process strictly to assert the private key never leaks anywhere!
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin', project_id=uuid.UUID(pid_a))
            mat = decrypt_project_ca_material(conn, kek=settings.kek, project_id=uuid.UUID(pid_a))
        priv_pem_text = mat['private_key_pem'].decode('ascii')
        priv_marker = priv_pem_text.splitlines()[1][:32]

        # Read & download matrix: Admin, PO, Tester allowed; Viewer & Auditor denied (403).
        for h in (h_adm, h_own, h_tst):
            st_g, d_g, _ = req(18141, 'GET', f'/api/v1/projects/{pid_a}/ca', headers=h)
            assert st_g == 200 and priv_marker not in json.dumps(d_g) and 'PRIVATE KEY' not in json.dumps(d_g)
            for fmt, exp_ct in (('pem', 'application/x-pem-file'), ('crt', 'application/x-x509-ca-cert'), ('der', 'application/pkix-cert')):
                st_d, raw_d, hdrs_d = req_raw(18141, 'GET', f'/api/v1/projects/{pid_a}/ca/download?format={fmt}', headers=h)
                assert st_d == 200, (fmt, st_d)
                assert hdrs_d.get('x-content-type-options') == 'nosniff' or hdrs_d.get('X-Content-Type-Options') == 'nosniff'
                assert 'attachment;' in (hdrs_d.get('content-disposition') or hdrs_d.get('Content-Disposition') or '')
                assert b'PRIVATE KEY' not in raw_d and priv_marker.encode('ascii') not in raw_d
                parsed = x509.load_der_x509_certificate(raw_d) if fmt == 'der' else x509.load_pem_x509_certificate(raw_d)
                pub = parsed.public_key()
                assert isinstance(pub, rsa.RSAPublicKey) and pub.key_size == CA_ROOT_KEY_BITS
                assert parsed.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True
                assert (parsed.not_valid_after_utc - parsed.not_valid_before_utc) == timedelta(days=CA_ROOT_VALIDITY_DAYS)
                assert hashlib.sha256(parsed.public_bytes(serialization.Encoding.DER)).hexdigest() == d_gen['ca']['cert_fingerprint_sha256']

        for h in (h_vwr, h_aud):
            assert req(18141, 'GET', f'/api/v1/projects/{pid_a}/ca', headers=h)[0] == 403
            assert req(18141, 'GET', f'/api/v1/projects/{pid_a}/ca/download?format=pem', headers=h)[0] == 403
            assert req(18141, 'POST', f'/api/v1/projects/{pid_a}/ca/rotate', headers=h)[0] == 403
            assert req(18141, 'GET', f'/api/v1/projects/{pid_a}/proxy/pac', headers=h)[0] == 403

        # Tester cannot rotate CA.
        assert req(18141, 'POST', f'/api/v1/projects/{pid_a}/ca/rotate', headers=h_tst)[0] == 403
        # Bad download format -> 422.
        assert req(18141, 'GET', f'/api/v1/projects/{pid_a}/ca/download?format=pfx', headers=h_own)[0] == 422
        # Cross-project download on Project B (no CA) -> 404.
        assert req(18141, 'GET', f'/api/v1/projects/{pid_b}/ca/download?format=pem', headers=h_adm)[0] == 404

        # Check logs & audit metadata contain zero private key material.
        assert 'PRIVATE KEY' not in buf.getvalue() and priv_marker not in buf.getvalue()
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            meta_dump = json.dumps(conn.execute(text("SELECT metadata FROM public.audit_events WHERE action LIKE 'ca.%'")).scalars().all())
        assert 'PRIVATE KEY' not in meta_dump and priv_marker not in meta_dump

        # Verify 30-day expiry warning flag.
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin', project_id=uuid.UUID(pid_a))
            conn.execute(text("UPDATE public.project_cas SET not_after = now() + interval '20 days' WHERE project_id = :p"), {'p': pid_a})
        st_warn, d_warn, _ = req(18141, 'GET', f'/api/v1/projects/{pid_a}/ca', headers=h_own)
        assert st_warn == 200 and d_warn['ca']['expires_soon'] is True and d_warn['ca']['days_remaining'] <= 20
        print('PASS')
    finally:
        root_log.removeHandler(handler)
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_02_encryption_binding_race_step_up_rotation_audit_rollback_and_lifecycle(self) -> None:
        body = """
    srv, th = start_srv(create_app(settings_override=test_settings), 18142)
    try:
        adm, h_adm, _, _ = create_enrolled_user('ca2-adm@test.local', 'admin', step_up_age_s=0)
        own, h_own, _, _ = create_enrolled_user('ca2-own@test.local', 'standard', step_up_age_s=0)
        own_stale, h_own_stale, _, _ = create_enrolled_user('ca2-own-stale@test.local', 'standard', step_up_age_s=900)
        pid_a = setup_project(18142, h_adm, 'ca-life-a', [(own, 'project_owner'), (own_stale, 'project_owner')])
        pid_b = setup_project(18142, h_adm, 'ca-life-b', [])

        # 1. Simultaneous generate race -> strictly 1 succeeds (201), others 409, DB has strictly 1 active CA.
        bar = threading.Barrier(6)
        gen_codes = []
        lock = threading.Lock()
        def do_gen():
            bar.wait(timeout=5.0)
            st, _, _ = req(18142, 'POST', f'/api/v1/projects/{pid_a}/ca', headers=h_own)
            with lock: gen_codes.append(st)
        ths = [threading.Thread(target=do_gen) for _ in range(6)]
        for t in ths: t.start()
        for t in ths: t.join(timeout=15.0)
        assert sorted(gen_codes) == [201, 409, 409, 409, 409, 409], gen_codes

        # 2. Encrypted key binding: copying Project A ciphertext to Project B (or tampering 1 byte) fails closed!
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin', project_id=uuid.UUID(pid_a))
            row_a = conn.execute(text("SELECT id, key_id, cert_pem, cert_fingerprint_sha256, encrypted_private_key, not_before, not_after FROM public.project_cas WHERE project_id = :p AND status = 'active'"), {'p': pid_a}).one()
        # Generate CA in Project B so Project B has its own DEK.
        assert req(18142, 'POST', f'/api/v1/projects/{pid_b}/ca', headers=h_adm)[0] == 201
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin', project_id=uuid.UUID(pid_b))
            row_b = conn.execute(text("SELECT id, key_id, encrypted_private_key FROM public.project_cas WHERE project_id = :p AND status = 'active'"), {'p': pid_b}).one()
            # Swap Project A's ciphertext into Project B's row (must fail AAD + DEK check).
            conn.execute(text("UPDATE public.project_cas SET encrypted_private_key = :ct WHERE id = :id"), {'ct': bytes(row_a.encrypted_private_key), 'id': row_b.id})
            try:
                decrypt_project_ca_material(conn, kek=settings.kek, project_id=uuid.UUID(pid_b))
                raise AssertionError('Cross-project CA ciphertext MUST fail decryption')
            except AppError as exc:
                assert exc.status_code == 503
            # Restore Project B ciphertext, then flip 1 byte in Project B ciphertext.
            tampered = bytearray(bytes(row_b.encrypted_private_key)); tampered[-1] ^= 0x01
            conn.execute(text("UPDATE public.project_cas SET encrypted_private_key = :ct WHERE id = :id"), {'ct': bytes(tampered), 'id': row_b.id})
            try:
                decrypt_project_ca_material(conn, kek=settings.kek, project_id=uuid.UUID(pid_b))
                raise AssertionError('Tampered CA ciphertext MUST fail decryption')
            except AppError as exc:
                assert exc.status_code == 503
            # Restore valid Project B ciphertext.
            conn.execute(text("UPDATE public.project_cas SET encrypted_private_key = :ct WHERE id = :id"), {'ct': bytes(row_b.encrypted_private_key), 'id': row_b.id})

        # 3. Rotation requires fresh step-up.
        st_stale, d_stale, _ = req(18142, 'POST', f'/api/v1/projects/{pid_a}/ca/rotate', headers=h_own_stale)
        assert st_stale == 403 and d_stale['error_code'] == 'STEP_UP_REQUIRED', (st_stale, d_stale)

        # 4. Subscribe to ca:events, rotate once -> publishes eviction event within <= 5 s.
        ps = r_app.pubsub()
        ps.subscribe(CA_EVENTS_CHANNEL)
        ps.get_message(timeout=1.0)
        t0 = time.monotonic()
        st_rot, d_rot, _ = req(18142, 'POST', f'/api/v1/projects/{pid_a}/ca/rotate', headers=h_own)
        assert st_rot == 200 and d_rot['rotated_previous_ca_id'] == str(row_a.id)
        assert d_rot['ca']['ca_id'] != str(row_a.id)
        ca_ev = None
        while time.monotonic() - t0 < 5.0:
            m = ps.get_message(ignore_subscribe_messages=True, timeout=0.5)
            if m and m['type'] == 'message':
                parsed = json.loads(m['data'])
                if parsed.get('type') == 'ca_rotated' and parsed.get('project_id') == pid_a:
                    ca_ev = parsed; break
        ps.close()
        assert ca_ev is not None and ca_ev['new_ca_id'] == d_rot['ca']['ca_id']

        # 5. Simultaneous rotate race -> strictly 1 active CA left, all old marked rotated.
        bar2 = threading.Barrier(6)
        rot_codes = []
        def do_rot():
            bar2.wait(timeout=5.0)
            st, _, _ = req(18142, 'POST', f'/api/v1/projects/{pid_a}/ca/rotate', headers=h_own)
            with lock: rot_codes.append(st)
        ths = [threading.Thread(target=do_rot) for _ in range(6)]
        for t in ths: t.start()
        for t in ths: t.join(timeout=15.0)
        assert all(c == 200 for c in rot_codes), rot_codes
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin', project_id=uuid.UUID(pid_a))
            active_cnt = conn.execute(text("SELECT count(*) FROM public.project_cas WHERE project_id = :p AND status = 'active'"), {'p': pid_a}).scalar_one()
            total_cnt = conn.execute(text("SELECT count(*) FROM public.project_cas WHERE project_id = :p"), {'p': pid_a}).scalar_one()
            active_id_before_rb = str(conn.execute(text("SELECT id FROM public.project_cas WHERE project_id = :p AND status = 'active'"), {'p': pid_a}).scalar_one())
        assert active_cnt == 1 and total_cnt == 8, (active_cnt, total_cnt)

        # 6. Audit write failure rolls back rotate AND download!
        with patch('app.services.project_ca.append_audit_event', side_effect=AuditWriteError('sim')):
            st_rb, d_rb, _ = req(18142, 'POST', f'/api/v1/projects/{pid_a}/ca/rotate', headers=h_own)
            assert st_rb == 503 and d_rb['error_code'] == 'AUDIT_UNAVAILABLE'
            st_dl_rb, d_dl_rb, _ = req(18142, 'GET', f'/api/v1/projects/{pid_a}/ca/download?format=pem', headers=h_own)
            assert st_dl_rb == 503 and d_dl_rb['error_code'] == 'AUDIT_UNAVAILABLE'
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin', project_id=uuid.UUID(pid_a))
            active_id_after_rb = str(conn.execute(text("SELECT id FROM public.project_cas WHERE project_id = :p AND status = 'active'"), {'p': pid_a}).scalar_one())
            assert active_id_after_rb == active_id_before_rb

        # 7. Archived project blocks generate/rotate/tls-settings (409); soft-deleted returns 404 everywhere.
        pid_arch = setup_project(18142, h_adm, 'ca-arch-c', [(own, 'project_owner')])
        assert req(18142, 'POST', f'/api/v1/projects/{pid_arch}/archive', headers=h_adm)[0] == 200
        assert req(18142, 'POST', f'/api/v1/projects/{pid_arch}/ca', headers=h_own)[0] == 409
        assert req(18142, 'POST', f'/api/v1/projects/{pid_arch}/ca/rotate', headers=h_own)[0] == 409
        assert req(18142, 'PUT', f'/api/v1/projects/{pid_arch}/proxy/tls-settings', headers=h_own, payload={'allow_invalid_upstream_tls': True, 'reason': 'nope'})[0] == 409

        pid_del = setup_project(18142, h_adm, 'ca-del-d', [(own, 'project_owner')])
        assert req(18142, 'POST', f'/api/v1/projects/{pid_del}/ca', headers=h_own)[0] == 201
        assert req(18142, 'DELETE', f'/api/v1/projects/{pid_del}', headers=h_adm, payload={'confirm_slug': 'ca-del-d'})[0] == 200
        for meth, path in (
            ('GET', f'/api/v1/projects/{pid_del}/ca'),
            ('GET', f'/api/v1/projects/{pid_del}/ca/download?format=pem'),
            ('POST', f'/api/v1/projects/{pid_del}/ca/rotate'),
            ('GET', f'/api/v1/projects/{pid_del}/proxy/pac'),
            ('GET', f'/api/v1/projects/{pid_del}/proxy/tls-settings'),
        ):
            assert req(18142, meth, path, headers=h_adm)[0] == 404, (meth, path)
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body)).stdout)

    def test_03_pac_endpoint_and_allow_invalid_upstream_tls_default_off_step_up_audit(self) -> None:
        body = """
    srv, th = start_srv(create_app(settings_override=test_settings), 18143)
    try:
        adm, h_adm, adm_tok, adm_csrf = create_enrolled_user('ca3-adm@test.local', 'admin', step_up_age_s=0)
        aud, h_aud, _, _ = create_enrolled_user('ca3-aud@test.local', 'auditor', step_up_age_s=0)
        own, h_own, _, _ = create_enrolled_user('ca3-own@test.local', 'standard', step_up_age_s=0)
        own_stale, h_own_stale, _, _ = create_enrolled_user('ca3-stale@test.local', 'standard', step_up_age_s=900)
        tst, h_tst, tst_tok, tst_csrf = create_enrolled_user('ca3-tst@test.local', 'standard', step_up_age_s=0)
        vwr, h_vwr, _, _ = create_enrolled_user('ca3-vwr@test.local', 'standard', step_up_age_s=0)
        pid = setup_project(18143, h_adm, 'ca-pac-tls', [(own, 'project_owner'), (own_stale, 'project_owner'), (tst, 'tester'), (vwr, 'viewer')])

        # Mint a proxy credential and configure scope + pass-through.
        st_pc, d_pc, _ = req(18143, 'POST', f'/api/v1/projects/{pid}/proxy-credentials', headers=h_tst)
        assert st_pc == 201
        proxy_secret = d_pc['secret']

        st_sc, _, _ = req(18143, 'PUT', f'/api/v1/projects/{pid}/scope', headers=h_own, payload={
            'expected_version': 0,
            'rules': [
                {'rule_type': 'include', 'scheme': 'https', 'host_pattern': 'target.example', 'ports': [443, 8443], 'path_prefix': '/api'},
                {'rule_type': 'exclude', 'scheme': 'https', 'host_pattern': 'target.example', 'ports': [443], 'path_prefix': '/api/admin'},
            ],
        })
        assert st_sc == 200
        st_pt, _, _ = req(18143, 'PUT', f'/api/v1/projects/{pid}/passthrough', headers=h_own, payload={
            'rules': [{'host_pattern': 'sso.vendor.example', 'ports': [443], 'justification': 'SSO login flow'}],
        })
        assert st_pt == 200

        # PAC download contains zero credentials/tokens/secrets and returns proper headers.
        st_pac, raw_pac, hdrs_pac = req_raw(18143, 'GET', f'/api/v1/projects/{pid}/proxy/pac', headers=h_tst)
        assert st_pac == 200
        pac_text = raw_pac.decode('utf-8')
        assert 'x-ns-proxy-autoconfig' in (hdrs_pac.get('content-type') or hdrs_pac.get('Content-Type') or '').lower()
        assert 'attachment;' in (hdrs_pac.get('content-disposition') or hdrs_pac.get('Content-Disposition') or '')
        for secret in (proxy_secret, adm_tok, adm_csrf, tst_tok, tst_csrf, pid):
            assert secret not in pac_text
        assert 'PROXY 127.0.0.1:8888' in pac_text
        assert 'target.example' in pac_text and 'sso.vendor.example' in pac_text
        print('PAC_JSON:' + json.dumps(pac_text))

        # allow_invalid_upstream_tls: OFF by default!
        st_p, d_p, _ = req(18143, 'GET', f'/api/v1/projects/{pid}', headers=h_own)
        assert st_p == 200 and d_p['allow_invalid_upstream_tls'] is False
        for h in (h_adm, h_own, h_tst, h_vwr):
            st_t, d_t, _ = req(18143, 'GET', f'/api/v1/projects/{pid}/proxy/tls-settings', headers=h)
            assert st_t == 200 and d_t['allow_invalid_upstream_tls'] is False
        assert req(18143, 'GET', f'/api/v1/projects/{pid}/proxy/tls-settings', headers=h_aud)[0] == 403

        # Tester, Viewer, Auditor denied PUT; stale step-up denied (403 STEP_UP_REQUIRED).
        for h in (h_tst, h_vwr, h_aud):
            assert req(18143, 'PUT', f'/api/v1/projects/{pid}/proxy/tls-settings', headers=h, payload={'allow_invalid_upstream_tls': True, 'reason': 'lab'})[0] == 403
        st_st, d_st, _ = req(18143, 'PUT', f'/api/v1/projects/{pid}/proxy/tls-settings', headers=h_own_stale, payload={'allow_invalid_upstream_tls': True, 'reason': 'lab'})
        assert st_st == 403 and d_st['error_code'] == 'STEP_UP_REQUIRED'

        # Audit failure rolls back enabling invalid TLS.
        with patch('app.services.project_ca.append_audit_event', side_effect=AuditWriteError('sim')):
            assert req(18143, 'PUT', f'/api/v1/projects/{pid}/proxy/tls-settings', headers=h_own, payload={'allow_invalid_upstream_tls': True, 'reason': 'lab'})[0] == 503
        assert req(18143, 'GET', f'/api/v1/projects/{pid}/proxy/tls-settings', headers=h_own)[1]['allow_invalid_upstream_tls'] is False

        # Fresh step-up enables it and emits audit event (with lab_override=true) + live WS notification.
        async def ws_check():
            async with websockets.connect('ws://127.0.0.1:18143/ws', additional_headers={'Cookie': h_tst['Cookie'], 'Origin': origin}) as ws:
                await ws.send(json.dumps({'action': 'auth', 'csrf_token': h_tst['X-CSRF-Token']}))
                assert json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))['type'] == 'auth.ok'
                await ws.send(json.dumps({'action': 'subscribe', 'channel': f'project:{pid}'}))
                assert json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))['type'] == 'subscribed'

                st_en, d_en, _ = await asyncio.to_thread(
                    req, 18143, 'PUT', f'/api/v1/projects/{pid}/proxy/tls-settings',
                    headers=h_own, payload={'allow_invalid_upstream_tls': True, 'reason': 'Self-signed lab target'},
                )
                assert st_en == 200 and d_en['allow_invalid_upstream_tls'] is True
                ev = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
                assert ev == {'type': 'proxy.tls_settings_updated', 'project_id': pid, 'allow_invalid_upstream_tls': True}, ev

        asyncio.run(ws_check())
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            row = conn.execute(
                text("SELECT outcome, lab_override, metadata FROM public.audit_events WHERE action = 'project.invalid_upstream_tls_updated' AND project_id = :p"),
                {'p': pid},
            ).one()
        assert row.outcome == 'success' and row.lab_override is True and row.metadata['after'] is True
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        proc = _run_in_backend(_harness(body))
        self.assertIn("PASS", proc.stdout)
        pac_line = next(ln for ln in proc.stdout.splitlines() if ln.startswith("PAC_JSON:"))
        pac_script = json.loads(pac_line[len("PAC_JSON:") :])
        cases = [
            ("https://target.example/", "PROXY 127.0.0.1:8888"),
            ("https://target.example:8443/api/v1", "PROXY 127.0.0.1:8888"),
            ("https://target.example:9443/api/v1", "DIRECT"),
            ("http://target.example/api/v1", "DIRECT"),
            ("https://target.example/api/admin/users", "DIRECT"),
            ("https://target.example:8443/api/admin/users", "PROXY 127.0.0.1:8888"),
            ("https://sso.vendor.example/", "PROXY 127.0.0.1:8888"),
            ("https://sso.vendor.example:8443/", "DIRECT"),
            ("https://other.example/", "DIRECT"),
            ("https://target.example@evil.example/", "DIRECT"),
        ]
        js = (
            "const vm = require('node:vm');\n"
            f"const script = {json.dumps(pac_script)};\n"
            f"const cases = {json.dumps(cases)};\n"
            "const ctx = vm.createContext(Object.create(null));\n"
            "vm.runInContext(script, ctx, { timeout: 1000 });\n"
            "for (const [u, exp] of cases) {\n"
            "  const got = vm.runInContext('FindProxyForURL(' + JSON.stringify(u) + ', \"x\")', ctx, { timeout: 1000 });\n"
            "  if (got !== exp) { console.error('MISMATCH', u, got, exp); process.exit(1); }\n"
            "}\n"
            "console.log('PAC_VM_OK');\n"
        )
        vm_proc = _run(["node", "-e", js])
        self.assertIn("PAC_VM_OK", vm_proc.stdout)


if __name__ == "__main__":
    unittest.main()
