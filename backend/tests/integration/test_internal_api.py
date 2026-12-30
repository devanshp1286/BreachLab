"""Integration tests for Phase 2 Task 5: internal mTLS control-plane API & gated CA key release."""

from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TEST_DB = "breachlab_p2t5_test"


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
import base64, hashlib, http.client, io, ipaddress, json, logging, os, socket, ssl, tempfile, threading, time, uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
import redis, uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from sqlalchemy import text
from app.config import Settings
from app.crypto.passwords import hash_password
from app.db.rls import set_rls_context
from app.db.session import DatabaseConfig, build_engine
from app.internal_main import create_internal_app
from app.main import create_app
from app.schemas.errors import AppError
from app.services.audit import AuditWriteError
from app.services.budgets import sync_project_budget_to_redis
from app.services.project_ca import generate_project_ca
from app.services.proxy_credentials import mint_proxy_credential, revoke_proxy_credential
from app.services.sessions import create_session, revoke_session, utc_now

base = Settings.load()
engine = build_engine(DatabaseConfig(base.postgres_host, base.postgres_port, '{TEST_DB}', base.postgres_user, base.postgres_password))
r_app = redis.Redis(host=base.redis_host, port=base.redis_port, username=base.redis_username, password=base.redis_password, decode_responses=True, socket_timeout=3.0)
log_buf = io.StringIO()
log_handler = logging.StreamHandler(log_buf)
log_handler.setLevel(logging.DEBUG)
for lname in ('breachlab', 'breachlab.internal_api', 'breachlab.errors', 'uvicorn', 'uvicorn.error', 'uvicorn.access'):
    lg = logging.getLogger(lname)
    lg.addHandler(log_handler)
    lg.setLevel(logging.INFO)

def make_settings(hist_dir: Path, tokens: tuple[str, ...]):
    return Settings(
        env='test',
        role='internal_api',
        allowed_origins=base.allowed_origins,
        dev_allow_insecure_localhost=False,
        postgres_host=base.postgres_host,
        postgres_port=base.postgres_port,
        postgres_db='{TEST_DB}',
        postgres_user=base.postgres_user,
        postgres_password=base.postgres_password,
        redis_host=base.redis_host,
        redis_port=base.redis_port,
        redis_username=base.redis_username,
        redis_password=base.redis_password,
        kek=base.kek,
        audit_hmac_key=base.audit_hmac_key,
        session_hash_salt=base.session_hash_salt,
        platform_self_hosts=base.platform_self_hosts,
        platform_reserved_cidrs=base.platform_reserved_cidrs,
        evidence_storage_dir=base.evidence_storage_dir,
        allow_single_approver_self_approval=False,
        proxy_listen_host='127.0.0.1',
        proxy_listen_port=8888,
        proxy_control_tokens=tokens,
        history_storage_dir=hist_dir,
        internal_api_port=8001,
    )

def gen_mtls_bundle(td: Path):
    now = datetime.now(timezone.utc)
    def _ca(cn):
        k = ec.generate_private_key(ec.SECP256R1())
        n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
             .not_valid_after(now + timedelta(days=2))
             .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
             .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
             .sign(k, hashes.SHA256()))
        return c, k
    def _leaf(ca_c, ca_k, cn, eku, sans=()):
        k = ec.generate_private_key(ec.SECP256R1())
        b = (x509.CertificateBuilder()
             .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
             .issuer_name(ca_c.subject).public_key(k.public_key())
             .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
             .not_valid_after(now + timedelta(days=1))
             .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
             .add_extension(x509.ExtendedKeyUsage([eku]), critical=False))
        if sans:
            b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
        return b.sign(ca_k, hashes.SHA256()), k
    def _write(path, obj, is_key=False):
        data = obj.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()) if is_key else obj.public_bytes(serialization.Encoding.PEM)
        path.write_bytes(data)
        return str(path)

    ca_c, ca_k = _ca('Test Internal CA')
    rogue_c, rogue_k = _ca('Rogue CA')
    srv_c, srv_k = _leaf(ca_c, ca_k, 'localhost', ExtendedKeyUsageOID.SERVER_AUTH, [x509.DNSName('localhost'), x509.IPAddress(ipaddress.IPv4Address('127.0.0.1'))])
    cli_c, cli_k = _leaf(ca_c, ca_k, 'breachlab-mitmproxy', ExtendedKeyUsageOID.CLIENT_AUTH)
    bad_cli_c, bad_cli_k = _leaf(rogue_c, rogue_k, 'rogue-client', ExtendedKeyUsageOID.CLIENT_AUTH)
    return {{
        'ca': _write(td / 'ca.pem', ca_c),
        'srv_c': _write(td / 'srv.pem', srv_c),
        'srv_k': _write(td / 'srv.key', srv_k, True),
        'cli_c': _write(td / 'cli.pem', cli_c),
        'cli_k': _write(td / 'cli.key', cli_k, True),
        'bad_cli_c': _write(td / 'bad_cli.pem', bad_cli_c),
        'bad_cli_k': _write(td / 'bad_cli.key', bad_cli_k, True),
    }}

def start_srv(app, port, mtls=None):
    kw = dict(host='127.0.0.1', port=port, log_level='info', access_log=True)
    if mtls:
        kw.update(
            ssl_certfile=mtls['srv_c'],
            ssl_keyfile=mtls['srv_k'],
            ssl_ca_certs=mtls['ca'],
            ssl_cert_reqs=ssl.CERT_REQUIRED,
            ssl_ciphers='ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:DHE+CHACHA20',
        )
    cfg = uvicorn.Config(app, **kw)
    srv = uvicorn.Server(cfg)
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    for _ in range(80):
        if srv.started:
            return srv, th
        time.sleep(0.05)
    raise RuntimeError('uvicorn failed to start')

def stop_srv(srv, th):
    srv.should_exit = True
    th.join(timeout=5.0)

def client_ctx(mtls, *, use_client_cert=True, bad_cert=False, min_ver=ssl.TLSVersion.TLSv1_2, max_ver=None):
    ctx = ssl.create_default_context(cafile=mtls['ca'])
    ctx.minimum_version = min_ver
    if max_ver is not None:
        ctx.maximum_version = max_ver
    if use_client_cert:
        if bad_cert:
            ctx.load_cert_chain(mtls['bad_cli_c'], mtls['bad_cli_k'])
        else:
            ctx.load_cert_chain(mtls['cli_c'], mtls['cli_k'])
    return ctx

def req_mtls(port, ctx, method, path, *, headers=None, body=None, chunked=False):
    conn = http.client.HTTPSConnection('127.0.0.1', port, context=ctx, timeout=5)
    hdrs = dict(headers or {{}})
    if isinstance(body, (dict, list)):
        raw = json.dumps(body).encode('utf-8')
        hdrs.setdefault('Content-Type', 'application/json')
    elif isinstance(body, (bytes, bytearray)):
        raw = bytes(body)
    elif isinstance(body, str):
        raw = body.encode('utf-8')
    else:
        raw = None
    try:
        if chunked and raw is not None:
            conn.putrequest(method, path)
            for k, v in hdrs.items():
                conn.putheader(k, v)
            conn.putheader('Transfer-Encoding', 'chunked')
            conn.endheaders()
            step = 65536
            for i in range(0, len(raw), step):
                part = raw[i:i+step]
                conn.send(f'{{len(part):x}}\\r\\n'.encode('ascii') + part + b'\\r\\n')
            conn.send(b'0\\r\\n\\r\\n')
        else:
            conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        try:
            parsed = json.loads(data.decode('utf-8'))
        except Exception:
            parsed = data.decode('utf-8', errors='replace')
        return resp.status, parsed, dict(resp.getheaders())
    finally:
        conn.close()

def req_http(port, method, path, *, headers=None):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
    try:
        conn.request(method, path, headers=dict(headers or {{}}))
        resp = conn.getresponse()
        data = resp.read()
        try:
            parsed = json.loads(data.decode('utf-8'))
        except Exception:
            parsed = data.decode('utf-8', errors='replace')
        return resp.status, parsed
    finally:
        conn.close()

created_redis_keys = []
def seed_world():
    now = utc_now()
    pw_hash = hash_password('ValidPassword!123456')
    with engine.begin() as conn:
        set_rls_context(conn, platform_role='admin')
        def _mk_user(role, label):
            uid = uuid.uuid4()
            conn.execute(text("INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES (:id, :e, :p, :r, 'active')"),
                         {{'id': str(uid), 'e': f'{{label}}-{{uid.hex[:8]}}@example.test', 'p': pw_hash, 'r': role}})
            return uid
        def _mk_proj(slug_prefix, owner_id):
            pid = uuid.uuid4()
            conn.execute(text("INSERT INTO public.projects (id, slug, name, status, scope_hash, created_by) VALUES (:id, :s, :n, 'active', :sh, :cb)"),
                         {{'id': str(pid), 's': f'{{slug_prefix}}-{{pid.hex[:8]}}', 'n': slug_prefix, 'sh': '0'*64, 'cb': str(owner_id)}})
            return pid
        admin_id = _mk_user('admin', 'adm')
        tester_a_id = _mk_user('standard', 'ta')
        tester_b_id = _mk_user('standard', 'tb')
        viewer_a_id = _mk_user('standard', 'va')
        proj_a = _mk_proj('p2t5-a', admin_id)
        proj_b = _mk_proj('p2t5-b', admin_id)
        conn.execute(text("INSERT INTO public.project_members (project_id, user_id, role) VALUES (:p, :u, 'tester')"), {{'p': str(proj_a), 'u': str(tester_a_id)}})
        conn.execute(text("INSERT INTO public.project_members (project_id, user_id, role) VALUES (:p, :u, 'tester')"), {{'p': str(proj_b), 'u': str(tester_b_id)}})
        conn.execute(text("INSERT INTO public.project_members (project_id, user_id, role) VALUES (:p, :u, 'viewer')"), {{'p': str(proj_a), 'u': str(viewer_a_id)}})
        # Seed one scope rule and one active authz in project B for cross-project FK tests.
        rule_b = uuid.uuid4()
        authz_b = uuid.uuid4()
        conn.execute(text("INSERT INTO public.scope_rules (id, project_id, rule_type, scheme, host_pattern, is_wildcard, ports, path_prefix, created_by) VALUES (:id, :pid, 'include', 'https', 'b.example', false, ARRAY[443], '/', :cb)"),
                     {{'id': str(rule_b), 'pid': str(proj_b), 'cb': str(admin_id)}})
        conn.execute(text("INSERT INTO public.authorizations (id, project_id, target_canonical, approved_scope_version, approved_scope_hash, effective_scope_version, effective_scope_hash, requester_id, requester_role, approver_id, approver_email, approver_role, start_at, expires_at, allowed_modes, status) VALUES (:id, :pid, '{{}}'::jsonb, 0, :sh, 0, :sh, :req, 'tester', :app, 'a@example.test', 'admin', :st, :ex, ARRAY['proxy'], 'active')"),
                     {{'id': str(authz_b), 'pid': str(proj_b), 'sh': '0'*64, 'req': str(tester_b_id), 'app': str(admin_id), 'st': now - timedelta(minutes=5), 'ex': now + timedelta(days=1)}})
        conn.execute(text("INSERT INTO public.kill_switch_state (scope_key, stopped) VALUES ('global', false) ON CONFLICT (scope_key) DO NOTHING"))
        conn.execute(text("INSERT INTO public.kill_switch_state (scope_key, stopped) VALUES (:pk, false) ON CONFLICT (scope_key) DO NOTHING"), {{'pk': f'project:{{proj_a}}'}})
        conn.execute(text("INSERT INTO public.kill_switch_state (scope_key, stopped) VALUES (:pk, false) ON CONFLICT (scope_key) DO NOTHING"), {{'pk': f'project:{{proj_b}}'}})
        s_admin = create_session(conn, r_app, user_id=admin_id, platform_role='admin', state='active', salt=base.session_hash_salt, mfa_verified_at=now, step_up_at=now, now=now)
        s_ta = create_session(conn, r_app, user_id=tester_a_id, platform_role='standard', state='active', salt=base.session_hash_salt, mfa_verified_at=now, now=now)
        s_tb = create_session(conn, r_app, user_id=tester_b_id, platform_role='standard', state='active', salt=base.session_hash_salt, mfa_verified_at=now, now=now)
        created_redis_keys.extend([f'sess:{{s_admin.token_hash}}', f'sess:{{s_ta.token_hash}}', f'sess:{{s_tb.token_hash}}', f'proj:{{proj_a}}:kill_switch', f'proj:{{proj_b}}:kill_switch', f'bcfg:proj:{{proj_a}}', f'bcfg:proj:{{proj_b}}'])
    from app.services.sessions import ActiveSession
    def _act(sess, uid, role):
        return ActiveSession(sess.session_id, sess.token_hash, uid, sess.csrf_token_hash, 'active', role, now, now, sess.expires_at, now, now)
    act_admin = _act(s_admin, admin_id, 'admin')
    act_ta = _act(s_ta, tester_a_id, 'standard')
    act_tb = _act(s_tb, tester_b_id, 'standard')
    sync_project_budget_to_redis(engine, r_app, project_id=proj_a)
    sync_project_budget_to_redis(engine, r_app, project_id=proj_b)
    r_app.set('global:kill_switch', '0')
    ca_a = generate_project_ca(engine, kek=base.kek, actor=act_admin, project_id=proj_a)['ca']
    ca_b = generate_project_ca(engine, kek=base.kek, actor=act_admin, project_id=proj_b)['ca']
    cred_a = mint_proxy_credential(engine, r_app, actor=act_ta, project_id=proj_a, salt=base.session_hash_salt)
    cred_b = mint_proxy_credential(engine, r_app, actor=act_tb, project_id=proj_b, salt=base.session_hash_salt)
    return {{
        'admin_id': admin_id, 'tester_a_id': tester_a_id, 'tester_b_id': tester_b_id, 'viewer_a_id': viewer_a_id,
        'proj_a': proj_a, 'proj_b': proj_b, 'rule_b': rule_b, 'authz_b': authz_b,
        'act_admin': act_admin, 'act_ta': act_ta, 'act_tb': act_tb,
        's_admin': s_admin, 's_ta': s_ta, 's_tb': s_tb,
        'ca_a': ca_a, 'ca_b': ca_b, 'cred_a': cred_a, 'cred_b': cred_b,
    }}

try:
    with tempfile.TemporaryDirectory() as _td_s:
        td = Path(_td_s)
        hist_dir = td / 'history'
        hist_dir.mkdir(mode=0o700)
        mtls = gen_mtls_bundle(td)
        w = seed_world()
{body}
finally:
    for k in created_redis_keys:
        try: r_app.delete(k)
        except Exception: pass
    r_app.close()
    engine.dispose()
"""


class InternalApiIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _psql_super(f"DROP DATABASE IF EXISTS {TEST_DB};", db="postgres")
        _psql_super(f"CREATE DATABASE {TEST_DB} OWNER migrator;", db="postgres")
        _psql_super(
            "REVOKE ALL ON SCHEMA public FROM PUBLIC; "
            "GRANT USAGE, CREATE ON SCHEMA public TO migrator, audit_chain_owner; "
            "GRANT USAGE ON SCHEMA public TO app_rw, audit_append; "
            "GRANT audit_chain_owner TO migrator;",
            db=TEST_DB,
        )
        _psql_super(f"GRANT CONNECT ON DATABASE {TEST_DB} TO migrator, app_rw, audit_append;", db="postgres")
        _run(
            [
                "docker",
                "compose",
                "run",
                "--rm",
                "-e",
                f"POSTGRES_DB={TEST_DB}",
                "migrator",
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

    def test_01_mtls_tokens_rotation_and_listener_separation(self) -> None:
        code = _harness(
            """
        tok_old = base64.b64encode(os.urandom(32)).decode('ascii')
        tok_new = base64.b64encode(os.urandom(32)).decode('ascii')
        # Start public API on 18100 and internal mTLS API (overlap rotation) on 18101.
        pub_srv, pub_th = start_srv(create_app(make_settings(hist_dir, ())), 18100)
        int_srv, int_th = start_srv(create_internal_app(make_settings(hist_dir, (tok_new, tok_old))), 18101, mtls=mtls)
        try:
            # 1. Plaintext HTTP to mTLS port fails.
            try:
                req_http(18101, 'GET', '/internal/v1/health', headers={'X-BreachLab-Service-Token': tok_new})
                raise AssertionError('plaintext HTTP succeeded on mTLS listener')
            except (ssl.SSLError, OSError, http.client.HTTPException):
                pass

            # 2. Missing client cert fails at TLS.
            no_cli_ctx = client_ctx(mtls, use_client_cert=False)
            try:
                req_mtls(18101, no_cli_ctx, 'GET', '/internal/v1/health', headers={'X-BreachLab-Service-Token': tok_new})
                raise AssertionError('missing client cert succeeded')
            except (ssl.SSLError, OSError, http.client.HTTPException):
                pass

            # 3. Rogue-CA client cert fails at TLS.
            bad_cli_ctx = client_ctx(mtls, bad_cert=True)
            try:
                req_mtls(18101, bad_cli_ctx, 'GET', '/internal/v1/health', headers={'X-BreachLab-Service-Token': tok_new})
                raise AssertionError('rogue CA client cert succeeded')
            except (ssl.SSLError, OSError, http.client.HTTPException):
                pass

            # 4. TLS 1.1 downgrade rejected (if OpenSSL supports setting it).
            if hasattr(ssl.TLSVersion, 'TLSv1_1'):
                try:
                    t11_ctx = client_ctx(mtls, min_ver=ssl.TLSVersion.TLSv1_1, max_ver=ssl.TLSVersion.TLSv1_1)
                    req_mtls(18101, t11_ctx, 'GET', '/internal/v1/health', headers={'X-BreachLab-Service-Token': tok_new})
                    raise AssertionError('TLS 1.1 succeeded')
                except (ssl.SSLError, OSError, ValueError, http.client.HTTPException):
                    pass

            ok_ctx = client_ctx(mtls)

            # 5. Missing, empty, wrong, duplicate, query-string service tokens rejected.
            for bad_hdrs, path in (
                ({}, '/internal/v1/health'),
                ({'X-BreachLab-Service-Token': ''}, '/internal/v1/health'),
                ({'X-BreachLab-Service-Token': 'wrong-token-value-1234567890'}, '/internal/v1/health'),
                ({'X-BreachLab-Service-Token': tok_new}, f'/internal/v1/health?token={tok_new}'),
            ):
                st, _b, _h = req_mtls(18101, ok_ctx, 'GET', path, headers=bad_hdrs)
                assert st in (400, 401), (path, st)

            # Duplicate X-BreachLab-Service-Token rejected via raw socket.
            raw_s = ok_ctx.wrap_socket(socket.create_connection(('127.0.0.1', 18101), timeout=3), server_hostname='localhost')
            raw_s.sendall(
                f'GET /internal/v1/health HTTP/1.1\\r\\nHost: localhost\\r\\nX-BreachLab-Service-Token: {tok_new}\\r\\nX-BreachLab-Service-Token: {tok_old}\\r\\nConnection: close\\r\\n\\r\\n'.encode()
            )
            dup_resp = raw_s.recv(4096).decode('latin-1', errors='replace')
            raw_s.close()
            assert ' 400 ' in dup_resp.splitlines()[0], dup_resp

            # 6. Overlap rotation: both tok_new and tok_old accepted while configured.
            for tok in (tok_new, tok_old):
                st, body, _ = req_mtls(18101, ok_ctx, 'GET', '/internal/v1/health', headers={'X-BreachLab-Service-Token': tok})
                assert st == 200 and body['status'] == 'ok', (st, body)

            # 7. Route separation: no /internal/* on public :18100, no /api/* or /ws on internal :18101.
            for p in ('/internal/v1/health', '/internal/v1/policy', '/internal/v1/auth/verify', f"/internal/v1/projects/{w['proj_a']}/ca-material"):
                st, _ = req_http(18100, 'GET', p, headers={'X-BreachLab-Service-Token': tok_new})
                assert st == 404, (p, st)
            for p in ('/api/v1/health', '/api/v1/projects', '/api/v1/auth/login', '/ws'):
                st, _, _ = req_mtls(18101, ok_ctx, 'GET', p, headers={'X-BreachLab-Service-Token': tok_new})
                assert st == 404, (p, st)
        finally:
            stop_srv(int_srv, int_th)
            stop_srv(pub_srv, pub_th)

        # 8. After rotation completes (tok_old removed), tok_old is immediately rejected (401) and tok_new succeeds.
        int_srv2, int_th2 = start_srv(create_internal_app(make_settings(hist_dir, (tok_new,))), 18102, mtls=mtls)
        try:
            ok_ctx = client_ctx(mtls)
            st_old, _, _ = req_mtls(18102, ok_ctx, 'GET', '/internal/v1/health', headers={'X-BreachLab-Service-Token': tok_old})
            assert st_old == 401, st_old
            st_new, _, _ = req_mtls(18102, ok_ctx, 'GET', '/internal/v1/health', headers={'X-BreachLab-Service-Token': tok_new})
            assert st_new == 200, st_new
        finally:
            stop_srv(int_srv2, int_th2)
        print('TEST_01_OK')
"""
        )
        proc = _run_in_backend(code)
        self.assertIn("TEST_01_OK", proc.stdout)

    def test_02_identity_derivation_ca_release_cross_project_and_revocation(self) -> None:
        code = _harness(
            """
        tok = base64.b64encode(os.urandom(32)).decode('ascii')
        int_srv, int_th = start_srv(create_internal_app(make_settings(hist_dir, (tok,))), 18103, mtls=mtls)
        try:
            ctx = client_ctx(mtls)
            hdr_a = {'X-BreachLab-Service-Token': tok, 'X-BreachLab-Proxy-Credential': w['cred_a']['secret']}
            hdr_b = {'X-BreachLab-Service-Token': tok, 'X-BreachLab-Proxy-Credential': w['cred_b']['secret']}

            # 1. Verify derives identity strictly from credential.
            st, body, _ = req_mtls(18103, ctx, 'POST', '/internal/v1/auth/verify', headers=hdr_a, body={})
            assert st == 200, (st, body)
            assert body['project_id'] == str(w['proj_a']) and body['user_id'] == str(w['tester_a_id'])

            # Spoofed identity in headers, query params, or JSON body is rejected.
            for extra_h in ({'X-Project-Id': str(w['proj_b'])}, {'X-User-Id': str(w['admin_id'])}, {'X-Actor-Role': 'admin'}, {'X-Service-Id': 'admin'}):
                st, _, _ = req_mtls(18103, ctx, 'GET', '/internal/v1/policy', headers={**hdr_a, **extra_h})
                assert st == 403, (extra_h, st)
            for qp in (f"?project_id={w['proj_b']}", f"?user_id={w['admin_id']}", f"?credential={w['cred_a']['secret']}"):
                st, _, _ = req_mtls(18103, ctx, 'GET', '/internal/v1/policy' + qp, headers=hdr_a)
                assert st == 400, (qp, st)
            st, _, _ = req_mtls(18103, ctx, 'POST', '/internal/v1/auth/verify', headers=hdr_a, body={'project_id': str(w['proj_b'])})
            assert st == 422, st

            # 2. Policy snapshot returns project A only.
            st, pol, _ = req_mtls(18103, ctx, 'GET', '/internal/v1/policy', headers=hdr_a)
            assert st == 200 and pol['project_id'] == str(w['proj_a']) and pol['budgets']['redis_hydrated'] is True, pol

            # 3. CA key released for valid active credential of exact project and audited.
            st, ca_mat, ca_hdrs = req_mtls(18103, ctx, 'GET', f"/internal/v1/projects/{w['proj_a']}/ca-material", headers=hdr_a)
            assert st == 200, (st, ca_mat)
            assert ca_mat['project_id'] == str(w['proj_a'])
            assert ca_mat['ca_id'] == w['ca_a']['ca_id']
            assert 'BEGIN PRIVATE KEY' in ca_mat['private_key_pem']
            assert ca_hdrs.get('cache-control', '').lower() == 'no-store'

            with engine.begin() as conn:
                set_rls_context(conn, platform_role='admin')
                ev = conn.execute(text("SELECT action, outcome, service_id, project_id, metadata::text FROM public.audit_events WHERE action = 'ca.key_released' ORDER BY seq_no DESC LIMIT 1")).one()
                assert ev.outcome == 'allowed' and ev.service_id == 'mitmproxy' and str(ev.project_id) == str(w['proj_a'])
                assert 'PRIVATE KEY' not in ev[4] and w['cred_a']['secret'] not in ev[4]

            # 4. Cross-project CA key request denied & audited on caller's project.
            st, body, _ = req_mtls(18103, ctx, 'GET', f"/internal/v1/projects/{w['proj_b']}/ca-material", headers=hdr_a)
            assert st == 403 and body['error_code'] == 'CROSS_PROJECT_DENIED', (st, body)
            with engine.begin() as conn:
                set_rls_context(conn, platform_role='admin')
                ev = conn.execute(text("SELECT outcome, reason_code, project_id FROM public.audit_events WHERE action = 'ca.key_release_denied' ORDER BY seq_no DESC LIMIT 1")).one()
                assert ev.outcome == 'denied' and ev.reason_code == 'CROSS_PROJECT_DENIED' and str(ev.project_id) == str(w['proj_a'])

            # 5. Stop-All active denies CA key release (503 KILL_SWITCH_ACTIVE) while allowing abort-ack.
            r_app.set(f"proj:{w['proj_a']}:kill_switch", '1')
            st, body, _ = req_mtls(18103, ctx, 'GET', f"/internal/v1/projects/{w['proj_a']}/ca-material", headers=hdr_a)
            assert st == 503 and body['error_code'] == 'KILL_SWITCH_ACTIVE', (st, body)
            st, ack, _ = req_mtls(18103, ctx, 'POST', '/internal/v1/abort-acks', headers=hdr_a, body={'trigger': 'stop_all_project', 'aborted_http': 2, 'aborted_ws': 1, 'elapsed_ms': 45})
            assert st == 201 and ack['acknowledged'] is True and ack['project_id'] == str(w['proj_a']), (st, ack)
            r_app.set(f"proj:{w['proj_a']}:kill_switch", '0')

            # 6. Cross-project FKs in history/ws/intercept denied (403/404).
            st, body, _ = req_mtls(18103, ctx, 'POST', '/internal/v1/history', headers=hdr_a, body={
                'protocol': 'h2', 'method': 'GET', 'scheme': 'https', 'host': 'a.example', 'port': 443,
                'raw_url': 'https://a.example/ok', 'scope_rule_id': str(w['rule_b']),
            })
            assert st == 403 and body['error_code'] == 'CROSS_PROJECT_DENIED', (st, body)
            st, body, _ = req_mtls(18103, ctx, 'POST', '/internal/v1/intercept/items', headers=hdr_a, body={
                'item_kind': 'http_request', 'method': 'GET', 'target_host': 'a.example', 'target_port': 443,
                'scheme': 'https', 'raw_url': 'https://a.example/ok', 'scope_hash_at_capture': '0'*64,
                'authz_id': str(w['authz_b']),
            })
            assert st == 403 and body['error_code'] == 'CROSS_PROJECT_DENIED', (st, body)

            # Persist valid history + WS + intercept item in project B, then verify A cannot attach/poll them.
            st, hb, _ = req_mtls(18103, ctx, 'POST', '/internal/v1/history', headers=hdr_b, body={
                'protocol': 'wss', 'method': 'GET', 'scheme': 'wss', 'host': 'b.example', 'port': 443,
                'raw_url': 'wss://b.example/ws?api_key=bsecret999',
                'request_headers': [{'name': 'Authorization', 'value': 'Bearer btok999'}],
                'request_body_b64': base64.b64encode(b'{"password":"bpw"}').decode(),
                'status_code': 101,
                'response_headers': [{'name': 'Content-Type', 'value': 'application/json'}],
                'response_body_b64': base64.b64encode(b'{"ok":true}').decode(),
            })
            assert st == 201 and hb['project_id'] == str(w['proj_b']), (st, hb)
            st, icb, _ = req_mtls(18103, ctx, 'POST', '/internal/v1/intercept/items', headers=hdr_b, body={
                'item_kind': 'http_request', 'method': 'POST', 'target_host': 'b.example', 'target_port': 443,
                'scheme': 'https', 'raw_url': 'https://b.example/ic', 'scope_hash_at_capture': '0'*64,
                'content_type': 'application/json',
                'payload_b64': base64.b64encode(b'{"token":"icsec"}').decode(),
            })
            assert st == 201 and icb['project_id'] == str(w['proj_b']), (st, icb)

            st, _, _ = req_mtls(18103, ctx, 'POST', '/internal/v1/ws-messages', headers=hdr_a, body={
                'history_id': hb['history_id'], 'seq_no': 1, 'direction': 'client_to_server', 'opcode': 'text',
                'payload_b64': base64.b64encode(b'hi').decode(),
            })
            assert st == 404, st
            st, _, _ = req_mtls(18103, ctx, 'GET', f"/internal/v1/intercept/items/{icb['item_id']}/decision", headers=hdr_a)
            assert st == 404, st

            # Verify stored history row is redacted and blobs on disk are encrypted.
            with engine.begin() as conn:
                set_rls_context(conn, platform_role='admin')
                hrow = conn.execute(text("SELECT request_blob_key, request_preview_redacted, search_text_redacted FROM public.proxy_history WHERE id = CAST(:id AS pg_catalog.uuid)"),
                                    {'id': hb['history_id']}).one()
                assert 'bsecret999' not in hrow.search_text_redacted and 'btok999' not in hrow.search_text_redacted and 'bpw' not in (hrow.request_preview_redacted or '')
                blob_bytes = (hist_dir / str(w['proj_b']) / f'{hrow.request_blob_key}.bin').read_bytes()
                assert b'bpw' not in blob_bytes

            # 7. Revoked credential takes effect immediately (< 5 s): manual revoke + session logout.
            t0 = time.monotonic()
            revoke_proxy_credential(engine, r_app, actor=w['act_ta'], project_id=w['proj_a'], credential_id=uuid.UUID(w['cred_a']['credential_id']))
            st, _, _ = req_mtls(18103, ctx, 'GET', f"/internal/v1/projects/{w['proj_a']}/ca-material", headers=hdr_a)
            assert st == 401 and (time.monotonic() - t0) < 5.0, st

            # Logout session B revokes credential B immediately.
            with engine.begin() as conn:
                revoke_session(conn, r_app, session_id=w['s_tb'].session_id, actor_user_id=w['tester_b_id'], actor_role='standard')
            st, _, _ = req_mtls(18103, ctx, 'POST', '/internal/v1/auth/verify', headers=hdr_b, body={})
            assert st == 401, st
        finally:
            stop_srv(int_srv, int_th)
        print('TEST_02_OK')
"""
        )
        proc = _run_in_backend(code)
        self.assertIn("TEST_02_OK", proc.stdout)

    def test_03_size_limits_audit_scrubbing_no_secret_logs_and_fail_closed(self) -> None:
        code = _harness(
            """
        tok = base64.b64encode(os.urandom(32)).decode('ascii')
        int_app = create_internal_app(make_settings(hist_dir, (tok,)))
        int_srv, int_th = start_srv(int_app, 18104, mtls=mtls)
        try:
            ctx = client_ctx(mtls)
            hdr = {'X-BreachLab-Service-Token': tok, 'X-BreachLab-Proxy-Credential': w['cred_a']['secret']}

            # 1. Size limits (Content-Length AND chunked streaming AND decoded base64 AND metadata).
            st, _, _ = req_mtls(18104, ctx, 'POST', '/internal/v1/audit', headers=hdr, body=b'x' * (70 * 1024))
            assert st == 413, st
            st, _, _ = req_mtls(18104, ctx, 'POST', '/internal/v1/audit', headers=hdr, body=b'x' * (70 * 1024), chunked=True)
            assert st == 413, st
            st, _, _ = req_mtls(18104, ctx, 'POST', '/internal/v1/auth/verify', headers=hdr, body=b'x' * 5000)
            assert st == 413, st
            st, _, _ = req_mtls(18104, ctx, 'POST', '/internal/v1/ws-messages', headers=hdr, body={
                'history_id': str(uuid.uuid4()), 'seq_no': 1, 'direction': 'client_to_server', 'opcode': 'text',
                'payload_b64': base64.b64encode(b'a' * (1024 * 1024 + 1)).decode(),
            })
            assert st == 413, st
            st, _, _ = req_mtls(18104, ctx, 'POST', '/internal/v1/audit', headers=hdr, body={
                'action': 'egress.blocked', 'target_resource_type': 'url', 'outcome': 'denied',
                'metadata': {'blob': 'A' * 34000},
            })
            assert st == 422, st

            # 2. Proxy audit allowlist + secret scrubbing.
            secret_in_meta = 'SUPER_SECRET_AUDIT_VAL_99887766'
            st, _, _ = req_mtls(18104, ctx, 'POST', '/internal/v1/audit', headers=hdr, body={
                'action': 'ca.key_released', 'target_resource_type': 'project_ca', 'outcome': 'allowed',
            })
            assert st == 403, st
            st, res_a, _ = req_mtls(18104, ctx, 'POST', '/internal/v1/audit', headers=hdr, body={
                'action': 'egress.blocked', 'target_resource_type': 'url', 'outcome': 'denied',
                'reason_code': 'SCOPE_VIOLATION', 'target_host': 'evil.example',
                'metadata': {'password': secret_in_meta, 'note': 'blocked'},
            })
            assert st == 201 and res_a['recorded'] is True, (st, res_a)
            with engine.begin() as conn:
                set_rls_context(conn, platform_role='admin')
                meta_txt = conn.execute(text("SELECT metadata::text FROM public.audit_events WHERE action = 'egress.blocked' ORDER BY seq_no DESC LIMIT 1")).scalar_one()
                assert secret_in_meta not in meta_txt and '[REDACTED:' in meta_txt, meta_txt

            # 3. Audit failure rolls back CA key release (503 AUDIT_UNAVAILABLE, no private key emitted).
            with patch('app.services.internal_control.append_audit_event', side_effect=AuditWriteError('simulated audit down')):
                st, body, _ = req_mtls(18104, ctx, 'GET', f"/internal/v1/projects/{w['proj_a']}/ca-material", headers=hdr)
                assert st == 503 and body['error_code'] == 'AUDIT_UNAVAILABLE', (st, body)
                assert 'PRIVATE KEY' not in json.dumps(body)

            # 4. DB failure on internal API fails closed (503) and leaves zero orphan history blobs.
            blobs_before = list(hist_dir.rglob('*.bin'))
            with patch('app.api.internal_v1.authenticate_proxy_credential', side_effect=RuntimeError('db connection lost')):
                st, body, _ = req_mtls(18104, ctx, 'GET', f"/internal/v1/projects/{w['proj_a']}/ca-material", headers=hdr)
                assert st == 503 and 'db connection lost' not in json.dumps(body), (st, body)
            assert list(hist_dir.rglob('*.bin')) == blobs_before

            # 5. Redis failure fails closed (503) on BOTH auth/verify and health.
            with patch.object(int_app.state.redis_sync, 'get', side_effect=redis.ConnectionError('redis down')):
                st, body, _ = req_mtls(18104, ctx, 'POST', '/internal/v1/auth/verify', headers=hdr, body={})
                assert st == 503 and 'redis down' not in json.dumps(body), (st, body)
            with patch.object(int_app.state.redis, 'ping', side_effect=redis.ConnectionError('redis down')):
                st, body, _ = req_mtls(18104, ctx, 'GET', '/internal/v1/health', headers={'X-BreachLab-Service-Token': tok})
                assert st == 503 and body['error_code'] == 'DEPENDENCY_UNAVAILABLE', (st, body)

            # 6. History DB failure AFTER writing encrypted blobs cleans up orphan files.
            orig_count = len(list(hist_dir.rglob('*.bin')))
            orig_write = __import__('app.services.internal_control', fromlist=['write_encrypted_history_blob']).write_encrypted_history_blob
            wrote_once = [False]
            def _write_then_fail(*args, **kwargs):
                if not wrote_once[0]:
                    wrote_once[0] = True
                    return orig_write(*args, **kwargs)
                raise RuntimeError('simulated second blob disk failure')
            with patch('app.services.internal_control.write_encrypted_history_blob', side_effect=_write_then_fail):
                st, body, _ = req_mtls(18104, ctx, 'POST', '/internal/v1/history', headers=hdr, body={
                    'protocol': 'http/1.1', 'method': 'GET', 'scheme': 'https', 'host': 'a.example', 'port': 443,
                    'raw_url': 'https://a.example/fail', 'request_body_b64': base64.b64encode(b'hello').decode(),
                    'response_body_b64': base64.b64encode(b'world').decode(),
                })
                assert st == 503 and 'simulated' not in json.dumps(body), (st, body)
            assert wrote_once[0] is True
            assert len(list(hist_dir.rglob('*.bin'))) == orig_count

            # 7. Capacity-blocked project returns 503 HISTORY_CAPACITY_FULL.
            with engine.begin() as conn:
                set_rls_context(conn, platform_role='admin')
                conn.execute(text("INSERT INTO public.project_storage_usage (project_id, capacity_blocked) VALUES (CAST(:p AS pg_catalog.uuid), true) ON CONFLICT (project_id) DO UPDATE SET capacity_blocked = true"),
                             {'p': str(w['proj_a'])})
            st, body, _ = req_mtls(18104, ctx, 'POST', '/internal/v1/history', headers=hdr, body={
                'protocol': 'http/1.1', 'method': 'GET', 'scheme': 'https', 'host': 'a.example', 'port': 443,
                'raw_url': 'https://a.example/cap',
            })
            assert st == 503 and body['error_code'] == 'HISTORY_CAPACITY_FULL', (st, body)

            # 8. Issue one valid CA release and verify zero secrets ever hit logs.
            st, ca_mat, _ = req_mtls(18104, ctx, 'GET', f"/internal/v1/projects/{w['proj_a']}/ca-material", headers=hdr)
            assert st == 200
            priv_line = [ln for ln in ca_mat['private_key_pem'].splitlines() if 'PRIVATE KEY' not in ln and ln.strip()][0]
            logs = log_buf.getvalue()
            for needle in (tok, w['cred_a']['secret'], w['cred_b']['secret'], secret_in_meta, priv_line, 'BEGIN PRIVATE KEY'):
                assert needle not in logs, f'Secret leaked into logs: {needle[:12]}...'
        finally:
            stop_srv(int_srv, int_th)
        print('TEST_03_OK')
"""
        )
        proc = _run_in_backend(code)
        self.assertIn("TEST_03_OK", proc.stdout)


if __name__ == "__main__":
    unittest.main()
