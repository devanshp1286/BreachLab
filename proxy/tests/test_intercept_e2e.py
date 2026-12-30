"""End-to-end mitmproxy intercept tests (Phase 2 Task 7) split into separate named methods.

Covers HTTP request, HTTP response, and WebSocket message intercept for: edit & forward,
DNS-blocked edit (`rebind.internal -> 127.0.0.1`), turn-off drain, Stop-All while held (`<= 5 s`),
proxy restart while held (never auto-forwarded, expires cleanly), and zero secret leaks in
`mitmproxy` and `internal_api` logs.

Runs strictly on an isolated `--internal` Docker network (`breachlab_p2t7_net`) with temp DB
`breachlab_p2t7_e2e_db`, temp Redis, temp mTLS `internal_api`, and temp `mitmproxy`.
Never modifies the primary `breachlab` database.
"""

from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BACKEND_IMG = "breachlab-backend:phase1-task1"
PROXY_IMG = "breachlab-mitmproxy:phase2-task6"
REDIS_IMG = "redis:7-alpine@sha256:8da19c7399dca900c6822a1cf30f9d2285585e2c4b457ff4095b0f4500054d3f"

DATA_NET = "breachlab_data_net"
NET = "breachlab_p2t7_net"
SUBNET = "172.31.170.0/24"
REDIS_IP = "172.31.170.10"
INTAPI_IP = "172.31.170.11"
MITM_IP = "172.31.170.12"
TARGET_IP = "172.31.170.20"
TEST_DB = "breachlab_p2t7_e2e_db"

REDIS_NAME = "breachlab-p2t7-redis"
INTAPI_NAME = "breachlab-p2t7-intapi"
MITM_NAME = "breachlab-p2t7-mitm"
TARGET_NAME = "breachlab-p2t7-target"


def _run(cmd: list[str], *, check: bool = True, input_text: str | None = None, timeout: float = 120.0) -> subprocess.CompletedProcess[str]:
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


_TARGET_SCRIPT = textwrap.dedent(
    """
    import base64, hashlib, http.server, json, socketserver, threading

    STATS = {"http": 0, "paths": [], "headers": [], "bodies": [], "ws_msgs": []}
    LOCK = threading.Lock()

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *a): pass
        def _send(self, code, data, ctype="application/json"):
            b = data if isinstance(data, bytes) else json.dumps(data).encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
        def do_GET(self):
            if self.path == "/stats":
                with LOCK: return self._send(200, dict(STATS))
            if self.path == "/reset":
                with LOCK:
                    STATS["http"] = 0; STATS["paths"] = []; STATS["headers"] = []; STATS["bodies"] = []; STATS["ws_msgs"] = []
                return self._send(200, {"ok": True})
            with LOCK:
                STATS["http"] += 1
                STATS["paths"].append(self.path)
                STATS["headers"].append({k.lower(): v for k, v in self.headers.items()})
            self._send(200, {"path": self.path, "orig": "proxyRespSec33"})
        def do_POST(self):
            cl = int(self.headers.get("Content-Length") or "0")
            body = self.rfile.read(cl) if cl > 0 else b""
            with LOCK:
                STATS["http"] += 1
                STATS["paths"].append(self.path)
                STATS["headers"].append({k.lower(): v for k, v in self.headers.items()})
                STATS["bodies"].append(body.decode("utf-8", errors="replace"))
            self._send(200, {"path": self.path, "body": body.decode("utf-8", errors="replace")})

    class W(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, *a): pass
        def do_GET(self):
            key = self.headers.get("Sec-WebSocket-Key", "")
            acc = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
            self.wfile.write(f"HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Accept: {acc}\\r\\n\\r\\n".encode())
            self.wfile.flush()
            conn = self.connection; conn.settimeout(20.0)
            while True:
                h = conn.recv(2)
                if len(h) < 2: break
                op = h[0] & 0x0F
                if op == 8: break
                masked = (h[1] & 0x80) != 0
                ln = h[1] & 0x7F
                if ln == 126: ln = int.from_bytes(conn.recv(2), "big")
                mask = conn.recv(4) if masked else b""
                data = bytearray()
                while len(data) < ln:
                    ch = conn.recv(ln - len(data))
                    if not ch: return
                    data.extend(ch)
                if masked:
                    data = bytearray(b ^ mask[i % 4] for i, b in enumerate(data))
                txt = data.decode("utf-8", errors="replace")
                with LOCK: STATS["ws_msgs"].append(txt)
                reply = f"echo:{txt}".encode()
                conn.sendall(bytes([0x81, len(reply)]) + reply)

    class T(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True; allow_reuse_address = True

    threading.Thread(target=lambda: T(("0.0.0.0", 18080), H).serve_forever(), daemon=True).start()
    T(("0.0.0.0", 18081), W).serve_forever()
    """
)


class Task7InterceptProxyE2ETests(unittest.TestCase):
    @classmethod
    def _wait_mitmproxy_up(cls) -> None:
        for _ in range(60):
            chk = _run(["docker", "exec", MITM_NAME, "python", "-c", "import socket; s=socket.create_connection(('127.0.0.1',8888),0.5); s.close()"], check=False)
            if chk.returncode == 0:
                return
            time.sleep(0.25)
        raise AssertionError("mitmproxy failed to listen on 8888")

    @classmethod
    def _start_mitmproxy(cls) -> None:
        sec_dir = cls._td / "secrets"
        _run(["docker", "rm", "-f", MITM_NAME], check=False)
        _run([
            "docker", "run", "-d", "--name", MITM_NAME, "--network", NET, "--ip", MITM_IP,
            "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
            "--tmpfs", "/tmp:size=32m,noexec,nosuid,nodev,uid=1000,gid=1000,mode=0700",
            "-u", "1000:1000",
            "-e", "SECRETS_DIR=/run/secrets",
            "-e", "INTERNAL_API_URL=https://internal-api:8001",
            "-e", f"REDIS_HOST={REDIS_IP}", "-e", "REDIS_PORT=6379", "-e", "REDIS_PROXY_USERNAME=breachlab_proxy",
            "-e", "PLATFORM_RESERVED_CIDRS=172.30.10.0/24,172.30.11.0/24,172.30.12.0/24,172.30.13.0/24,172.30.15.0/24,172.30.16.0/24,172.30.17.0/24",
            "-e", f"PROXY_LAB_DNS_OVERRIDES=target.internal={TARGET_IP},ws-target.internal={TARGET_IP},rebind.internal=127.0.0.1",
            "-v", f"{sec_dir / 'proxy_control_token'}:/run/secrets/proxy_control_token:ro",
            "-v", f"{sec_dir / 'redis_proxy_password'}:/run/secrets/redis_proxy_password:ro",
            "-v", f"{sec_dir / 'internal_mtls_ca_cert.pem'}:/run/secrets/internal_mtls_ca_cert:ro",
            "-v", f"{sec_dir / 'proxy_mtls_client_cert.pem'}:/run/secrets/proxy_mtls_client_cert:ro",
            "-v", f"{sec_dir / 'proxy_mtls_client_key.pem'}:/run/secrets/proxy_mtls_client_key:ro",
            PROXY_IMG,
        ])
        cls._wait_mitmproxy_up()

    @classmethod
    def setUpClass(cls) -> None:
        cls._td = Path(tempfile.mkdtemp(prefix="breachlab_p2t7_", dir=Path.home() / ".cache"))
        os.chmod(cls._td, 0o700)
        sec_dir = cls._td / "secrets"
        hist_dir = cls._td / "history"
        lab_dir = cls._td / "lab"
        try:
            import sys
            sys.path.insert(0, str(ROOT / "proxy" / "tests"))
            from test_mitmproxy_part_b_and_durability import _gen_ephemeral_secrets_and_certs

            _gen_ephemeral_secrets_and_certs(cls._td)
            cls._td.chmod(0o755)
            (lab_dir / "srv.py").write_text(_TARGET_SCRIPT, encoding="utf-8")
            os.chmod(lab_dir / "srv.py", 0o444)

            _run(["docker", "network", "create", "--internal", "--subnet", SUBNET, NET])
            _psql_super(f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{TEST_DB}' AND pid <> pg_backend_pid();", db="postgres")
            _psql_super(f"DROP DATABASE IF EXISTS {TEST_DB};", db="postgres")
            _psql_super(f"CREATE DATABASE {TEST_DB} OWNER migrator;", db="postgres")
            _psql_super(f"GRANT CONNECT ON DATABASE {TEST_DB} TO migrator, app_rw, audit_append;", db="postgres")
            _psql_super(
                "REVOKE ALL ON SCHEMA public FROM PUBLIC; "
                "GRANT USAGE, CREATE ON SCHEMA public TO migrator, audit_chain_owner; "
                "GRANT USAGE ON SCHEMA public TO app_rw, audit_append; "
                "GRANT audit_chain_owner TO migrator;",
                db=TEST_DB,
            )
            _run(["docker", "compose", "run", "--rm", "-e", f"POSTGRES_DB={TEST_DB}", "migrator"])

            _run([
                "docker", "run", "-d", "--name", REDIS_NAME, "--network", NET, "--ip", REDIS_IP,
                "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "--tmpfs", "/tmp:size=16m,noexec,nosuid,nodev,uid=1000,gid=1000,mode=0700",
                "--tmpfs", "/data:size=64m,noexec,nosuid,nodev,uid=1000,gid=1000,mode=0700",
                "-u", "1000:1000",
                "-e", "REDIS_USERNAME=breachlab_app", "-e", "REDIS_PROXY_USERNAME=breachlab_proxy",
                "-v", f"{ROOT / 'docker' / 'redis' / 'entrypoint.sh'}:/usr/local/bin/redis-entrypoint.sh:ro",
                "-v", f"{sec_dir / 'redis_password'}:/run/secrets/redis_password:ro",
                "-v", f"{sec_dir / 'redis_proxy_password'}:/run/secrets/redis_proxy_password:ro",
                "--entrypoint", "/bin/sh", REDIS_IMG, "/usr/local/bin/redis-entrypoint.sh",
            ])
            _run([
                "docker", "run", "-d", "--name", INTAPI_NAME, "--network", NET, "--ip", INTAPI_IP,
                "--network-alias", "internal-api",
                "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "--tmpfs", "/tmp:size=32m,noexec,nosuid,nodev,uid=1000,gid=1000,mode=0700",
                "-u", "1000:1000",
                "-e", "BREACHLAB_ENV=test", "-e", "BREACHLAB_ROLE=internal_api", "-e", "SECRETS_DIR=/run/secrets",
                "-e", f"POSTGRES_DB={TEST_DB}", "-e", "POSTGRES_HOST=postgres", "-e", "POSTGRES_PORT=5432", "-e", "POSTGRES_USER=app_rw",
                "-e", f"REDIS_HOST={REDIS_IP}", "-e", "REDIS_PORT=6379", "-e", "REDIS_USERNAME=breachlab_app",
                "-e", "HISTORY_STORAGE_DIR=/var/lib/breachlab/history",
                "-v", f"{hist_dir}:/var/lib/breachlab/history",
                "-v", f"{sec_dir / 'kek'}:/run/secrets/kek:ro",
                "-v", f"{sec_dir / 'audit_hmac_key'}:/run/secrets/audit_hmac_key:ro",
                "-v", f"{sec_dir / 'session_hash_salt'}:/run/secrets/session_hash_salt:ro",
                "-v", f"{sec_dir / 'pg_app_rw_password'}:/run/secrets/pg_app_rw_password:ro",
                "-v", f"{sec_dir / 'redis_password'}:/run/secrets/redis_password:ro",
                "-v", f"{sec_dir / 'proxy_control_token'}:/run/secrets/proxy_control_token:ro",
                "-v", f"{sec_dir / 'internal_api_tls_cert.pem'}:/run/secrets/internal_api_tls_cert.pem:ro",
                "-v", f"{sec_dir / 'internal_api_tls_key.pem'}:/run/secrets/internal_api_tls_key.pem:ro",
                "-v", f"{sec_dir / 'internal_mtls_ca_cert.pem'}:/run/secrets/internal_mtls_ca_cert.pem:ro",
                BACKEND_IMG,
                "uvicorn", "app.internal_main:app", "--host", "0.0.0.0", "--port", "8001", "--workers", "2", "--no-server-header",
                "--ssl-certfile", "/run/secrets/internal_api_tls_cert.pem",
                "--ssl-keyfile", "/run/secrets/internal_api_tls_key.pem",
                "--ssl-ca-certs", "/run/secrets/internal_mtls_ca_cert.pem",
                "--ssl-cert-reqs", "2",
            ])
            _run(["docker", "network", "connect", DATA_NET, INTAPI_NAME])
            _run([
                "docker", "run", "-d", "--name", TARGET_NAME, "--network", NET, "--ip", TARGET_IP,
                "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "-v", f"{lab_dir}:/lab:ro", PROXY_IMG, "python", "/lab/srv.py",
            ])
            for _ in range(60):
                r_ok = _run(["docker", "exec", REDIS_NAME, "redis-cli", "PING"], check=False)
                chk = _run(["docker", "logs", "--tail", "30", INTAPI_NAME], check=False)
                if "NOAUTH" in (r_ok.stdout + r_ok.stderr) and "Application startup complete" in (chk.stdout + chk.stderr):
                    break
                time.sleep(0.5)
            else:
                raise AssertionError("Core p2t7 services failed to start.")

            seed_code = textwrap.dedent(
                f"""
                import ipaddress, json, uuid
                from datetime import timedelta
                import redis
                from sqlalchemy import text
                from egress_guard import LabTargetEntry, ScopeRule, compute_scope_hash
                from app.config import Settings
                from app.db.rls import set_rls_context
                from app.db.session import DatabaseConfig, build_engine
                from app.services.budgets import hydrate_global_and_projects_to_redis
                from app.services.project_ca import generate_project_ca
                from app.services.proxy_credentials import mint_proxy_credential
                from app.services.sessions import ActiveSession, create_session, utc_now

                s = Settings.load()
                engine = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, s.postgres_db, s.postgres_user, s.postgres_password))
                r = redis.Redis(host=s.redis_host, port=s.redis_port, username=s.redis_username, password=s.redis_password, decode_responses=True)
                now = utc_now()
                with engine.begin() as conn:
                    set_rls_context(conn, platform_role='admin')
                    adm = uuid.uuid4(); tst = uuid.uuid4(); pid = uuid.uuid4()
                    conn.execute(text("INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES (:a, 'p2t7-adm@test.local', 'h', 'admin', 'active'), (:t, 'p2t7-tst@test.local', 'h', 'standard', 'active')"),
                                 {{'a': str(adm), 't': str(tst)}})
                    conn.execute(text("INSERT INTO public.projects (id, slug, name, status, scope_hash, created_by) VALUES (:p, 'p2t7-proj', 'P2T7', 'active', :sh, :a)"),
                                 {{'p': str(pid), 'sh': '0'*64, 'a': str(adm)}})
                    conn.execute(text("INSERT INTO public.project_members (project_id, user_id, role) VALUES (:p, :t, 'tester')"), {{'p': str(pid), 't': str(tst)}})
                    conn.execute(text("INSERT INTO public.kill_switch_state (scope_key, stopped) VALUES ('global', false), (:pk, false) ON CONFLICT (scope_key) DO NOTHING"), {{'pk': f'project:{{pid}}'}})
                    scope_objs = []
                    for sch, hp, port in (('http', 'target.internal', 18080), ('http', 'rebind.internal', 18080), ('ws', 'ws-target.internal', 18081)):
                        rid = uuid.uuid4()
                        conn.execute(text("INSERT INTO public.scope_rules (id, project_id, rule_type, scheme, host_pattern, is_wildcard, ports, path_prefix, created_by) VALUES (:id, :p, 'include', :sch, :h, false, ARRAY[:pt], '/', :a)"),
                                     {{'id': str(rid), 'p': str(pid), 'sch': sch, 'h': hp, 'pt': port, 'a': str(adm)}})
                        scope_objs.append(ScopeRule(str(rid), 'include', hp, sch, (port,), '/'))
                    lid = uuid.uuid4(); exp = now + timedelta(days=2)
                    conn.execute(text("INSERT INTO public.lab_targets (id, project_id, label, cidr, ports, justification, expires_at, status, created_by) VALUES (:id, :p, 'T7', CAST('{TARGET_IP}/32' AS pg_catalog.cidr), ARRAY[18080, 18081], 'p2t7', :ex, 'active', :a)"),
                                 {{'id': str(lid), 'p': str(pid), 'ex': exp, 'a': str(adm)}})
                    sh = compute_scope_hash(scope_objs, [LabTargetEntry(str(lid), str(pid), ipaddress.ip_network('{TARGET_IP}/32'), frozenset({{18080, 18081}}), 'T7', exp)])
                    conn.execute(text("UPDATE public.projects SET target_scope_version = 1, scope_hash = :sh WHERE id = :p"), {{'sh': sh, 'p': str(pid)}})
                    conn.execute(text("INSERT INTO public.authorizations (id, project_id, target_canonical, approved_scope_version, approved_scope_hash, effective_scope_version, effective_scope_hash, requester_id, requester_role, approver_id, approver_email, approver_role, start_at, expires_at, allowed_modes, status) VALUES (:id, :p, '{{}}'::jsonb, 1, :sh, 1, :sh, :t, 'tester', :a, 'p2t7-adm@test.local', 'admin', :st, :ex, ARRAY['proxy'], 'active')"),
                                 {{'id': str(uuid.uuid4()), 'p': str(pid), 'sh': sh, 't': str(tst), 'a': str(adm), 'st': now - timedelta(minutes=5), 'ex': now + timedelta(days=1)}})
                    s_adm = create_session(conn, r, user_id=adm, platform_role='admin', state='active', salt=s.session_hash_salt, mfa_verified_at=now, step_up_at=now, now=now)
                    s_tst = create_session(conn, r, user_id=tst, platform_role='standard', state='active', salt=s.session_hash_salt, mfa_verified_at=now, now=now)
                hydrate_global_and_projects_to_redis(engine, r)
                act_adm = ActiveSession(s_adm.session_id, s_adm.token_hash, adm, s_adm.csrf_token_hash, 'active', 'admin', now, now, s_adm.expires_at, now, now)
                act_tst = ActiveSession(s_tst.session_id, s_tst.token_hash, tst, s_tst.csrf_token_hash, 'active', 'standard', now, now, s_tst.expires_at, now, now)
                generate_project_ca(engine, kek=s.kek, actor=act_adm, project_id=pid)
                cred = mint_proxy_credential(engine, r, actor=act_tst, project_id=pid, salt=s.session_hash_salt)
                print('SEED:' + json.dumps({{'project_id': str(pid), 'cred': cred['secret'], 'tst_user_id': str(tst), 'adm_user_id': str(adm)}}))
                """
            )
            sname = "breachlab-p2t7-seeder"
            _run(["docker", "rm", "-f", sname], check=False)
            _run([
                "docker", "create", "--name", sname, "--network", NET,
                "-u", "1000:1000",
                "-e", "BREACHLAB_ENV=test", "-e", "BREACHLAB_ROLE=api", "-e", "SECRETS_DIR=/run/secrets",
                "-e", f"POSTGRES_DB={TEST_DB}", "-e", "POSTGRES_HOST=postgres", "-e", "POSTGRES_PORT=5432", "-e", "POSTGRES_USER=app_rw",
                "-e", f"REDIS_HOST={REDIS_IP}", "-e", "REDIS_PORT=6379", "-e", "REDIS_USERNAME=breachlab_app",
                "-v", f"{sec_dir / 'kek'}:/run/secrets/kek:ro",
                "-v", f"{sec_dir / 'audit_hmac_key'}:/run/secrets/audit_hmac_key:ro",
                "-v", f"{sec_dir / 'session_hash_salt'}:/run/secrets/session_hash_salt:ro",
                "-v", f"{sec_dir / 'pg_app_rw_password'}:/run/secrets/pg_app_rw_password:ro",
                "-v", f"{sec_dir / 'redis_password'}:/run/secrets/redis_password:ro",
                BACKEND_IMG, "python", "-c", seed_code,
            ])
            _run(["docker", "network", "connect", DATA_NET, sname])
            try:
                seed_out = _run(["docker", "start", "-a", sname]).stdout
            finally:
                _run(["docker", "rm", "-f", sname], check=False)
            cls._seed = json.loads([ln for ln in seed_out.splitlines() if ln.startswith("SEED:")][-1][5:])
            cls._start_mitmproxy()
        except Exception:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls) -> None:
        for name in (MITM_NAME, INTAPI_NAME, REDIS_NAME, TARGET_NAME, "breachlab-p2t7-seeder"):
            _run(["docker", "rm", "-f", name], check=False)
        _run(["docker", "network", "rm", NET], check=False)
        _psql_super(f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{TEST_DB}' AND pid <> pg_backend_pid();", db="postgres", check=False)
        _psql_super(f"DROP DATABASE IF EXISTS {TEST_DB};", db="postgres", check=False)
        if hasattr(cls, "_td") and cls._td.exists():
            shutil.rmtree(cls._td, ignore_errors=True)

    def _intapi_py(self, code: str) -> str:
        return _run(["docker", "exec", "-i", INTAPI_NAME, "python", "-c", textwrap.dedent(code)]).stdout.strip()

    def _target_stats(self) -> dict:
        out = _run(["docker", "run", "--rm", "--network", NET, PROXY_IMG, "python", "-c",
                    f"import urllib.request; print(urllib.request.urlopen('http://{TARGET_IP}:18080/stats', timeout=3).read().decode())"]).stdout.strip()
        return json.loads(out)

    def _reset_target(self) -> None:
        _run(["docker", "run", "--rm", "--network", NET, PROXY_IMG, "python", "-c",
              f"import urllib.request; urllib.request.urlopen('http://{TARGET_IP}:18080/reset', timeout=3).read()"])

    def _clear_held(self) -> None:
        pid = self._seed["project_id"]
        adm = self._seed["adm_user_id"]
        self._intapi_py(
            f"""
            import uuid, redis
            from app.config import Settings
            from app.db.session import DatabaseConfig, build_engine
            from app.services.intercept import drop_all_held_intercept_items
            from app.services.sessions import ActiveSession, utc_now
            s = Settings.load()
            engine = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, s.postgres_db, s.postgres_user, s.postgres_password))
            r = redis.Redis(host=s.redis_host, port=s.redis_port, username=s.redis_username, password=s.redis_password, decode_responses=True)
            now = utc_now()
            act = ActiveSession(uuid.uuid4(), 'h', uuid.UUID('{adm}'), 'c', 'active', 'admin', now, now, now, now, now)
            drop_all_held_intercept_items(engine, r, actor=act, project_id=uuid.UUID('{pid}'))
            """
        )

    def _set_intercept(self, *, req: bool = False, resp: bool = False, ws: bool = False) -> None:
        pid = self._seed["project_id"]
        adm = self._seed["adm_user_id"]
        self._intapi_py(
            f"""
            import uuid, redis
            from app.config import Settings
            from app.db.session import DatabaseConfig, build_engine
            from app.services.intercept import update_intercept_settings
            from app.services.sessions import ActiveSession, utc_now
            s = Settings.load()
            engine = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, s.postgres_db, s.postgres_user, s.postgres_password))
            r = redis.Redis(host=s.redis_host, port=s.redis_port, username=s.redis_username, password=s.redis_password, decode_responses=True)
            now = utc_now()
            act = ActiveSession(uuid.uuid4(), 'h', uuid.UUID('{adm}'), 'c', 'active', 'admin', now, now, now, now, now)
            update_intercept_settings(engine, r, settings=s, actor=act, project_id=uuid.UUID('{pid}'),
                intercept_http_requests={req!r}, intercept_http_responses={resp!r}, intercept_ws_messages={ws!r},
                queue_soft_cap=50, queue_hard_cap=100, hold_timeout_seconds=30)
            """
        )

    def _set_kill_switch(self, stopped: bool) -> float:
        pid = self._seed["project_id"]
        adm = self._seed["adm_user_id"]
        out = self._intapi_py(
            f"""
            import time, uuid, redis
            from app.config import Settings
            from app.db.session import DatabaseConfig, build_engine
            from app.services.kill_switch import set_project_kill_switch
            from app.services.sessions import ActiveSession, utc_now
            s = Settings.load()
            engine = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, s.postgres_db, s.postgres_user, s.postgres_password))
            r = redis.Redis(host=s.redis_host, port=s.redis_port, username=s.redis_username, password=s.redis_password, decode_responses=True)
            now = utc_now()
            act = ActiveSession(uuid.uuid4(), 'h', uuid.UUID('{adm}'), 'c', 'active', 'admin', now, now, now, now, now)
            set_project_kill_switch(engine, r, actor=act, project_id=uuid.UUID('{pid}'), stopped={stopped!r}, reason='t7-e2e')
            print(f'KS_COMMIT_MONO:{{time.monotonic():.6f}}', flush=True)
            """
        )
        return float([ln for ln in out.splitlines() if ln.startswith("KS_COMMIT_MONO:")][-1].split(":", 1)[1])

    def _wait_held_item(self, kind: str) -> str:
        pid = self._seed["project_id"]
        t0 = time.monotonic()
        while time.monotonic() - t0 < 12.0:
            iid = _psql_super(
                f"SELECT id FROM public.intercept_items WHERE project_id = '{pid}' AND status = 'held' AND item_kind = '{kind}' ORDER BY created_at DESC LIMIT 1;"
            ).stdout.strip()
            if iid:
                return iid
            time.sleep(0.15)
        raise AssertionError(f"Timed out waiting for held intercept item kind={kind}")

    def _resolve_item(self, item_id: str, action: str, edited_env: dict | None = None) -> str:
        pid = self._seed["project_id"]
        adm = self._seed["adm_user_id"]
        return self._intapi_py(
            f"""
            import json, uuid, redis
            from app.config import Settings
            from app.db.session import DatabaseConfig, build_engine
            from app.services.intercept import forward_intercept_item, drop_intercept_item
            from app.services.sessions import ActiveSession, utc_now
            s = Settings.load()
            engine = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, s.postgres_db, s.postgres_user, s.postgres_password))
            r = redis.Redis(host=s.redis_host, port=s.redis_port, username=s.redis_username, password=s.redis_password, decode_responses=True)
            now = utc_now()
            act = ActiveSession(uuid.uuid4(), 'h', uuid.UUID('{adm}'), 'c', 'active', 'admin', now, now, now, now, now)
            if '{action}' == 'forward':
                res = forward_intercept_item(engine, r, settings=s, actor=act, project_id=uuid.UUID('{pid}'), item_id=uuid.UUID('{item_id}'), edited_payload={edited_env!r})
            else:
                res = drop_intercept_item(engine, r, actor=act, project_id=uuid.UUID('{pid}'), item_id=uuid.UUID('{item_id}'))
            print(json.dumps(res))
            """
        )

    def _spawn_http(self, method: str, path: str, body: str = "") -> subprocess.Popen[str]:
        cred = self._seed["cred"]
        bbytes = body.encode()
        hdr_cl = f"Content-Length: {len(bbytes)}\\r\\n" if bbytes else ""
        sc = textwrap.dedent(
            f"""
            import base64, socket, time
            AUTH = 'Basic ' + base64.b64encode(b'u:{cred}').decode()
            s = socket.create_connection(('{MITM_IP}', 8888), timeout=20.0)
            s.settimeout(20.0)
            s.sendall(b'{method} http://target.internal:18080{path} HTTP/1.1\\r\\nHost: target.internal:18080\\r\\nProxy-Authorization: ' + AUTH.encode() + b'\\r\\n{hdr_cl}Connection: close\\r\\n\\r\\n' + {bbytes!r})
            buf = b''
            while b'\\r\\n\\r\\n' not in buf:
                d = s.recv(4096)
                if not d: break
                buf += d
            if b'\\r\\n\\r\\n' in buf:
                hdr, rest = buf.split(b'\\r\\n\\r\\n', 1)
                cl = None
                for ln in hdr.decode('latin-1').split('\\r\\n')[1:]:
                    if ln.lower().startswith('content-length:'):
                        cl = int(ln.split(':', 1)[1].strip())
                if cl is not None:
                    while len(rest) < cl:
                        d = s.recv(4096)
                        if not d: break
                        rest += d
                    buf = hdr + b'\\r\\n\\r\\n' + rest[:cl]
                else:
                    while True:
                        d = s.recv(4096)
                        if not d: break
                        rest += d
                    buf = hdr + b'\\r\\n\\r\\n' + rest
            t_done = time.monotonic()
            s.close()
            print(f'CLI_DONE_MONO:{{t_done:.6f}}')
            print(buf.decode('latin-1'))
            """
        )
        return subprocess.Popen(["docker", "run", "--rm", "--network", NET, PROXY_IMG, "python", "-c", sc], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def _spawn_ws(self, msg_text: str = "ws-orig-msg") -> subprocess.Popen[str]:
        cred = self._seed["cred"]
        ws_sc = textwrap.dedent(
            f"""
            import base64, os, socket, time
            AUTH = 'Basic ' + base64.b64encode(b'u:{cred}').decode()
            s = socket.create_connection(('{MITM_IP}', 8888), timeout=20.0); s.settimeout(20.0)
            k = base64.b64encode(os.urandom(16)).decode()
            s.sendall(f'GET http://ws-target.internal:18081/ws HTTP/1.1\\r\\nHost: ws-target.internal:18081\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Key: {{k}}\\r\\nSec-WebSocket-Version: 13\\r\\nProxy-Authorization: {{AUTH}}\\r\\n\\r\\n'.encode())
            b = b''
            while b'\\r\\n\\r\\n' not in b: b += s.recv(4096)
            assert b'101' in b, b
            p = {msg_text.encode()!r}; m = os.urandom(4)
            s.sendall(bytes([0x81, 0x80 | len(p)]) + m + bytes(x ^ m[i%4] for i, x in enumerate(p)))
            h = s.recv(2)
            t_done = time.monotonic()
            print(f'CLI_DONE_MONO:{{t_done:.6f}}')
            if len(h) < 2:
                print('WS_CLOSED')
            else:
                ln = h[1] & 0x7F
                data = s.recv(ln)
                print('WS_ECHO:' + data.decode('utf-8', errors='replace'))
            s.close()
            """
        )
        return subprocess.Popen(["docker", "run", "--rm", "--network", NET, PROXY_IMG, "python", "-c", ws_sc], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    def _expire_and_sweep(self, item_id: str) -> str:
        _psql_super(f"UPDATE public.intercept_items SET created_at = now() - interval '60 seconds', expires_at = now() - interval '1 second' WHERE id = '{item_id}';")
        self._intapi_py(
            """
            import redis
            from app.config import Settings
            from app.db.session import DatabaseConfig, build_engine
            from app.workers.intercept_expiry import sweep_expired_intercept_items
            s = Settings.load()
            engine = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, s.postgres_db, s.postgres_user, s.postgres_password))
            r = redis.Redis(host=s.redis_host, port=s.redis_port, username=s.redis_username, password=s.redis_password, decode_responses=True)
            assert sweep_expired_intercept_items(engine, r) >= 1
            """
        )
        return _psql_super(f"SELECT status FROM public.intercept_items WHERE id = '{item_id}';").stdout.strip()

    def setUp(self) -> None:
        self._clear_held()
        self._reset_target()

    def test_01_http_request_edit_forward_and_rebind_blocked(self) -> None:
        self._set_intercept(req=True)
        p1 = self._spawn_http("POST", "/ic-orig?token=proxyLogSec11", '{"orig":"proxyBodySec22"}')
        iid1 = self._wait_held_item("http_request")
        self.assertEqual(self._target_stats()["http"], 0)
        self._resolve_item(iid1, "forward", {
            "v": 1, "kind": "http_request", "method": "POST", "scheme": "http",
            "host": "target.internal", "port": 18080, "path": "/ic-edited",
            "headers": [["Host", "target.internal:18080"], ["X-Intercept-Edited", "yes"], ["Content-Type", "application/json"]],
            "body_b64": base64.b64encode(b'{"edited":true}').decode(), "truncated": False,
        })
        out1, err1 = p1.communicate(timeout=20.0)
        self.assertEqual(p1.returncode, 0, err1)
        self.assertIn("200 OK", out1)
        self.assertIn("/ic-edited", out1)
        st1 = self._target_stats()
        self.assertEqual(st1["http"], 1)
        self.assertEqual(st1["paths"][0], "/ic-edited")
        self.assertEqual(st1["headers"][0].get("x-intercept-edited"), "yes")

        # Edited request resolving via DNS to 127.0.0.1 (`rebind.internal`, even though in scope) MUST be blocked!
        self._reset_target()
        p2 = self._spawn_http("GET", "/ic-rebind-src")
        iid2 = self._wait_held_item("http_request")
        self._resolve_item(iid2, "forward", {
            "v": 1, "kind": "http_request", "method": "GET", "scheme": "http",
            "host": "rebind.internal", "port": 18080, "path": "/pwn",
            "headers": [["Host", "rebind.internal:18080"]], "body_b64": "", "truncated": False,
        })
        out2, err2 = p2.communicate(timeout=20.0)
        self.assertEqual(p2.returncode, 0, err2)
        self.assertIn("403", out2)
        self.assertIn("EGRESS_ADDRESS_BLOCKED", out2)
        self.assertEqual(self._target_stats()["http"], 0)

    def test_02_http_response_edit_and_forward(self) -> None:
        self._set_intercept(resp=True)
        p = self._spawn_http("GET", "/ic-resp-test")
        iid = self._wait_held_item("http_response")
        self._resolve_item(iid, "forward", {
            "v": 1, "kind": "http_response", "status_code": 200, "reason": "OK",
            "headers": [["Content-Type", "application/json"], ["X-Resp-Edited", "yes"]],
            "body_b64": base64.b64encode(b'{"resp_edited":"ok"}').decode(), "truncated": False,
        })
        out, err = p.communicate(timeout=20.0)
        self.assertEqual(p.returncode, 0, err)
        self.assertIn("resp_edited", out)
        self.assertIn("x-resp-edited: yes", out.lower())

    def test_03_ws_client_and_server_message_edit_and_forward(self) -> None:
        self._set_intercept(ws=True)
        pws = self._spawn_ws("wsSecretToken55")
        iid_c2s = self._wait_held_item("ws_client_to_server")
        self.assertEqual(self._target_stats()["ws_msgs"], [])
        self._resolve_item(iid_c2s, "forward", {
            "v": 1, "kind": "ws_client_to_server", "opcode": "text",
            "payload_b64": base64.b64encode(b"ws-edited-msg").decode(),
        })
        iid_s2c = self._wait_held_item("ws_server_to_client")
        self._resolve_item(iid_s2c, "forward", {
            "v": 1, "kind": "ws_server_to_client", "opcode": "text",
            "payload_b64": base64.b64encode(b"s2c-edited-msg").decode(),
        })
        ows, ews = pws.communicate(timeout=20.0)
        self.assertEqual(pws.returncode, 0, ews)
        self.assertIn("WS_ECHO:s2c-edited-msg", ows)
        self.assertEqual(self._target_stats()["ws_msgs"], ["ws-edited-msg"])

    def test_04_intercept_off_drains_held_req_resp_and_ws(self) -> None:
        # HTTP request drain
        self._set_intercept(req=True)
        pr = self._spawn_http("GET", "/ic-drain-req")
        self._wait_held_item("http_request")
        self._set_intercept(req=False)
        outr, errr = pr.communicate(timeout=20.0)
        self.assertEqual(pr.returncode, 0, errr)
        self.assertIn("200 OK", outr)
        self.assertEqual(self._target_stats()["paths"], ["/ic-drain-req"])

        # HTTP response drain
        self._set_intercept(resp=True)
        pp = self._spawn_http("GET", "/ic-drain-resp")
        self._wait_held_item("http_response")
        self._set_intercept(resp=False)
        outp, errp = pp.communicate(timeout=20.0)
        self.assertEqual(pp.returncode, 0, errp)
        self.assertIn("200 OK", outp)
        self.assertIn("proxyRespSec33", outp)

        # WS drain
        self._set_intercept(ws=True)
        pw = self._spawn_ws("ws-drain-ok")
        self._wait_held_item("ws_client_to_server")
        self._set_intercept(ws=False)
        outw, errw = pw.communicate(timeout=20.0)
        self.assertEqual(pw.returncode, 0, errw)
        self.assertIn("WS_ECHO:echo:ws-drain-ok", outw)

    def test_05_stop_all_while_held_aborts_req_resp_and_ws_within_5s(self) -> None:
        for mode, kind, spawn in (
            ("req", "http_request", lambda: self._spawn_http("GET", "/ic-stop-req")),
            ("resp", "http_response", lambda: self._spawn_http("GET", "/ic-stop-resp")),
            ("ws", "ws_client_to_server", lambda: self._spawn_ws("ws-stop")),
        ):
            with self.subTest(mode=mode):
                self._reset_target()
                self._set_intercept(req=(mode == "req"), resp=(mode == "resp"), ws=(mode == "ws"))
                p = spawn()
                try:
                    iid = self._wait_held_item(kind)
                    ks_mono = self._set_kill_switch(True)
                    out, err = p.communicate(timeout=10.0)
                    self.assertEqual(p.returncode, 0, err)
                    done_mono = float([ln for ln in out.splitlines() if ln.startswith("CLI_DONE_MONO:")][-1].split(":", 1)[1])
                    dt = done_mono - ks_mono
                    print(f"\n[Task 7 E2E Stop-All {mode}] commit_to_close_s={dt:.4f}", flush=True)
                    self.assertLessEqual(dt, 5.0)
                    if mode == "req":
                        self.assertNotIn("200 OK", out)
                        self.assertEqual(self._target_stats()["http"], 0)
                    elif mode == "resp":
                        self.assertNotIn("proxyRespSec33", out)
                    else:
                        self.assertNotIn("WS_ECHO:", out)
                        self.assertEqual(self._target_stats()["ws_msgs"], [])
                    st = _psql_super(f"SELECT status FROM public.intercept_items WHERE id = '{iid}';").stdout.strip()
                    self.assertEqual(st, "kill_switch_dropped")
                finally:
                    if p.poll() is None:
                        p.kill()
                        p.communicate(timeout=5.0)
                    self._set_kill_switch(False)
                    time.sleep(2.2)

    def test_06_proxy_restart_while_held_never_forwards_req_resp_and_ws(self) -> None:
        for mode, kind, spawn in (
            ("req", "http_request", lambda: self._spawn_http("GET", "/ic-rst-req")),
            ("resp", "http_response", lambda: self._spawn_http("GET", "/ic-rst-resp")),
            ("ws", "ws_client_to_server", lambda: self._spawn_ws("ws-rst")),
        ):
            with self.subTest(mode=mode):
                self._reset_target()
                self._set_intercept(req=(mode == "req"), resp=(mode == "resp"), ws=(mode == "ws"))
                p = spawn()
                try:
                    iid = self._wait_held_item(kind)
                    _run(["docker", "restart", MITM_NAME])
                    out, _err = p.communicate(timeout=15.0)
                    if mode == "req":
                        self.assertEqual(self._target_stats()["http"], 0)
                    elif mode == "resp":
                        self.assertNotIn("proxyRespSec33", out)
                    else:
                        self.assertNotIn("WS_ECHO:", out)
                        self.assertEqual(self._target_stats()["ws_msgs"], [])
                    self.assertEqual(self._expire_and_sweep(iid), "expired_dropped")
                finally:
                    if p.poll() is None:
                        p.kill()
                        p.communicate(timeout=5.0)
                    self._wait_mitmproxy_up()

    def test_07_logs_redact_secrets_across_req_resp_and_ws(self) -> None:
        logs = (
            _run(["docker", "logs", MITM_NAME]).stdout
            + _run(["docker", "logs", MITM_NAME]).stderr
            + _run(["docker", "logs", INTAPI_NAME]).stdout
            + _run(["docker", "logs", INTAPI_NAME]).stderr
        )
        for sec in ("proxyLogSec", "proxyBodySec", "proxyRespSec", "wsSecretToken"):
            self.assertNotIn(sec, logs)


if __name__ == "__main__":
    unittest.main()
