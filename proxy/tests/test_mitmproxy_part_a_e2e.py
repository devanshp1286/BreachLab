"""End-to-end Phase 2 Task 6 Part A integration test suite.

Runs completely isolated on an `--internal` Docker network (`breachlab_p2t6a_net`, `172.31.148.0/24`)
with a dedicated temp DB (`breachlab_p2t6a_test`), temp Redis (`breachlab_proxy` ACL), temp mTLS
`internal_api`, real `mitmproxy`, real Caddy HTTP/2, real OWASP Juice Shop, and real DVWA.
Never mutates primary `breachlab` DB, Redis, or running primary containers.
"""

from __future__ import annotations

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
TEST_DB = "breachlab_p2t6a_test"
NET = "breachlab_p2t6a_net"
SUBNET = "172.31.148.0/24"
DATA_NET = "breachlab_data_net"

REDIS_NAME = "breachlab-p2t6a-redis"
INTAPI_NAME = "breachlab-p2t6a-internal-api"
MITM_NAME = "breachlab-p2t6a-mitmproxy"
TARGET_NAME = "breachlab-p2t6a-target"
CADDY_NAME = "breachlab-p2t6a-caddy"
JUICE_NAME = "breachlab-p2t6a-juice"
DVWA_NAME = "breachlab-p2t6a-dvwa"

REDIS_IP = "172.31.148.10"
INTAPI_IP = "172.31.148.11"
MITM_IP = "172.31.148.12"
TARGET_IP = "172.31.148.20"
CADDY_IP = "172.31.148.21"
JUICE_IP = "172.31.148.30"
DVWA_IP = "172.31.148.31"

BACKEND_IMG = "breachlab-backend:phase1-task1"
PROXY_IMG = "breachlab-mitmproxy:phase2-task6"
CADDY_IMG = "breachlab-reverse-proxy:phase1-task1"
REDIS_IMG = "redis:7-alpine@sha256:8da19c7399dca900c6822a1cf30f9d2285585e2c4b457ff4095b0f4500054d3f"
JUICE_IMG = "bkimminich/juice-shop:v17.1.1"
DVWA_IMG = "vulnerables/web-dvwa:latest"


def _run(cmd: list[str], *, check: bool = True, input_text: str | None = None, timeout: float = 180.0) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=str(ROOT), input=input_text, capture_output=True, text=True, check=False, timeout=timeout)
    if check and proc.returncode != 0:
        raise AssertionError(
            f"Command failed (rc={proc.returncode}): {cmd[:10]}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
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


_TARGET_SCRIPT = textwrap.dedent(
    """
    import hashlib, http.server, json, socket, socketserver, ssl, sys, threading, time

    CERT_DIR = sys.argv[1]
    STATS = {'http': 0, 'https': 0, 'ws': 0, 'pt': 0, 'trap': 0, 'proxy_auth_leaked': 0, 'uploads': 0}
    LOCK = threading.Lock()

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def log_message(self, fmt, *args): return
        def _send_json(self, code, obj):
            raw = json.dumps(obj).encode('utf-8')
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        def do_GET(self):
            if self.headers.get('Proxy-Authorization'):
                with LOCK: STATS['proxy_auth_leaked'] += 1
            if self.headers.get('Upgrade', '').lower() == 'websocket':
                with LOCK: STATS['ws'] += 1
                return self._send_json(500, {'error': 'ws_must_be_blocked'})
            is_tls = isinstance(self.connection, ssl.SSLSocket)
            with LOCK: STATS['https' if is_tls else 'http'] += 1
            if self.path == '/stats':
                with LOCK: return self._send_json(200, STATS)
            if self.path.startswith('/slow'):
                time.sleep(1.5)
                return self._send_json(200, {'slow': True})
            return self._send_json(200, {'ok': True, 'tls': is_tls, 'path': self.path, 'host': self.headers.get('Host', '')})
        def do_POST(self):
            if self.headers.get('Proxy-Authorization'):
                with LOCK: STATS['proxy_auth_leaked'] += 1
            if self.headers.get('Transfer-Encoding', '').lower() == 'chunked':
                buf = bytearray()
                while True:
                    ln = self.rfile.readline()
                    if not ln: break
                    sz = int(ln.strip().split(b';', 1)[0], 16)
                    if sz == 0:
                        self.rfile.readline()
                        break
                    while sz > 0:
                        c = self.rfile.read(sz)
                        if not c: break
                        buf.extend(c)
                        sz -= len(c)
                    self.rfile.readline()
                with LOCK: STATS['uploads'] += 1
                return self._send_json(200, {'received': len(buf), 'sha256': hashlib.sha256(buf).hexdigest()})
            ln = int(self.headers.get('Content-Length', '0'))
            body = self.rfile.read(ln) if ln else b''
            return self._send_json(200, {'received': len(body), 'echo': body.decode('utf-8', 'replace')[:128]})

    class ThreadedHTTP(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    def serve_http():
        ThreadedHTTP(('0.0.0.0', 18080), Handler).serve_forever()

    def serve_https(port, cert_name, key_name, is_pt=False):
        class H(Handler):
            def do_GET(self):
                if is_pt:
                    with LOCK: STATS['pt'] += 1
                    return self._send_json(200, {'pt': True})
                return super().do_GET()
        srv = ThreadedHTTP(('0.0.0.0', port), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(f'{CERT_DIR}/{cert_name}', f'{CERT_DIR}/{key_name}')
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        srv.serve_forever()

    def serve_trap():
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('0.0.0.0', 18999)); s.listen(16)
        while True:
            c, _ = s.accept()
            with LOCK: STATS['trap'] += 1
            c.close()

    for fn in (
        serve_http,
        lambda: serve_https(18443, 'srv.crt', 'srv.key', False),
        lambda: serve_https(18444, 'untrusted.crt', 'untrusted.key', False),
        lambda: serve_https(18446, 'srv.crt', 'srv.key', True),
        serve_trap,
    ):
        threading.Thread(target=fn, daemon=True).start()
    print('TARGET_READY', flush=True)
    while True:
        time.sleep(10)
    """
)


def _gen_ephemeral_secrets_and_certs(td: Path) -> None:
    sec = td / "secrets"
    hist = td / "history"
    sec.mkdir(mode=0o700, parents=True)
    hist.mkdir(mode=0o700, parents=True)
    (td / "lab").mkdir(mode=0o755, parents=True)

    # Copy existing DB/KEK/HMAC/salt secrets without printing them, and generate isolated proxy/mTLS secrets.
    for name in ("kek", "audit_hmac_key", "session_hash_salt", "pg_app_rw_password"):
        shutil.copy2(ROOT / "secrets" / name, sec / name)
        os.chmod(sec / name, 0o400)

    script = textwrap.dedent(
        f"""
        import base64, datetime, ipaddress, os
        from pathlib import Path
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

        sec = Path('{sec}')
        lab = Path('{td / "lab"}')
        now = datetime.datetime.now(datetime.timezone.utc)

        def write_s(path, data):
            path.write_bytes(data)
            os.chmod(path, 0o400)

        write_s(sec / 'proxy_control_token', base64.b64encode(os.urandom(32)))
        write_s(sec / 'redis_password', os.urandom(32).hex().encode())
        write_s(sec / 'redis_proxy_password', os.urandom(32).hex().encode())

        def mk_ca(cn):
            k = ec.generate_private_key(ec.SECP256R1())
            n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
            c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key())
                 .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
                 .not_valid_after(now + datetime.timedelta(days=2))
                 .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                 .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
                 .sign(k, hashes.SHA256()))
            return c, k

        def mk_leaf(ca_c, ca_k, cn, eku, sans):
            k = ec.generate_private_key(ec.SECP256R1())
            c = (x509.CertificateBuilder()
                 .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
                 .issuer_name(ca_c.subject).public_key(k.public_key())
                 .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
                 .not_valid_after(now + datetime.timedelta(days=1))
                 .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                 .add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
                 .add_extension(x509.SubjectAlternativeName(sans), critical=False)
                 .sign(ca_k, hashes.SHA256()))
            return c, k

        def pem_c(c): return c.public_bytes(serialization.Encoding.PEM)
        def pem_k(k): return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

        mca_c, mca_k = mk_ca('P2T6A Internal mTLS CA')
        srv_c, srv_k = mk_leaf(mca_c, mca_k, 'internal-api', ExtendedKeyUsageOID.SERVER_AUTH, [x509.DNSName('internal-api'), x509.DNSName('localhost'), x509.IPAddress(ipaddress.IPv4Address('{INTAPI_IP}'))])
        cli_c, cli_k = mk_leaf(mca_c, mca_k, 'breachlab-mitmproxy', ExtendedKeyUsageOID.CLIENT_AUTH, [x509.DNSName('breachlab-mitmproxy')])
        write_s(sec / 'internal_mtls_ca_cert.pem', pem_c(mca_c))
        write_s(sec / 'internal_api_tls_cert.pem', pem_c(srv_c))
        write_s(sec / 'internal_api_tls_key.pem', pem_k(srv_k))
        write_s(sec / 'proxy_mtls_client_cert.pem', pem_c(cli_c))
        write_s(sec / 'proxy_mtls_client_key.pem', pem_k(cli_k))

        # Upstream target CA & server cert (trusted via UPSTREAM_EXTRA_CA_CERT)
        uca_c, uca_k = mk_ca('P2T6A Upstream CA')
        t_c, t_k = mk_leaf(uca_c, uca_k, 'lab-target.internal', ExtendedKeyUsageOID.SERVER_AUTH, [
            x509.DNSName('lab-target.internal'),
            x509.DNSName('lab-h2.internal'),
            x509.DNSName('passthrough.internal'),
            x509.DNSName('bench1.internal'),
            x509.DNSName('bench2.internal'),
            x509.DNSName('bench3.internal'),
            x509.DNSName('bench4.internal'),
            x509.DNSName('bench5.internal'),
        ])
        # Separate untrusted CA for 502 UPSTREAM_TLS_ERROR check.
        bca_c, bca_k = mk_ca('Untrusted Rogue CA')
        u_c, u_k = mk_leaf(bca_c, bca_k, 'lab-target.internal', ExtendedKeyUsageOID.SERVER_AUTH, [x509.DNSName('lab-target.internal')])
        for name, data in (
            ('upstream-ca.crt', pem_c(uca_c)),
            ('srv.crt', pem_c(t_c)),
            ('srv.key', pem_k(t_k)),
            ('untrusted.crt', pem_c(u_c)),
            ('untrusted.key', pem_k(u_k)),
        ):
            p = lab / name
            p.write_bytes(data)
            os.chmod(p, 0o444)
        """
    )
    _run(["docker", "run", "--rm", "--network", "none", "-v", f"{td}:{td}", PROXY_IMG, "python", "-c", script])
    # Ensure uid 1000 inside containers can read mounted 0400 secrets & write history dir.
    os.chmod(sec, 0o700)
    os.chmod(hist, 0o700)


class MitmproxyPartAE2ETests(unittest.TestCase):
    _td: Path
    _seed: dict

    @classmethod
    def setUpClass(cls) -> None:
        cls._td = Path(tempfile.mkdtemp(prefix="breachlab_p2t6a_", dir=str(Path.home() / ".cache")))
        cls._td.chmod(0o755)
        try:
            _gen_ephemeral_secrets_and_certs(cls._td)
            (cls._td / "lab" / "srv.py").write_text(_TARGET_SCRIPT, encoding="utf-8")
            (cls._td / "lab" / "srv.py").chmod(0o444)
            caddyfile = textwrap.dedent(
                """
                {
                \tauto_https off
                \tadmin off
                }

                https://lab-h2.internal:18445 {
                \ttls /lab/srv.crt /lab/srv.key
                \trespond /real-h2* `{"server":"caddy","proto":"{http.request.proto}","host":"{http.request.host}","uri":"{http.request.uri}"}` 200
                \trespond `{"server":"caddy","proto":"{http.request.proto}"}` 200
                }
                """
            ).lstrip()
            (cls._td / "lab" / "Caddyfile").write_text(caddyfile, encoding="utf-8")
            (cls._td / "lab" / "Caddyfile").chmod(0o444)

            # Create isolated temp DB migrated to head (0011).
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

            # Create isolated internal network.
            for cname in (REDIS_NAME, INTAPI_NAME, MITM_NAME, TARGET_NAME, CADDY_NAME, JUICE_NAME, DVWA_NAME):
                _run(["docker", "rm", "-f", cname], check=False)
            _run(["docker", "network", "rm", NET], check=False)
            _run(["docker", "network", "create", "--internal", "--subnet", SUBNET, NET])

            sec_dir = cls._td / "secrets"
            hist_dir = cls._td / "history"
            lab_dir = cls._td / "lab"

            # Start isolated Redis with exact production ACL entrypoint (breachlab_app + breachlab_proxy).
            _run([
                "docker", "run", "-d", "--name", REDIS_NAME, "--network", NET, "--ip", REDIS_IP,
                "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "--tmpfs", "/tmp:size=16m,noexec,nosuid,nodev,uid=1000,gid=1000,mode=0700",
                "--tmpfs", "/data:size=32m,noexec,nosuid,nodev,uid=1000,gid=1000,mode=0700",
                "-u", "1000:1000",
                "-e", "REDIS_USERNAME=breachlab_app",
                "-e", "REDIS_PROXY_USERNAME=breachlab_proxy",
                "-v", f"{ROOT / 'docker' / 'redis' / 'entrypoint.sh'}:/usr/local/bin/redis-entrypoint.sh:ro",
                "-v", f"{sec_dir / 'redis_password'}:/run/secrets/redis_password:ro",
                "-v", f"{sec_dir / 'redis_proxy_password'}:/run/secrets/redis_proxy_password:ro",
                "--entrypoint", "/bin/sh",
                REDIS_IMG, "/usr/local/bin/redis-entrypoint.sh",
            ])

            # Start isolated mTLS internal_api connected to DATA_NET (postgres) and NET (mitmproxy + redis).
            _run([
                "docker", "run", "-d", "--name", INTAPI_NAME, "--network", NET, "--ip", INTAPI_IP,
                "--network-alias", "internal-api",
                "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "--tmpfs", "/tmp:size=32m,noexec,nosuid,nodev,uid=1000,gid=1000,mode=0700",
                "-u", "1000:1000",
                "-e", "BREACHLAB_ENV=test",
                "-e", "BREACHLAB_ROLE=internal_api",
                "-e", "SECRETS_DIR=/run/secrets",
                "-e", f"POSTGRES_DB={TEST_DB}",
                "-e", "POSTGRES_HOST=postgres",
                "-e", "POSTGRES_PORT=5432",
                "-e", "POSTGRES_USER=app_rw",
                "-e", f"REDIS_HOST={REDIS_IP}",
                "-e", "REDIS_PORT=6379",
                "-e", "REDIS_USERNAME=breachlab_app",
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
                "uvicorn", "app.internal_main:app", "--host", "0.0.0.0", "--port", "8001", "--workers", "4", "--no-server-header",
                "--ssl-certfile", "/run/secrets/internal_api_tls_cert.pem",
                "--ssl-keyfile", "/run/secrets/internal_api_tls_key.pem",
                "--ssl-ca-certs", "/run/secrets/internal_mtls_ca_cert.pem",
                "--ssl-cert-reqs", "2",
                "--ssl-ciphers", "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:DHE+CHACHA20",
            ])
            _run(["docker", "network", "connect", DATA_NET, INTAPI_NAME])

            # Start test target, real Caddy H2, real OWASP Juice Shop, and real DVWA.
            _run([
                "docker", "run", "-d", "--name", TARGET_NAME, "--network", NET, "--ip", TARGET_IP,
                "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "-v", f"{lab_dir}:/lab:ro",
                PROXY_IMG, "python", "/lab/srv.py", "/lab",
            ])
            _run([
                "docker", "run", "-d", "--name", CADDY_NAME, "--network", NET, "--ip", CADDY_IP,
                "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
                "-e", "XDG_DATA_HOME=/tmp/data", "-e", "XDG_CONFIG_HOME=/tmp/config",
                "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "-v", f"{lab_dir}:/lab:ro",
                CADDY_IMG, "caddy", "run", "--config", "/lab/Caddyfile", "--adapter", "caddyfile",
            ])
            _run([
                "docker", "run", "-d", "--name", JUICE_NAME, "--network", NET, "--ip", JUICE_IP,
                "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "--cpus", "1.0", "--memory", "512m",
                JUICE_IMG,
            ])
            _run([
                "docker", "run", "-d", "--name", DVWA_NAME, "--network", NET, "--ip", DVWA_IP,
                "--cap-drop=ALL",
                "--cap-add=CHOWN", "--cap-add=DAC_OVERRIDE", "--cap-add=FOWNER",
                "--cap-add=SETGID", "--cap-add=SETUID", "--cap-add=NET_BIND_SERVICE",
                "--security-opt=no-new-privileges:true",
                "--cpus", "1.0", "--memory", "512m",
                DVWA_IMG,
            ])

            # Start isolated mitmproxy with proxy env traps, read-only rootfs, zero data_net, and lab DNS overrides.
            dns_map = ",".join([
                f"lab-target.internal={TARGET_IP}",
                f"lab-h2.internal={CADDY_IP}",
                f"passthrough.internal={TARGET_IP}",
                f"evil.internal={TARGET_IP}",
                f"juice.internal={JUICE_IP}",
                f"dvwa.internal={DVWA_IP}",
                f"bench1.internal={TARGET_IP}",
                f"bench2.internal={TARGET_IP}",
                f"bench3.internal={TARGET_IP}",
                f"bench4.internal={TARGET_IP}",
                f"bench5.internal={TARGET_IP}",
            ])
            _run([
                "docker", "run", "-d", "--name", MITM_NAME, "--network", NET, "--ip", MITM_IP,
                "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "--tmpfs", "/tmp:size=64m,noexec,nosuid,nodev,uid=1000,gid=1000,mode=0700",
                "-u", "1000:1000",
                "-e", "SECRETS_DIR=/run/secrets",
                "-e", "HOME=/tmp",
                "-e", f"HTTP_PROXY=http://{TARGET_IP}:18999",
                "-e", f"HTTPS_PROXY=http://{TARGET_IP}:18999",
                "-e", f"ALL_PROXY=http://{TARGET_IP}:18999",
                "-e", f"INTERNAL_API_URL=https://internal-api:8001",
                "-e", f"REDIS_HOST={REDIS_IP}",
                "-e", "REDIS_PORT=6379",
                "-e", "REDIS_PROXY_USERNAME=breachlab_proxy",
                "-e", "UPSTREAM_EXTRA_CA_CERT=/lab/upstream-ca.crt",
                "-e", f"PROXY_LAB_DNS_OVERRIDES={dns_map}",
                "-e", "PLATFORM_RESERVED_CIDRS=172.30.10.0/24,172.30.11.0/24,172.30.12.0/24,172.30.13.0/24,172.30.15.0/24,172.30.16.0/24,172.30.17.0/24",
                "-v", f"{sec_dir / 'redis_proxy_password'}:/run/secrets/redis_proxy_password:ro",
                "-v", f"{sec_dir / 'proxy_control_token'}:/run/secrets/proxy_control_token:ro",
                "-v", f"{sec_dir / 'internal_mtls_ca_cert.pem'}:/run/secrets/internal_mtls_ca_cert:ro",
                "-v", f"{sec_dir / 'proxy_mtls_client_cert.pem'}:/run/secrets/proxy_mtls_client_cert:ro",
                "-v", f"{sec_dir / 'proxy_mtls_client_key.pem'}:/run/secrets/proxy_mtls_client_key:ro",
                "-v", f"{lab_dir}:/lab:ro",
                PROXY_IMG,
            ])

            # Seed project, scope, lab targets, active authz, CA, proxy cred, and hydrate temp Redis.
            seed_code = textwrap.dedent(
                f"""
                import ipaddress, json, uuid
                from datetime import datetime, timedelta, timezone
                import redis
                from sqlalchemy import text
                from app.config import Settings
                from app.crypto.passwords import hash_password
                from app.db.rls import set_rls_context
                from app.db.session import DatabaseConfig, build_engine
                from app.services.budgets import hydrate_global_and_projects_to_redis
                from app.services.project_ca import generate_project_ca
                from app.services.proxy_credentials import mint_proxy_credential
                from app.services.sessions import ActiveSession, create_session
                from egress_guard import LabTargetEntry, ScopeRule, compute_scope_hash

                s = Settings.load()
                engine = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, '{TEST_DB}', s.postgres_user, s.postgres_password))
                r = redis.Redis(host='{REDIS_IP}', port=6379, username='breachlab_app', password=open('/run/secrets/test_redis_pw').read().strip(), decode_responses=True, socket_timeout=3.0)
                now = datetime.now(timezone.utc)
                pw_hash = hash_password('ValidPassword!123456')

                with engine.begin() as conn:
                    set_rls_context(conn, platform_role='admin')
                    admin_id = uuid.uuid4()
                    tester_id = uuid.uuid4()
                    tester2_id = uuid.uuid4()
                    tester3_id = uuid.uuid4()
                    proj_id = uuid.uuid4()
                    conn.execute(text("INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES (:id, :e, :p, 'admin', 'active')"), {{'id': str(admin_id), 'e': 'adm@p2t6a.test', 'p': pw_hash}})
                    conn.execute(text("INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES (:id, :e, :p, 'standard', 'active')"), {{'id': str(tester_id), 'e': 't1@p2t6a.test', 'p': pw_hash}})
                    conn.execute(text("INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES (:id, :e, :p, 'standard', 'active')"), {{'id': str(tester2_id), 'e': 't2@p2t6a.test', 'p': pw_hash}})
                    conn.execute(text("INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES (:id, :e, :p, 'standard', 'active')"), {{'id': str(tester3_id), 'e': 't3@p2t6a.test', 'p': pw_hash}})
                    conn.execute(text("INSERT INTO public.projects (id, slug, name, status, scope_hash, created_by) VALUES (:id, 'p2t6a-proj', 'P2T6A', 'active', :sh, :cb)"), {{'id': str(proj_id), 'sh': '0'*64, 'cb': str(admin_id)}})
                    conn.execute(text("INSERT INTO public.project_members (project_id, user_id, role) VALUES (:p, :u, 'tester')"), {{'p': str(proj_id), 'u': str(tester_id)}})
                    conn.execute(text("INSERT INTO public.project_members (project_id, user_id, role) VALUES (:p, :u, 'tester')"), {{'p': str(proj_id), 'u': str(tester2_id)}})
                    conn.execute(text("INSERT INTO public.project_members (project_id, user_id, role) VALUES (:p, :u, 'tester')"), {{'p': str(proj_id), 'u': str(tester3_id)}})
                    conn.execute(text("INSERT INTO public.kill_switch_state (scope_key, stopped) VALUES ('global', false) ON CONFLICT (scope_key) DO NOTHING"))
                    conn.execute(text("INSERT INTO public.kill_switch_state (scope_key, stopped) VALUES (:pk, false) ON CONFLICT (scope_key) DO NOTHING"), {{'pk': f'project:{{proj_id}}'}})

                    rules_spec = [
                        ('include', 'any', 'lab-target.internal', [18080, 18443, 18444], '/'),
                        ('include', 'https', 'lab-h2.internal', [18445], '/'),
                        ('include', 'http', 'juice.internal', [3000], '/'),
                        ('include', 'http', 'dvwa.internal', [80], '/'),
                        ('include', 'http', 'bench1.internal', [18080], '/'),
                        ('include', 'http', 'bench2.internal', [18080], '/'),
                        ('include', 'http', 'bench3.internal', [18080], '/'),
                        ('include', 'http', 'bench4.internal', [18080], '/'),
                        ('include', 'http', 'bench5.internal', [18080], '/'),
                    ]
                    scope_objs = []
                    for rt, sch, hp, ports, pp in rules_spec:
                        rid = uuid.uuid4()
                        conn.execute(text("INSERT INTO public.scope_rules (id, project_id, rule_type, scheme, host_pattern, is_wildcard, ports, path_prefix, created_by) VALUES (:id, :pid, :rt, :sch, :hp, false, :ports, :pp, :cb)"),
                                     {{'id': str(rid), 'pid': str(proj_id), 'rt': rt, 'sch': sch, 'hp': hp, 'ports': ports, 'pp': pp, 'cb': str(admin_id)}})
                        scope_objs.append(ScopeRule(str(rid), rt, hp, None if sch == 'any' else sch, tuple(ports), pp))

                    # Pass-through rule on passthrough.internal:18446 (must be blocked 403 PASSTHROUGH_DISABLED in Part A).
                    conn.execute(text("INSERT INTO public.passthrough_rules (id, project_id, host_pattern, is_wildcard, ports, justification, created_by) VALUES (:id, :pid, 'passthrough.internal', false, ARRAY[18446], 'Part A block test', :cb)"),
                                 {{'id': str(uuid.uuid4()), 'pid': str(proj_id), 'cb': str(admin_id)}})

                    labs_spec = [
                        ('Target', '{TARGET_IP}/32', [18080, 18443, 18444]),
                        ('Caddy', '{CADDY_IP}/32', [18445]),
                        ('JuiceShop', '{JUICE_IP}/32', [3000]),
                        ('DVWA', '{DVWA_IP}/32', [80]),
                    ]
                    lab_objs = []
                    for label, cidr, ports in labs_spec:
                        lid = uuid.uuid4()
                        exp = now + timedelta(days=2)
                        conn.execute(text("INSERT INTO public.lab_targets (id, project_id, label, cidr, ports, justification, expires_at, status, created_by) VALUES (:id, :pid, :lb, CAST(:c AS pg_catalog.cidr), :ports, 'task6a', :exp, 'active', :cb)"),
                                     {{'id': str(lid), 'pid': str(proj_id), 'lb': label, 'c': cidr, 'ports': ports, 'exp': exp, 'cb': str(admin_id)}})
                        lab_objs.append(LabTargetEntry(str(lid), str(proj_id), ipaddress.ip_network(cidr), frozenset(ports), label, exp))

                    sh = compute_scope_hash(scope_objs, lab_objs)
                    conn.execute(text("UPDATE public.projects SET target_scope_version = 1, scope_hash = :sh WHERE id = :pid"), {{'sh': sh, 'pid': str(proj_id)}})
                    az_id = uuid.uuid4()
                    conn.execute(text("INSERT INTO public.authorizations (id, project_id, target_canonical, approved_scope_version, approved_scope_hash, effective_scope_version, effective_scope_hash, requester_id, requester_role, approver_id, approver_email, approver_role, start_at, expires_at, allowed_modes, status) VALUES (:id, :pid, '{{}}'::jsonb, 1, :sh, 1, :sh, :req, 'tester', :app, 'adm@p2t6a.test', 'admin', :st, :ex, ARRAY['proxy'], 'active')"),
                                 {{'id': str(az_id), 'pid': str(proj_id), 'sh': sh, 'req': str(tester_id), 'app': str(admin_id), 'st': now - timedelta(minutes=5), 'ex': now + timedelta(days=1)}})

                    s_adm = create_session(conn, r, user_id=admin_id, platform_role='admin', state='active', salt=s.session_hash_salt, mfa_verified_at=now, step_up_at=now, now=now)
                    s_t1 = create_session(conn, r, user_id=tester_id, platform_role='standard', state='active', salt=s.session_hash_salt, mfa_verified_at=now, now=now)
                    s_t2 = create_session(conn, r, user_id=tester2_id, platform_role='standard', state='active', salt=s.session_hash_salt, mfa_verified_at=now, now=now)
                    s_t3 = create_session(conn, r, user_id=tester3_id, platform_role='standard', state='active', salt=s.session_hash_salt, mfa_verified_at=now, now=now)

                hydrate_global_and_projects_to_redis(engine, r)
                act_adm = ActiveSession(s_adm.session_id, s_adm.token_hash, admin_id, s_adm.csrf_token_hash, 'active', 'admin', now, now, s_adm.expires_at, now, now)
                act_t1 = ActiveSession(s_t1.session_id, s_t1.token_hash, tester_id, s_t1.csrf_token_hash, 'active', 'standard', now, now, s_t1.expires_at, now, now)
                act_t2 = ActiveSession(s_t2.session_id, s_t2.token_hash, tester2_id, s_t2.csrf_token_hash, 'active', 'standard', now, now, s_t2.expires_at, now, now)
                act_t3 = ActiveSession(s_t3.session_id, s_t3.token_hash, tester3_id, s_t3.csrf_token_hash, 'active', 'standard', now, now, s_t3.expires_at, now, now)
                ca = generate_project_ca(engine, kek=s.kek, actor=act_adm, project_id=proj_id)['ca']
                cred1 = mint_proxy_credential(engine, r, actor=act_t1, project_id=proj_id, salt=s.session_hash_salt)
                cred2 = mint_proxy_credential(engine, r, actor=act_t2, project_id=proj_id, salt=s.session_hash_salt)
                cred3 = mint_proxy_credential(engine, r, actor=act_t3, project_id=proj_id, salt=s.session_hash_salt)
                # Export ONLY public CA cert PEM for client trust verification (never private key).
                with engine.begin() as conn:
                    set_rls_context(conn, platform_role='admin')
                    ca_pem = conn.execute(text("SELECT cert_pem FROM public.project_cas WHERE project_id = :p AND status = 'active'"), {{'p': str(proj_id)}}).scalar_one()
                print('SEED_JSON:' + json.dumps({{'project_id': str(proj_id), 'cred1': cred1['secret'], 'cred1_id': cred1['credential_id'], 'cred2': cred2['secret'], 'cred3': cred3['secret'], 'ca_pem': ca_pem}}))
                """
            )

            # Wait for Redis, internal_api, target, Caddy, mitmproxy, Juice Shop & DVWA.
            for _ in range(90):
                r_ok = _run(["docker", "exec", REDIS_NAME, "redis-cli", "PING"], check=False)
                t_ok = _run(["docker", "logs", TARGET_NAME], check=False)
                c_ok = _run(["docker", "logs", CADDY_NAME], check=False)
                i_ok = _run(["docker", "logs", INTAPI_NAME], check=False)
                m_ok = _run(
                    ["docker", "exec", MITM_NAME, "python", "-c", "import socket; s=socket.create_connection(('127.0.0.1', 8888), timeout=1); s.close()"],
                    check=False,
                )
                if (
                    "NOAUTH" in (r_ok.stdout + r_ok.stderr)
                    and "TARGET_READY" in t_ok.stdout
                    and "serving initial configuration" in (c_ok.stdout + c_ok.stderr)
                    and "Application startup complete" in (i_ok.stdout + i_ok.stderr)
                    and m_ok.returncode == 0
                ):
                    break
                time.sleep(0.5)
            else:
                raise AssertionError(
                    "Core p2t6a services failed to become ready:\n"
                    f"INTAPI: {_run(['docker', 'logs', INTAPI_NAME], check=False).stderr}\n"
                    f"MITM: {_run(['docker', 'logs', MITM_NAME], check=False).stdout} {_run(['docker', 'logs', MITM_NAME], check=False).stderr}"
                )

            # Seed using a one-shot helper attached to DATA_NET and NET.
            seed_res = _run([
                "docker", "run", "--rm", "--network", NET,
                "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "-u", "1000:1000",
                "-e", "BREACHLAB_ENV=test", "-e", "BREACHLAB_ROLE=api", "-e", "SECRETS_DIR=/run/secrets",
                "-e", f"POSTGRES_DB={TEST_DB}", "-e", "POSTGRES_HOST=postgres", "-e", "POSTGRES_PORT=5432", "-e", "POSTGRES_USER=app_rw",
                "-e", f"REDIS_HOST={REDIS_IP}", "-e", "REDIS_PORT=6379", "-e", "REDIS_USERNAME=breachlab_app",
                "-v", f"{sec_dir / 'kek'}:/run/secrets/kek:ro",
                "-v", f"{sec_dir / 'audit_hmac_key'}:/run/secrets/audit_hmac_key:ro",
                "-v", f"{sec_dir / 'session_hash_salt'}:/run/secrets/session_hash_salt:ro",
                "-v", f"{sec_dir / 'pg_app_rw_password'}:/run/secrets/pg_app_rw_password:ro",
                "-v", f"{sec_dir / 'redis_password'}:/run/secrets/redis_password:ro",
                "-v", f"{sec_dir / 'redis_password'}:/run/secrets/test_redis_pw:ro",
                BACKEND_IMG, "python", "-c", seed_code,
            ], check=False)
            # Note: single --network NET cannot reach postgres directly; attach via temp name & connect DATA_NET!
            if seed_res.returncode != 0:
                sname = "breachlab-p2t6a-seeder"
                _run(["docker", "rm", "-f", sname], check=False)
                _run([
                    "docker", "create", "--name", sname, "--network", NET,
                    "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                    "-u", "1000:1000",
                    "-e", "BREACHLAB_ENV=test", "-e", "BREACHLAB_ROLE=api", "-e", "SECRETS_DIR=/run/secrets",
                    "-e", f"POSTGRES_DB={TEST_DB}", "-e", "POSTGRES_HOST=postgres", "-e", "POSTGRES_PORT=5432", "-e", "POSTGRES_USER=app_rw",
                    "-e", f"REDIS_HOST={REDIS_IP}", "-e", "REDIS_PORT=6379", "-e", "REDIS_USERNAME=breachlab_app",
                    "-v", f"{sec_dir / 'kek'}:/run/secrets/kek:ro",
                    "-v", f"{sec_dir / 'audit_hmac_key'}:/run/secrets/audit_hmac_key:ro",
                    "-v", f"{sec_dir / 'session_hash_salt'}:/run/secrets/session_hash_salt:ro",
                    "-v", f"{sec_dir / 'pg_app_rw_password'}:/run/secrets/pg_app_rw_password:ro",
                    "-v", f"{sec_dir / 'redis_password'}:/run/secrets/redis_password:ro",
                    "-v", f"{sec_dir / 'redis_password'}:/run/secrets/test_redis_pw:ro",
                    BACKEND_IMG, "python", "-c", seed_code,
                ])
                _run(["docker", "network", "connect", DATA_NET, sname])
                try:
                    seed_res = _run(["docker", "start", "-a", sname])
                finally:
                    _run(["docker", "rm", "-f", sname], check=False)
            seed_line = [ln for ln in seed_res.stdout.splitlines() if ln.startswith("SEED_JSON:")][-1]
            cls._seed = json.loads(seed_line[len("SEED_JSON:") :])
            ca_pub = lab_dir / "project-ca.crt"
            ca_pub.write_text(cls._seed["ca_pem"], encoding="utf-8")
            os.chmod(ca_pub, 0o444)

            # Wait for Juice Shop (:3000) and DVWA (:80) readiness directly inside isolated network.
            wait_apps = textwrap.dedent(
                f"""
                import socket, time
                def ready(host, port, path):
                    try:
                        s = socket.create_connection((host, port), timeout=2)
                        s.sendall(f'GET {{path}} HTTP/1.1\\r\\nHost: {{host}}\\r\\nConnection: close\\r\\n\\r\\n'.encode())
                        d = s.recv(512)
                        s.close()
                        return b'HTTP/1.' in d
                    except OSError:
                        return False
                for i in range(120):
                    if ready('{JUICE_IP}', 3000, '/') and ready('{DVWA_IP}', 80, '/login.php'):
                        print('LAB_APPS_READY', i)
                        raise SystemExit(0)
                    time.sleep(1.0)
                raise SystemExit('LAB_APPS_TIMEOUT')
                """
            )
            _run(["docker", "run", "--rm", "--network", NET, PROXY_IMG, "python", "-c", wait_apps], timeout=180.0)
        except Exception:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls) -> None:
        for cname in (MITM_NAME, INTAPI_NAME, REDIS_NAME, TARGET_NAME, CADDY_NAME, JUICE_NAME, DVWA_NAME, "breachlab-p2t6a-seeder"):
            _run(["docker", "rm", "-f", cname], check=False)
        _run(["docker", "network", "rm", NET], check=False)
        _psql_super(
            f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{TEST_DB}' AND pid <> pg_backend_pid();",
            db="postgres",
            check=False,
        )
        _psql_super(f"DROP DATABASE IF EXISTS {TEST_DB};", db="postgres", check=False)
        if hasattr(cls, "_td") and cls._td.exists():
            shutil.rmtree(cls._td, ignore_errors=True)

    def test_01_auth_http_https_h2_lab_apps_blocks_history_slow_and_50rps(self) -> None:
        cred1 = self._seed["cred1"]
        cred2 = self._seed["cred2"]
        cred3 = self._seed["cred3"]
        pid = self._seed["project_id"]
        client_script = textwrap.dedent(
            f"""
            import base64, concurrent.futures, hashlib, json, socket, ssl, statistics, time
            import h2.config, h2.connection, h2.events
            from cryptography import x509

            MITM = ('{MITM_IP}', 8888)
            CA_FILE = '/lab/project-ca.crt'
            CRED1 = '{cred1}'
            CRED2 = '{cred2}'
            CRED3 = '{cred3}'

            def pa(secret, user='anyuser'):
                return 'Basic ' + base64.b64encode(f'{{user}}:{{secret}}'.encode()).decode()

            def raw_http_via_proxy(method, url, host_hdr, *, auth=None, extra_hdrs=(), body=b'', timeout=8.0):
                s = socket.create_connection(MITM, timeout=timeout)
                s.settimeout(timeout)
                lines = [f'{{method}} {{url}} HTTP/1.1', f'Host: {{host_hdr}}']
                if auth: lines.append(f'Proxy-Authorization: {{auth}}')
                for k, v in extra_hdrs: lines.append(f'{{k}}: {{v}}')
                if body: lines.append(f'Content-Length: {{len(body)}}')
                lines.append('Connection: close')
                s.sendall(('\\r\\n'.join(lines) + '\\r\\n\\r\\n').encode('latin-1') + body)
                buf = b''
                while True:
                    try:
                        d = s.recv(65536)
                        if not d: break
                        buf += d
                    except socket.timeout:
                        break
                s.close()
                if b'\\r\\n\\r\\n' not in buf:
                    return 0, {{}}, buf
                head, rest = buf.split(b'\\r\\n\\r\\n', 1)
                head_lines = head.decode('latin-1').split('\\r\\n')
                status = int(head_lines[0].split()[1])
                hdrs = {{ln.split(':', 1)[0].strip().lower(): ln.split(':', 1)[1].strip() for ln in head_lines[1:] if ':' in ln}}
                return status, hdrs, rest

            def connect_tunnel(host, port, *, auth=None):
                s = socket.create_connection(MITM, timeout=8.0)
                s.settimeout(8.0)
                hdrs = f'CONNECT {{host}}:{{port}} HTTP/1.1\\r\\nHost: {{host}}:{{port}}\\r\\n'
                if auth: hdrs += f'Proxy-Authorization: {{auth}}\\r\\n'
                s.sendall((hdrs + '\\r\\n').encode('latin-1'))
                buf = b''
                while b'\\r\\n\\r\\n' not in buf:
                    d = s.recv(4096)
                    if not d: break
                    buf += d
                st = int(buf.split(b'\\r\\n', 1)[0].split()[1]) if buf else 0
                if st != 200 and b'\\r\\n\\r\\n' in buf:
                    head_b, rest_b = buf.split(b'\\r\\n\\r\\n', 1)
                    cl = 0
                    for ln in head_b.decode('latin-1').split('\\r\\n')[1:]:
                        if ln.lower().startswith('content-length:'):
                            cl = int(ln.split(':', 1)[1].strip())
                    while len(rest_b) < cl:
                        d = s.recv(4096)
                        if not d:
                            break
                        rest_b += d
                    buf = head_b + b'\\r\\n\\r\\n' + rest_b
                return s, st, buf

            def wrap_tls(s, host, alpn=()):
                ctx = ssl.create_default_context(cafile=CA_FILE)
                if alpn: ctx.set_alpn_protocols(list(alpn))
                return ctx.wrap_socket(s, server_hostname=host)

            def h1_get_tls(s, host, port, path, extra=()):
                lines = [f'GET {{path}} HTTP/1.1', f'Host: {{host}}:{{port}}']
                lines.extend(f'{{k}}: {{v}}' for k, v in extra)
                lines.append('Connection: close')
                s.sendall(('\\r\\n'.join(lines) + '\\r\\n\\r\\n').encode('latin-1'))
                buf = b''
                while True:
                    d = s.recv(65536)
                    if not d: break
                    buf += d
                head, body = buf.split(b'\\r\\n\\r\\n', 1)
                hlines = head.decode('latin-1').split('\\r\\n')
                hdrs = {{ln.split(':', 1)[0].strip().lower(): ln.split(':', 1)[1].strip() for ln in hlines[1:] if ':' in ln}}
                return int(hlines[0].split()[1]), hdrs, body

            # 1. Proxy Auth 407 (missing & wrong).
            st_no, h_no, b_no = raw_http_via_proxy('GET', 'http://lab-target.internal:18080/ok', 'lab-target.internal:18080')
            assert st_no == 407 and 'basic' in h_no.get('proxy-authenticate', '').lower() and 'mitmproxy' not in h_no.get('server', '').lower(), (st_no, h_no, b_no)
            st_bad, _, _ = raw_http_via_proxy('GET', 'http://lab-target.internal:18080/ok', 'lab-target.internal:18080', auth=pa('wrong-secret'))
            assert st_bad == 407, st_bad

            # 2. HTTP/1.1 + secret header/body for redaction check + out-of-scope + CL+TE + WS + pass-through.
            st_ok, h_ok, b_ok = raw_http_via_proxy(
                'POST', 'http://lab-target.internal:18080/hist-check?token=qsSecret77', 'lab-target.internal:18080',
                auth=pa(CRED1, user='spoofed-admin'),
                extra_hdrs=[('Authorization', 'Bearer hdrSecret88'), ('Content-Type', 'application/json')],
                body=b'{{"password":"bodySecret99"}}',
            )
            assert st_ok == 200, (st_ok, b_ok)

            st_oos, _, b_oos = raw_http_via_proxy('GET', 'http://evil.internal:18080/no', 'evil.internal:18080', auth=pa(CRED1))
            assert st_oos == 403 and b'SCOPE_VIOLATION' in b_oos, (st_oos, b_oos)

            st_smug, _, _ = raw_http_via_proxy(
                'POST', 'http://lab-target.internal:18080/sm', 'lab-target.internal:18080',
                auth=pa(CRED1),
                extra_hdrs=[('Content-Length', '4'), ('Transfer-Encoding', 'chunked')],
                body=b'0\\r\\n\\r\\n',
            )
            assert st_smug in (400, 403), st_smug

            # WS upgrade against an HTTP-only scope rule (bench1.internal) MUST be blocked 403 SCOPE_VIOLATION.
            st_ws, _, b_ws = raw_http_via_proxy(
                'GET', 'http://bench1.internal:18080/ws', 'bench1.internal:18080',
                auth=pa(CRED1),
                extra_hdrs=[('Upgrade', 'websocket'), ('Connection', 'Upgrade'), ('Sec-WebSocket-Key', 'dGhlIHNhbXBsZSBub25jZQ=='), ('Sec-WebSocket-Version', '13')],
            )
            assert st_ws == 403 and b'SCOPE_VIOLATION' in b_ws, (st_ws, b_ws)

            # RFC 1918 lab IP pass-through MUST stay blocked with ZERO bypass in Part B too!
            s_pt, st_pt, b_pt = connect_tunnel('passthrough.internal', 18446, auth=pa(CRED1))
            s_pt.close()
            assert st_pt == 403 and b'EGRESS_ADDRESS_BLOCKED' in b_pt, (st_pt, b_pt)

            # 3. Safe chunked upload streaming.
            s_up = socket.create_connection(MITM, timeout=5.0)
            payload = b'chunk-data-' * 500
            exp_sha = hashlib.sha256(payload).hexdigest()
            s_up.sendall(
                f'POST http://lab-target.internal:18080/upload HTTP/1.1\\r\\nHost: lab-target.internal:18080\\r\\nProxy-Authorization: {{pa(CRED1)}}\\r\\nTransfer-Encoding: chunked\\r\\nConnection: close\\r\\n\\r\\n{{len(payload):x}}\\r\\n'.encode()
                + payload + b'\\r\\n0\\r\\n\\r\\n'
            )
            up_buf = b''
            while True:
                d = s_up.recv(4096)
                if not d: break
                up_buf += d
            s_up.close()
            up_json = json.loads(up_buf.split(b'\\r\\n\\r\\n', 1)[1].decode())
            assert up_json['sha256'] == exp_sha, up_json

            # 4. HTTPS MITM -> verify distinct ECDSA P-256 leaf cert signed by Project CA.
            s_tls, st_c, _ = connect_tunnel('lab-target.internal', 18443, auth=pa(CRED1))
            assert st_c == 200, st_c
            ts = wrap_tls(s_tls, 'lab-target.internal')
            cert = x509.load_der_x509_certificate(ts.getpeercert(binary_form=True))
            assert 'BreachLab Project CA' in cert.issuer.rfc4514_string(), cert.issuer.rfc4514_string()
            assert 'ECPublicKey' in type(cert.public_key()).__name__, type(cert.public_key()).__name__
            st_https, h_https, b_https = h1_get_tls(ts, 'lab-target.internal', 18443, '/https-ok')
            ts.close()
            assert st_https == 200 and b'"tls": true' in b_https and 'mitmproxy' not in h_https.get('server', '').lower(), (st_https, h_https, b_https)

            # 5. Untrusted upstream TLS -> BreachLab JSON 502 UPSTREAM_TLS_ERROR (no HTML, no Server: mitmproxy).
            s_u, st_u, _ = connect_tunnel('lab-target.internal', 18444, auth=pa(CRED1))
            assert st_u == 200, st_u
            tu = wrap_tls(s_u, 'lab-target.internal')
            st_502, h_502, b_502 = h1_get_tls(tu, 'lab-target.internal', 18444, '/tls-bad')
            tu.close()
            assert st_502 == 502 and b'UPSTREAM_TLS_ERROR' in b_502 and b'<html' not in b_502.lower() and 'mitmproxy' not in h_502.get('server', '').lower(), (st_502, h_502, b_502)

            # 6. HTTP/2 via real Caddy H2 + Spike Catch #3 (:authority mismatch -> 403).
            s_h2, st_h2, _ = connect_tunnel('lab-h2.internal', 18445, auth=pa(CRED1))
            assert st_h2 == 200, st_h2
            th2 = wrap_tls(s_h2, 'lab-h2.internal', alpn=('h2',))
            assert th2.selected_alpn_protocol() == 'h2'
            hc = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True, header_encoding='utf-8'))
            hc.initiate_connection()
            hc.send_headers(1, [(':method', 'GET'), (':scheme', 'https'), (':authority', 'lab-h2.internal:18445'), (':path', '/real-h2')], end_stream=True)
            th2.sendall(hc.data_to_send())
            hdr1 = {{}}; body1 = b''; done1 = False
            while not done1:
                d = th2.recv(65536)
                if not d: break
                for ev in hc.receive_data(d):
                    if isinstance(ev, h2.events.ResponseReceived) and ev.stream_id == 1: hdr1 = dict(ev.headers)
                    elif isinstance(ev, h2.events.DataReceived) and ev.stream_id == 1:
                        body1 += ev.data; hc.acknowledge_received_data(ev.flow_controlled_length, 1)
                    elif isinstance(ev, h2.events.StreamEnded) and ev.stream_id == 1: done1 = True
                p = hc.data_to_send()
                if p: th2.sendall(p)
            j1 = json.loads(body1.decode())
            assert hdr1.get(':status') == '200' and j1['proto'] == 'HTTP/2.0', (hdr1, j1)

            hc.send_headers(3, [(':method', 'GET'), (':scheme', 'https'), (':authority', 'evil.internal:18445'), (':path', '/real-h2')], end_stream=True)
            th2.sendall(hc.data_to_send())
            hdr3 = {{}}; done3 = False
            while not done3:
                d = th2.recv(65536)
                if not d: break
                for ev in hc.receive_data(d):
                    if isinstance(ev, h2.events.ResponseReceived) and ev.stream_id == 3: hdr3 = dict(ev.headers)
                    elif isinstance(ev, h2.events.StreamEnded) and ev.stream_id == 3: done3 = True
                p = hc.data_to_send()
                if p: th2.sendall(p)
            th2.close()
            assert hdr3.get(':status') == '403', hdr3

            # 7. Real OWASP Juice Shop & DVWA through mitmproxy.
            st_j, _, b_j = raw_http_via_proxy('GET', 'http://juice.internal:3000/rest/products/search?q=apple', 'juice.internal:3000', auth=pa(CRED1))
            assert st_j == 200 and b'apple' in b_j.lower(), (st_j, b_j[:200])
            st_d, h_d, b_d = raw_http_via_proxy('GET', 'http://dvwa.internal:80/login.php', 'dvwa.internal:80', auth=pa(CRED1))
            assert st_d == 200 and b'login' in b_d.lower(), (st_d, h_d, b_d[:200])

            # 8. Wait for 1 s target_rps window to reset, then hold all 10 target_max_http_conn slots simultaneously!
            time.sleep(1.2)
            def _slow_call():
                return raw_http_via_proxy('GET', 'http://lab-target.internal:18080/slow', 'lab-target.internal:18080', auth=pa(CRED1), timeout=6.0)[0]
            with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
                slow_futs = [ex.submit(_slow_call) for _ in range(10)]
                time.sleep(0.2)
                t_fast0 = time.monotonic()
                st_fast, _, _ = raw_http_via_proxy('GET', 'http://juice.internal:3000/', 'juice.internal:3000', auth=pa(CRED2), timeout=4.0)
                fast_dt = time.monotonic() - t_fast0
                slow_sts = [f.result() for f in slow_futs]
            assert st_fast == 200 and fast_dt < 0.8, (st_fast, fast_dt)
            assert all(s == 200 for s in slow_sts), slow_sts

            # Wait 1.2 s so 1 s RPS window resets before 50 RPS benchmark!
            time.sleep(1.2)

            # 9. 50 RPS latency benchmark across 3 users (<=20 RPS ea) x 5 virtual targets (<=10 RPS ea) x 3 s = 150 req (unmodified SPEC §8.1 defaults!).
            hosts = [f'bench{{i}}.internal' for i in range(1, 6)]
            creds = (CRED1, CRED2, CRED3)
            # Baseline direct target latency (10 samples)
            base_ms = []
            for _ in range(10):
                t0 = time.monotonic()
                sb = socket.create_connection(('{TARGET_IP}', 18080), timeout=3.0)
                sb.sendall(b'GET /fast HTTP/1.1\\r\\nHost: bench1.internal:18080\\r\\nConnection: close\\r\\n\\r\\n')
                while sb.recv(4096): pass
                sb.close()
                base_ms.append((time.monotonic() - t0) * 1000.0)
            base_p50 = statistics.median(base_ms)

            def _bench_one(idx):
                h = hosts[idx % 5]
                cred = creds[idx % 3]
                t0 = time.monotonic()
                st, _, body = raw_http_via_proxy('GET', f'http://{{h}}:18080/fast', f'{{h}}:18080', auth=pa(cred), timeout=5.0)
                return st, (time.monotonic() - t0) * 1000.0, body[:200] if st != 200 else b''

            lat_ms = []
            statuses = []
            bad_samples = []
            # Align to start of next wall-clock second (+0.05s) so 50 slots per second stay inside each Redis 1s window.
            now_wall = time.time()
            time.sleep((int(now_wall) + 1.05) - now_wall)
            with concurrent.futures.ThreadPoolExecutor(max_workers=25) as ex:
                futs = []
                start_bench = time.monotonic()
                for sec_i in range(3):
                    for k in range(50):
                        target_t = start_bench + sec_i + (k * 0.018)
                        rem = target_t - time.monotonic()
                        if rem > 0: time.sleep(rem)
                        futs.append(ex.submit(_bench_one, sec_i * 50 + k))
                for f in futs:
                    st, dt, b_err = f.result()
                    statuses.append(st)
                    lat_ms.append(dt)
                    if st != 200 and len(bad_samples) < 5:
                        bad_samples.append((st, b_err))
            ok_count = sum(1 for st in statuses if st == 200)
            lat_ms.sort()
            p50 = lat_ms[len(lat_ms) // 2]
            p95 = lat_ms[min(len(lat_ms) - 1, int(len(lat_ms) * 0.95))]
            p99 = lat_ms[min(len(lat_ms) - 1, int(len(lat_ms) * 0.99))]
            assert ok_count == 150, (ok_count, statuses.count(429), statuses.count(503), set(statuses), bad_samples)

            # Verify target server stats (zero trap hits, zero leaked Proxy-Authorization, zero WS hits, zero PT hits).
            sb = socket.create_connection(('{TARGET_IP}', 18080), timeout=3.0)
            sb.sendall(b'GET /stats HTTP/1.1\\r\\nHost: {TARGET_IP}:18080\\r\\nConnection: close\\r\\n\\r\\n')
            sbuf = b''
            while True:
                d = sb.recv(4096)
                if not d: break
                sbuf += d
            sb.close()
            tstats = json.loads(sbuf.split(b'\\r\\n\\r\\n', 1)[1].decode())
            assert tstats['trap'] == 0 and tstats['proxy_auth_leaked'] == 0 and tstats['ws'] == 0 and tstats['pt'] == 0, tstats

            print('E2E_RESULT:' + json.dumps({{
                'fast_during_slow_ms': round(fast_dt * 1000.0, 2),
                'bench_ok': ok_count,
                'base_p50_ms': round(base_p50, 2),
                'p50_ms': round(p50, 2),
                'p95_ms': round(p95, 2),
                'p99_ms': round(p99, 2),
                'added_p95_ms': round(max(0.0, p95 - base_p50), 2),
                'target_stats': tstats,
            }}))
            """
        )
        res = _run(["docker", "run", "--rm", "--network", NET, "-v", f"{self._td / 'lab'}:/lab:ro", PROXY_IMG, "python", "-c", client_script], timeout=120.0)
        line = [ln for ln in res.stdout.splitlines() if ln.startswith("E2E_RESULT:")][-1]
        metrics = json.loads(line[len("E2E_RESULT:") :])
        print(f"\n[Task 6A metrics] {json.dumps(metrics)}", flush=True)

        # Wait for async history workers to flush the 50 RPS burst (up to 25 s), then verify zero dropped secrets & H2 rows.
        flush_t0 = time.monotonic()
        row_info = ["0", "f", "f", "f", "f"]
        last_count = -1
        stable_ticks = 0
        while time.monotonic() - flush_t0 < 25.0:
            row_info = _psql_super(
                f"SELECT count(*), bool_or(search_text_redacted LIKE '%qsSecret77%'), bool_or(search_text_redacted LIKE '%hdrSecret88%'), bool_or(coalesce(request_preview_redacted,'') LIKE '%bodySecret99%'), bool_or(protocol='h2') FROM public.proxy_history WHERE project_id = '{pid}';"
            ).stdout.strip().split("|")
            cur_count = int(row_info[0])
            if cur_count >= 150 and cur_count == last_count:
                stable_ticks += 1
                if stable_ticks >= 2:
                    break
            else:
                stable_ticks = 0
            last_count = cur_count
            time.sleep(0.5)
        flush_dt = round(time.monotonic() - flush_t0, 2)
        mitm_logs = _run(["docker", "logs", MITM_NAME], check=False)
        hist_warns = [ln for ln in (mitm_logs.stdout + "\n" + mitm_logs.stderr).splitlines() if "History capture" in ln]
        print(f"[Task 6A history] count={row_info[0]} flush_s={flush_dt} warnings={len(hist_warns)}", flush=True)
        if hist_warns:
            print("[Task 6A history warnings] " + "\n".join(hist_warns[:10]), flush=True)
        self.assertGreaterEqual(int(row_info[0]), 150, (row_info, hist_warns[:5]))
        self.assertEqual(row_info[1], "f", row_info)
        self.assertEqual(row_info[2], "f", row_info)
        self.assertEqual(row_info[3], "f", row_info)
        self.assertEqual(row_info[4], "t", row_info)

        # Verify zero CA private key files written anywhere inside mitmproxy container confdir or /tmp.
        key_scan = _run(["docker", "exec", MITM_NAME, "sh", "-c", "ls -la /etc/breachlab/mitm_conf /tmp"]).stdout
        self.assertNotIn("mitmproxy-ca.pem", key_scan)

    def test_02_stop_all_blocks_new_and_kills_slow_in_flight_under_5s(self) -> None:
        cred1 = self._seed["cred1"]
        pid = self._seed["project_id"]
        stop_script = textwrap.dedent(
            f"""
            import base64, concurrent.futures, json, socket, time, redis
            MITM = ('{MITM_IP}', 8888)
            CRED1 = '{cred1}'
            PID = '{pid}'
            pa = 'Basic ' + base64.b64encode(f'u:{{CRED1}}'.encode()).decode()
            r = redis.Redis(host='{REDIS_IP}', port=6379, username='breachlab_app', password=open('/run/secrets/test_redis_pw').read().strip(), decode_responses=True, socket_timeout=3.0)

            def hit_slow():
                s = socket.create_connection(MITM, timeout=6.0)
                s.settimeout(6.0)
                t0 = time.monotonic()
                s.sendall(f'GET http://lab-target.internal:18080/slow HTTP/1.1\\r\\nHost: lab-target.internal:18080\\r\\nProxy-Authorization: {{pa}}\\r\\nConnection: close\\r\\n\\r\\n'.encode())
                try:
                    data = s.recv(4096)
                except OSError:
                    data = b''
                s.close()
                return time.monotonic() - t0, data[:64]

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                futs = [ex.submit(hit_slow) for _ in range(3)]
                time.sleep(0.25)
                t_stop = time.monotonic()
                r.set(f'proj:{{PID}}:kill_switch', '1')
                r.publish('kill_switch:events', json.dumps({{'type': 'kill_switch', 'scope_key': f'project:{{PID}}', 'stopped': True}}))
                # New request immediately after Stop-All (<= 1 s) must return 503 KILL_SWITCH_ACTIVE.
                s_new = socket.create_connection(MITM, timeout=3.0)
                s_new.settimeout(3.0)
                s_new.sendall(f'GET http://lab-target.internal:18080/fast HTTP/1.1\\r\\nHost: lab-target.internal:18080\\r\\nProxy-Authorization: {{pa}}\\r\\nConnection: close\\r\\n\\r\\n'.encode())
                new_resp = b''
                while True:
                    chunk = s_new.recv(4096)
                    if not chunk:
                        break
                    new_resp += chunk
                s_new.close()
                block_dt = time.monotonic() - t_stop
                assert b'503' in new_resp and b'KILL_SWITCH_ACTIVE' in new_resp and block_dt <= 1.0, (block_dt, new_resp)
                # All 3 slow in-flight requests must terminate <= 5 s!
                res = [f.result() for f in futs]
                kill_dt = time.monotonic() - t_stop
                assert kill_dt <= 5.0, (kill_dt, res)
            print('STOP_ALL_OK:' + json.dumps({{'block_s': round(block_dt, 3), 'kill_s': round(kill_dt, 3)}}))
            """
        )
        res = _run([
            "docker", "run", "--rm", "--network", NET,
            "-v", f"{self._td / 'secrets' / 'redis_password'}:/run/secrets/test_redis_pw:ro",
            PROXY_IMG, "python", "-c", stop_script,
        ])
        self.assertIn("STOP_ALL_OK:", res.stdout)
        print("\n[Task 6A Stop-All] " + [ln for ln in res.stdout.splitlines() if ln.startswith("STOP_ALL_OK:")][-1], flush=True)


if __name__ == "__main__":
    unittest.main()
