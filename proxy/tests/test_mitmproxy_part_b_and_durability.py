"""Phase 2 Task 6 Part B & zero-loss history durability end-to-end suite.

Runs completely isolated on `--internal` Docker networks (`breachlab_p2t6b_net` `172.31.149.0/24`
and `breachlab_p2t6b_ptnet` `93.184.216.0/24` with ZERO internet routing) using a dedicated temp DB
(`breachlab_p2t6b_test`), temp Redis ACL, temp mTLS `internal_api`, and real `mitmproxy`.
Never modifies primary `breachlab` DB, Redis, or running primary containers.

Covers:
1. Pass-through end-to-end with ZERO test bypass (public IP on isolated `--internal` network),
   blocking RFC 1918 lab IP / metadata / loopback / unlisted host, zero history storage,
   and <= 5 s termination on rule removal & Stop-All.
2. WebSocket proxying (`permessage-deflate` offer stripped + upstream extension rejected,
   secret redaction in `proxy_ws_messages`, 1 MB frame limit, 30/s frame budget, 5/target &
   20/project concurrency caps with non-starvation, and <= 5 s closure on credential revoke,
   scope change, and Stop-All).
3. History durability: backend outage (0 unrecorded forwarded requests + auto-recovery),
   graceful shutdown (`SIGTERM` drains all), and `SIGKILL` mid-traffic (0 unrecorded forwarded).
4. Sustained 50 RPS for 5 full minutes (300 s, 15,000 requests across 2 projects x 3 users x
   5 virtual targets under 100% unmodified SPEC §8.1 defaults), zero lost rows, latency metrics.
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
TEST_DB = "breachlab_p2t6b_test"
NET = "breachlab_p2t6b_net"
SUBNET = "172.31.149.0/24"
PT_NET = "breachlab_p2t6b_ptnet"
PT_SUBNET = "93.184.216.0/24"
DATA_NET = "breachlab_data_net"

REDIS_NAME = "breachlab-p2t6b-redis"
INTAPI_NAME = "breachlab-p2t6b-internal-api"
MITM_NAME = "breachlab-p2t6b-mitmproxy"
TARGET_NAME = "breachlab-p2t6b-target"
PT_TARGET_NAME = "breachlab-p2t6b-pt-target"

REDIS_IP = "172.31.149.10"
INTAPI_IP = "172.31.149.11"
MITM_IP = "172.31.149.12"
TARGET_IP = "172.31.149.20"
PT_REAL_IP = "93.184.216.34"
PT_MITM_IP = "93.184.216.12"

BACKEND_IMG = "breachlab-backend:phase1-task1"
PROXY_IMG = "breachlab-mitmproxy:phase2-task6"
REDIS_IMG = "redis:7-alpine@sha256:8da19c7399dca900c6822a1cf30f9d2285585e2c4b457ff4095b0f4500054d3f"


def _run(cmd: list[str], *, check: bool = True, input_text: str | None = None, timeout: float = 420.0) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=str(ROOT), input=input_text, capture_output=True, text=True, check=False, timeout=timeout)
    if check and proc.returncode != 0:
        raise AssertionError(
            f"Command failed (rc={proc.returncode}): {cmd[:10]}\nSTDOUT:\n{proc.stdout[-2000:]}\nSTDERR:\n{proc.stderr[-2000:]}"
        )
    return proc


def _psql_super(sql: str, *, db: str = TEST_DB, check: bool = True) -> subprocess.CompletedProcess[str]:
    return _run(
        [
            "docker", "compose", "exec", "-T", "postgres", "sh", "-c",
            f'PGPASSWORD="$(cat /run/secrets/pg_superuser_password)" psql -v ON_ERROR_STOP=1 -U postgres -d {db} -At -F "|"',
        ],
        input_text=sql,
        check=check,
    )


_LAB_SERVER_SCRIPT = textwrap.dedent(
    """
    import base64, hashlib, http.server, json, socket, socketserver, ssl, struct, sys, threading, time

    CERT_DIR = sys.argv[1]
    MODE = sys.argv[2]  # "main" or "pt"
    STATS = {'http': 0, 'http_bench': 0, 'http_dur': 0, 'pt': 0, 'ws_open': 0, 'ws_ext_seen': 0, 'ws_msgs': 0}
    LOCK = threading.Lock()

    class HttpHandler(http.server.BaseHTTPRequestHandler):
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
            with LOCK:
                if self.path == '/stats':
                    return self._send_json(200, STATS)
                if self.path == '/reset-stats':
                    for k in list(STATS): STATS[k] = 0
                    return self._send_json(200, {'reset': True})
                STATS['http'] += 1
                if self.path.startswith('/bench'): STATS['http_bench'] += 1
                if self.path.startswith('/dur'): STATS['http_dur'] += 1
            if MODE == 'pt':
                with LOCK: STATS['pt'] += 1
                return self._send_json(200, {'pt': True, 'path': self.path})
            return self._send_json(200, {'ok': True, 'path': self.path})

    class ThreadedHTTP(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    def _ws_read_frame(conn):
        def recvn(n):
            buf = bytearray()
            while len(buf) < n:
                d = conn.recv(n - len(buf))
                if not d: return None
                buf.extend(d)
            return bytes(buf)
        hdr = recvn(2)
        if not hdr: return None, None
        opcode = hdr[0] & 0x0F
        masked = (hdr[1] & 0x80) != 0
        ln = hdr[1] & 0x7F
        if ln == 126:
            ext = recvn(2)
            if not ext: return None, None
            ln = struct.unpack('!H', ext)[0]
        elif ln == 127:
            ext = recvn(8)
            if not ext: return None, None
            ln = struct.unpack('!Q', ext)[0]
        if ln > 2 * 1024 * 1024:
            return 8, b''
        mask = recvn(4) if masked else b''
        data = recvn(ln) if ln else b''
        if data is None: return None, None
        if masked:
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        return opcode, data

    def _ws_send_frame(conn, opcode, payload):
        ln = len(payload)
        hdr = bytes([0x80 | opcode])
        if ln < 126:
            hdr += bytes([ln])
        elif ln < 65536:
            hdr += bytes([126]) + struct.pack('!H', ln)
        else:
            hdr += bytes([127]) + struct.pack('!Q', ln)
        conn.sendall(hdr + payload)

    def serve_ws(port, force_deflate=False):
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(('0.0.0.0', port))
        srv.listen(64)
        def handle(conn):
            try:
                conn.settimeout(60.0)
                buf = b''
                while b'\\r\\n\\r\\n' not in buf:
                    d = conn.recv(4096)
                    if not d: return
                    buf += d
                head = buf.decode('latin-1').split('\\r\\n')
                hdrs = {}
                for ln in head[1:]:
                    if ':' in ln:
                        k, v = ln.split(':', 1)
                        hdrs[k.strip().lower()] = v.strip()
                if hdrs.get('sec-websocket-extensions'):
                    with LOCK: STATS['ws_ext_seen'] += 1
                key = hdrs.get('sec-websocket-key', '')
                acc = base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
                resp = f'HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Accept: {acc}\\r\\n'
                if force_deflate:
                    resp += 'Sec-WebSocket-Extensions: permessage-deflate\\r\\n'
                resp += '\\r\\n'
                conn.sendall(resp.encode('latin-1'))
                with LOCK: STATS['ws_open'] += 1
                while True:
                    op, data = _ws_read_frame(conn)
                    if op is None or op == 8:
                        break
                    if op == 9:
                        _ws_send_frame(conn, 10, data)
                        continue
                    if op in (1, 2):
                        with LOCK: STATS['ws_msgs'] += 1
                        _ws_send_frame(conn, op, data)
            except OSError:
                pass
            finally:
                try: conn.close()
                except OSError: pass
        while True:
            c, _ = srv.accept()
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    if MODE == 'main':
        threading.Thread(target=lambda: ThreadedHTTP(('0.0.0.0', 18080), HttpHandler).serve_forever(), daemon=True).start()
        threading.Thread(target=lambda: serve_ws(18081, False), daemon=True).start()
        threading.Thread(target=lambda: serve_ws(18082, True), daemon=True).start()
    else:
        srv = ThreadedHTTP(('0.0.0.0', 18446), HttpHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(f'{CERT_DIR}/pt.crt', f'{CERT_DIR}/pt.key')
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()

    print('READY', MODE, flush=True)
    while True:
        time.sleep(10)
    """
)


def _gen_ephemeral_secrets_and_certs(td: Path) -> None:
    sec = td / "secrets"
    hist = td / "history"
    lab = td / "lab"
    sec.mkdir(mode=0o700, parents=True)
    hist.mkdir(mode=0o700, parents=True)
    lab.mkdir(mode=0o755, parents=True)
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
        lab = Path('{lab}')
        now = datetime.datetime.now(datetime.timezone.utc)

        def ws(path, data):
            path.write_bytes(data); os.chmod(path, 0o400)

        ws(sec / 'proxy_control_token', base64.b64encode(os.urandom(32)))
        ws(sec / 'redis_password', os.urandom(32).hex().encode())
        ws(sec / 'redis_proxy_password', os.urandom(32).hex().encode())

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

        pem_c = lambda c: c.public_bytes(serialization.Encoding.PEM)
        pem_k = lambda k: k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())

        mca_c, mca_k = mk_ca('P2T6B mTLS CA')
        srv_c, srv_k = mk_leaf(mca_c, mca_k, 'internal-api', ExtendedKeyUsageOID.SERVER_AUTH, [x509.DNSName('internal-api'), x509.DNSName('localhost'), x509.IPAddress(ipaddress.IPv4Address('{INTAPI_IP}'))])
        cli_c, cli_k = mk_leaf(mca_c, mca_k, 'breachlab-mitmproxy', ExtendedKeyUsageOID.CLIENT_AUTH, [x509.DNSName('breachlab-mitmproxy')])
        ws(sec / 'internal_mtls_ca_cert.pem', pem_c(mca_c))
        ws(sec / 'internal_api_tls_cert.pem', pem_c(srv_c))
        ws(sec / 'internal_api_tls_key.pem', pem_k(srv_k))
        ws(sec / 'proxy_mtls_client_cert.pem', pem_c(cli_c))
        ws(sec / 'proxy_mtls_client_key.pem', pem_k(cli_k))

        ptca_c, ptca_k = mk_ca('PT Origin CA')
        pt_c, pt_k = mk_leaf(ptca_c, ptca_k, 'pt-real.internal', ExtendedKeyUsageOID.SERVER_AUTH, [x509.DNSName('pt-real.internal')])
        for name, data in (('pt-ca.crt', pem_c(ptca_c)), ('pt.crt', pem_c(pt_c)), ('pt.key', pem_k(pt_k))):
            p = lab / name; p.write_bytes(data); os.chmod(p, 0o444)
        """
    )
    _run(["docker", "run", "--rm", "--network", "none", "-v", f"{td}:{td}", PROXY_IMG, "python", "-c", script])
    os.chmod(sec, 0o700)
    os.chmod(hist, 0o700)


class MitmproxyPartBAndDurabilityTests(unittest.TestCase):
    _td: Path
    _seed: dict

    @classmethod
    def _start_mitmproxy(cls) -> None:
        sec_dir = cls._td / "secrets"
        dns_map = ",".join(
            [
                f"target.internal={TARGET_IP}",
                f"ws-target.internal={TARGET_IP}",
                f"ws-badext.internal={TARGET_IP}",
                f"ws-kill.internal={TARGET_IP}",
                f"ws-scope.internal={TARGET_IP}",
                f"ws-stop.internal={TARGET_IP}",
                *[f"ws{i}.internal={TARGET_IP}" for i in range(1, 6)],
                *[f"pa-b{i}.internal={TARGET_IP}" for i in range(1, 6)],
                *[f"pb-b{i}.internal={TARGET_IP}" for i in range(1, 6)],
                f"pt-real.internal={PT_REAL_IP}",
                f"pt-private.internal={TARGET_IP}",
                "pt-meta.internal=169.254.169.254",
                "pt-loop.internal=127.0.0.1",
                f"pt-unlisted.internal={PT_REAL_IP}",
            ]
        )
        _run(["docker", "rm", "-f", MITM_NAME], check=False)
        _run([
            "docker", "create", "--name", MITM_NAME, "--network", NET, "--ip", MITM_IP,
            "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
            "--tmpfs", "/tmp:size=64m,noexec,nosuid,nodev,uid=1000,gid=1000,mode=0700",
            "-u", "1000:1000",
            "-e", "SECRETS_DIR=/run/secrets",
            "-e", "HOME=/tmp",
            "-e", "INTERNAL_API_URL=https://internal-api:8001",
            "-e", f"REDIS_HOST={REDIS_IP}",
            "-e", "REDIS_PORT=6379",
            "-e", "REDIS_PROXY_USERNAME=breachlab_proxy",
            "-e", f"PROXY_LAB_DNS_OVERRIDES={dns_map}",
            "-e", "PLATFORM_RESERVED_CIDRS=172.30.10.0/24,172.30.11.0/24,172.30.12.0/24,172.30.13.0/24,172.30.15.0/24,172.30.16.0/24,172.30.17.0/24",
            "-v", f"{sec_dir / 'redis_proxy_password'}:/run/secrets/redis_proxy_password:ro",
            "-v", f"{sec_dir / 'proxy_control_token'}:/run/secrets/proxy_control_token:ro",
            "-v", f"{sec_dir / 'internal_mtls_ca_cert.pem'}:/run/secrets/internal_mtls_ca_cert:ro",
            "-v", f"{sec_dir / 'proxy_mtls_client_cert.pem'}:/run/secrets/proxy_mtls_client_cert:ro",
            "-v", f"{sec_dir / 'proxy_mtls_client_key.pem'}:/run/secrets/proxy_mtls_client_key:ro",
            PROXY_IMG,
        ])
        _run(["docker", "network", "connect", "--ip", PT_MITM_IP, PT_NET, MITM_NAME])
        _run(["docker", "start", MITM_NAME])
        for _ in range(60):
            chk = _run(
                ["docker", "exec", MITM_NAME, "python", "-c", "import socket; s=socket.create_connection(('127.0.0.1', 8888), timeout=1); s.close()"],
                check=False,
            )
            if chk.returncode == 0:
                return
            time.sleep(0.25)
        raise AssertionError(f"mitmproxy failed to listen:\n{_run(['docker', 'logs', MITM_NAME], check=False).stderr}")

    @classmethod
    def setUpClass(cls) -> None:
        cls._td = Path(tempfile.mkdtemp(prefix="breachlab_p2t6b_", dir=str(Path.home() / ".cache")))
        cls._td.chmod(0o755)
        try:
            _gen_ephemeral_secrets_and_certs(cls._td)
            (cls._td / "lab" / "srv.py").write_text(_LAB_SERVER_SCRIPT, encoding="utf-8")
            (cls._td / "lab" / "srv.py").chmod(0o444)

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

            for cname in (MITM_NAME, INTAPI_NAME, REDIS_NAME, TARGET_NAME, PT_TARGET_NAME, "breachlab-p2t6b-seeder"):
                _run(["docker", "rm", "-f", cname], check=False)
            for net in (NET, PT_NET):
                _run(["docker", "network", "rm", net], check=False)
            _run(["docker", "network", "create", "--internal", "--subnet", SUBNET, NET])
            _run(["docker", "network", "create", "--internal", "--subnet", PT_SUBNET, PT_NET])

            sec_dir = cls._td / "secrets"
            hist_dir = cls._td / "history"
            lab_dir = cls._td / "lab"

            _run([
                "docker", "run", "-d", "--name", REDIS_NAME, "--network", NET, "--ip", REDIS_IP,
                "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "--tmpfs", "/tmp:size=16m,noexec,nosuid,nodev,uid=1000,gid=1000,mode=0700",
                "--tmpfs", "/data:size=32m,noexec,nosuid,nodev,uid=1000,gid=1000,mode=0700",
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
                "uvicorn", "app.internal_main:app", "--host", "0.0.0.0", "--port", "8001", "--workers", "4", "--no-server-header",
                "--ssl-certfile", "/run/secrets/internal_api_tls_cert.pem",
                "--ssl-keyfile", "/run/secrets/internal_api_tls_key.pem",
                "--ssl-ca-certs", "/run/secrets/internal_mtls_ca_cert.pem",
                "--ssl-cert-reqs", "2",
                "--ssl-ciphers", "ECDHE+AESGCM:ECDHE+CHACHA20:DHE+AESGCM:DHE+CHACHA20",
            ])
            _run(["docker", "network", "connect", DATA_NET, INTAPI_NAME])

            _run([
                "docker", "run", "-d", "--name", TARGET_NAME, "--network", NET, "--ip", TARGET_IP,
                "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "-v", f"{lab_dir}:/lab:ro", PROXY_IMG, "python", "/lab/srv.py", "/lab", "main",
            ])
            _run([
                "docker", "run", "-d", "--name", PT_TARGET_NAME, "--network", PT_NET, "--ip", PT_REAL_IP,
                "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "-v", f"{lab_dir}:/lab:ro", PROXY_IMG, "python", "/lab/srv.py", "/lab", "pt",
            ])

            for _ in range(60):
                r_ok = _run(["docker", "exec", REDIS_NAME, "redis-cli", "PING"], check=False)
                i_ok = _run(["docker", "logs", INTAPI_NAME], check=False)
                t_ok = _run(["docker", "logs", TARGET_NAME], check=False)
                p_ok = _run(["docker", "logs", PT_TARGET_NAME], check=False)
                if (
                    "NOAUTH" in (r_ok.stdout + r_ok.stderr)
                    and "Application startup complete" in (i_ok.stdout + i_ok.stderr)
                    and "READY main" in t_ok.stdout
                    and "READY pt" in p_ok.stdout
                ):
                    break
                time.sleep(0.5)
            else:
                raise AssertionError("Core p2t6b services failed to start.")

            cls._start_mitmproxy()

            # Seed 2 projects (proj_a, proj_b), each with 3 testers + 5 bench targets (unmodified SPEC §8.1 defaults!).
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

                def seed_project(slug, prefix, include_pt=False, include_ws=False):
                    with engine.begin() as conn:
                        set_rls_context(conn, platform_role='admin')
                        adm = uuid.uuid4()
                        testers = [uuid.uuid4(), uuid.uuid4(), uuid.uuid4()]
                        pid = uuid.uuid4()
                        conn.execute(text("INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES (:id, :e, :p, 'admin', 'active')"), {{'id': str(adm), 'e': f'adm@{{slug}}.test', 'p': pw_hash}})
                        for idx, uid in enumerate(testers):
                            conn.execute(text("INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES (:id, :e, :p, 'standard', 'active')"), {{'id': str(uid), 'e': f't{{idx}}@{{slug}}.test', 'p': pw_hash}})
                        conn.execute(text("INSERT INTO public.projects (id, slug, name, status, scope_hash, created_by) VALUES (:id, :sl, :nm, 'active', :sh, :cb)"), {{'id': str(pid), 'sl': slug, 'nm': slug.upper(), 'sh': '0'*64, 'cb': str(adm)}})
                        for uid in testers:
                            conn.execute(text("INSERT INTO public.project_members (project_id, user_id, role) VALUES (:p, :u, 'tester')"), {{'p': str(pid), 'u': str(uid)}})
                        conn.execute(text("INSERT INTO public.kill_switch_state (scope_key, stopped) VALUES ('global', false) ON CONFLICT (scope_key) DO NOTHING"))
                        conn.execute(text("INSERT INTO public.kill_switch_state (scope_key, stopped) VALUES (:pk, false) ON CONFLICT (scope_key) DO NOTHING"), {{'pk': f'project:{{pid}}'}})

                        rules_spec = [('include', 'http', 'target.internal', [18080], '/')]
                        rules_spec.extend([('include', 'http', f'{{prefix}}-b{{i}}.internal', [18080], '/') for i in range(1, 6)])
                        if include_ws:
                            for wh in ('ws-target.internal', 'ws-kill.internal', 'ws-scope.internal', 'ws-stop.internal', *[f'ws{{i}}.internal' for i in range(1, 6)]):
                                rules_spec.append(('include', 'ws', wh, [18081], '/'))
                            rules_spec.append(('include', 'ws', 'ws-badext.internal', [18082], '/'))
                        else:
                            rules_spec.append(('include', 'ws', 'ws-target.internal', [18081], '/'))
                        scope_objs = []
                        for rt, sch, hp, ports, pp in rules_spec:
                            rid = uuid.uuid4()
                            conn.execute(text("INSERT INTO public.scope_rules (id, project_id, rule_type, scheme, host_pattern, is_wildcard, ports, path_prefix, created_by) VALUES (:id, :pid, :rt, :sch, :hp, false, :ports, :pp, :cb)"),
                                         {{'id': str(rid), 'pid': str(pid), 'rt': rt, 'sch': sch, 'hp': hp, 'ports': ports, 'pp': pp, 'cb': str(adm)}})
                            scope_objs.append(ScopeRule(str(rid), rt, hp, None if sch == 'any' else sch, tuple(ports), pp))

                        if include_pt:
                            for pth in ('pt-real.internal', 'pt-private.internal', 'pt-meta.internal', 'pt-loop.internal'):
                                conn.execute(text("INSERT INTO public.passthrough_rules (id, project_id, host_pattern, is_wildcard, ports, justification, created_by) VALUES (:id, :pid, :hp, false, ARRAY[18446], 'p2t6b', :cb)"),
                                             {{'id': str(uuid.uuid4()), 'pid': str(pid), 'hp': pth, 'cb': str(adm)}})

                        labs = [('Target', '{TARGET_IP}/32', [18080, 18081, 18082, 18446])]
                        lab_objs = []
                        for label, cidr, ports in labs:
                            lid = uuid.uuid4(); exp = now + timedelta(days=2)
                            conn.execute(text("INSERT INTO public.lab_targets (id, project_id, label, cidr, ports, justification, expires_at, status, created_by) VALUES (:id, :pid, :lb, CAST(:c AS pg_catalog.cidr), :ports, 'p2t6b', :exp, 'active', :cb)"),
                                         {{'id': str(lid), 'pid': str(pid), 'lb': label, 'c': cidr, 'ports': ports, 'exp': exp, 'cb': str(adm)}})
                            lab_objs.append(LabTargetEntry(str(lid), str(pid), ipaddress.ip_network(cidr), frozenset(ports), label, exp))

                        sh = compute_scope_hash(scope_objs, lab_objs)
                        conn.execute(text("UPDATE public.projects SET target_scope_version = 1, scope_hash = :sh WHERE id = :pid"), {{'sh': sh, 'pid': str(pid)}})
                        conn.execute(text("INSERT INTO public.authorizations (id, project_id, target_canonical, approved_scope_version, approved_scope_hash, effective_scope_version, effective_scope_hash, requester_id, requester_role, approver_id, approver_email, approver_role, start_at, expires_at, allowed_modes, status) VALUES (:id, :pid, '{{}}'::jsonb, 1, :sh, 1, :sh, :req, 'tester', :app, :ae, 'admin', :st, :ex, ARRAY['proxy'], 'active')"),
                                     {{'id': str(uuid.uuid4()), 'pid': str(pid), 'sh': sh, 'req': str(testers[0]), 'app': str(adm), 'ae': f'adm@{{slug}}.test', 'st': now - timedelta(minutes=5), 'ex': now + timedelta(days=1)}})
                        s_adm = create_session(conn, r, user_id=adm, platform_role='admin', state='active', salt=s.session_hash_salt, mfa_verified_at=now, step_up_at=now, now=now)
                        s_ts = [create_session(conn, r, user_id=u, platform_role='standard', state='active', salt=s.session_hash_salt, mfa_verified_at=now, now=now) for u in testers]

                    hydrate_global_and_projects_to_redis(engine, r)
                    act_adm = ActiveSession(s_adm.session_id, s_adm.token_hash, adm, s_adm.csrf_token_hash, 'active', 'admin', now, now, s_adm.expires_at, now, now)
                    generate_project_ca(engine, kek=s.kek, actor=act_adm, project_id=pid)
                    creds = []
                    cred_ids = []
                    for u, sess in zip(testers, s_ts):
                        act = ActiveSession(sess.session_id, sess.token_hash, u, sess.csrf_token_hash, 'active', 'standard', now, now, sess.expires_at, now, now)
                        c = mint_proxy_credential(engine, r, actor=act, project_id=pid, salt=s.session_hash_salt)
                        creds.append(c['secret'])
                        cred_ids.append(c['credential_id'])
                    return {{'project_id': str(pid), 'creds': creds, 'cred_ids': cred_ids}}

                out = {{
                    'proj_a': seed_project('p2t6b-a', 'pa', include_pt=True, include_ws=True),
                    'proj_b': seed_project('p2t6b-b', 'pb', include_pt=False, include_ws=False),
                }}
                print('SEED_JSON:' + json.dumps(out))
                """
            )
            sname = "breachlab-p2t6b-seeder"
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
        except Exception:
            cls.tearDownClass()
            raise

    @classmethod
    def tearDownClass(cls) -> None:
        for cname in (MITM_NAME, INTAPI_NAME, REDIS_NAME, TARGET_NAME, PT_TARGET_NAME, "breachlab-p2t6b-seeder", "breachlab-p2t6b-ptcli", "breachlab-p2t6b-benchcli"):
            _run(["docker", "rm", "-f", cname], check=False)
        for net in (NET, PT_NET):
            _run(["docker", "network", "rm", net], check=False)
        _psql_super(
            f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{TEST_DB}' AND pid <> pg_backend_pid();",
            db="postgres",
            check=False,
        )
        _psql_super(f"DROP DATABASE IF EXISTS {TEST_DB};", db="postgres", check=False)
        if hasattr(cls, "_td") and cls._td.exists():
            shutil.rmtree(cls._td, ignore_errors=True)

    def _reset_target_stats(self) -> None:
        _run(["docker", "run", "--rm", "--network", NET, PROXY_IMG, "python", "-c",
              f"import urllib.request; urllib.request.urlopen('http://{TARGET_IP}:18080/reset-stats', timeout=3).read()"])

    def _get_target_stats(self) -> dict:
        out = _run(["docker", "run", "--rm", "--network", NET, PROXY_IMG, "python", "-c",
                    f"import urllib.request; print(urllib.request.urlopen('http://{TARGET_IP}:18080/stats', timeout=3).read().decode())"]).stdout.strip()
        return json.loads(out)

    def test_01_passthrough_e2e_zero_bypass_and_5s_termination(self) -> None:
        pa = self._seed["proj_a"]
        pid = pa["project_id"]
        cred = pa["creds"][0]
        script = textwrap.dedent(
            f"""
            import base64, json, socket, ssl, time, redis
            from cryptography import x509

            MITM = ('{MITM_IP}', 8888)
            CRED = '{cred}'
            PID = '{pid}'
            AUTH = 'Basic ' + base64.b64encode(f'u:{{CRED}}'.encode()).decode()

            def do_connect(host, port):
                s = socket.create_connection(MITM, timeout=5.0)
                s.settimeout(5.0)
                s.sendall(f'CONNECT {{host}}:{{port}} HTTP/1.1\\r\\nHost: {{host}}:{{port}}\\r\\nProxy-Authorization: {{AUTH}}\\r\\n\\r\\n'.encode())
                buf = b''
                while b'\\r\\n\\r\\n' not in buf:
                    d = s.recv(4096)
                    if not d: break
                    buf += d
                st = int(buf.split(b'\\r\\n', 1)[0].split()[1]) if buf else 0
                if st != 200 and b'\\r\\n\\r\\n' in buf:
                    hd, rest = buf.split(b'\\r\\n\\r\\n', 1)
                    cl = 0
                    for ln in hd.decode('latin-1').split('\\r\\n')[1:]:
                        if ln.lower().startswith('content-length:'): cl = int(ln.split(':', 1)[1].strip())
                    while len(rest) < cl:
                        d = s.recv(4096)
                        if not d: break
                        rest += d
                    buf = hd + b'\\r\\n\\r\\n' + rest
                return s, st, buf

            # 1. Blocked RFC1918 lab IP (even with active lab entry!), metadata, loopback, and unlisted host!
            for host in ('pt-private.internal', 'pt-meta.internal', 'pt-loop.internal', 'pt-unlisted.internal'):
                s, st, body = do_connect(host, 18446)
                s.close()
                assert st == 403, (host, st, body)

            # 2. Direct plain HTTP to pass-through host is blocked (403 PASSTHROUGH_ONLY).
            sh = socket.create_connection(MITM, timeout=5.0)
            sh.sendall(f'GET http://pt-real.internal:18446/nope HTTP/1.1\\r\\nHost: pt-real.internal:18446\\r\\nProxy-Authorization: {{AUTH}}\\r\\nConnection: close\\r\\n\\r\\n'.encode())
            rh = b''
            while True:
                d = sh.recv(4096)
                if not d: break
                rh += d
            sh.close()
            assert b'403' in rh and b'PASSTHROUGH_ONLY' in rh, rh

            # 3. Real end-to-end pass-through to public IP on isolated --internal net (ZERO test bypass!).
            s_ok, st_ok, _ = do_connect('pt-real.internal', 18446)
            assert st_ok == 200, st_ok
            ctx = ssl.create_default_context(cafile='/lab/pt-ca.crt')
            ts = ctx.wrap_socket(s_ok, server_hostname='pt-real.internal')
            cert = x509.load_der_x509_certificate(ts.getpeercert(binary_form=True))
            assert 'PT Origin CA' in cert.issuer.rfc4514_string(), cert.issuer.rfc4514_string()
            ts.sendall(b'GET /pt-e2e HTTP/1.1\\r\\nHost: pt-real.internal:18446\\r\\nConnection: keep-alive\\r\\n\\r\\n')
            data = b''
            while b'\\r\\n\\r\\n' not in data:
                ch = ts.recv(4096)
                if not ch: break
                data += ch
            hd_b, bd_b = data.split(b'\\r\\n\\r\\n', 1)
            cl_n = 0
            for ln in hd_b.decode('latin-1').split('\\r\\n')[1:]:
                if ln.lower().startswith('content-length:'): cl_n = int(ln.split(':', 1)[1].strip())
            while len(bd_b) < cl_n:
                ch = ts.recv(4096)
                if not ch: break
                bd_b += ch
            data = hd_b + b'\\r\\n\\r\\n' + bd_b
            assert b'200 OK' in data and b'"pt": true' in data, data
            print('PT_OPEN_OK')
            # Keep socket alive for parent test to remove rule & verify <= 5s kill!
            time.sleep(8.0)
            """
        )
        # Start pass-through tunnel in background, verify rule removal kills it <= 5 s!
        pt_keep_open_script = script.replace(
            "time.sleep(8.0)",
            (
                "t0 = time.monotonic()\n"
                "ts.settimeout(6.0)\n"
                "try:\n"
                "    while (time.monotonic() - t0) < 6.5:\n"
                "        d = ts.recv(64)\n"
                "        if not d:\n"
                "            break\n"
                "except OSError:\n"
                "    pass\n"
                "t_close_mono = time.monotonic()\n"
                "print(f'PT_CLOSED_AT:{t_close_mono - t0:.3f}', flush=True)\n"
                "print(f'PT_CLOSED_MONO:{t_close_mono:.6f}', flush=True)\n"
                "ts.close()"
            ),
        )
        proc = subprocess.Popen(
            ["docker", "run", "--rm", "-i", "--name", "breachlab-p2t6b-ptcli", "--network", NET,
             "-v", f"{self._td / 'lab'}:/lab:ro", PROXY_IMG, "python", "-c", pt_keep_open_script],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            # Wait for PT_OPEN_OK
            t_wait = time.monotonic()
            seen_open = False
            while time.monotonic() - t_wait < 15.0:
                ln = proc.stdout.readline()
                if "PT_OPEN_OK" in ln:
                    seen_open = True
                    break
                if proc.poll() is not None:
                    raise AssertionError(f"PT client exited early: {proc.stderr.read()}")
            self.assertTrue(seen_open)

            # Remove pass-through rule in DB, record monotonic commit timestamp immediately after COMMIT,
            # then publish passthrough_updated from the already-running INTAPI container (matching scope.py).
            mitm_p0 = _run(["docker", "logs", MITM_NAME], check=False)
            mitm_before = len((mitm_p0.stdout + "\n" + mitm_p0.stderr).splitlines())
            del_pub_out = _run([
                "docker", "exec", INTAPI_NAME, "python", "-c",
                textwrap.dedent(
                    f"""
                    import json, time, uuid, redis
                    from sqlalchemy import text
                    from app.config import Settings
                    from app.db.rls import set_rls_context
                    from app.db.session import DatabaseConfig, build_engine
                    s = Settings.load()
                    engine = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, s.postgres_db, s.postgres_user, s.postgres_password))
                    r = redis.Redis(host=s.redis_host, port=s.redis_port, username=s.redis_username, password=s.redis_password, decode_responses=True)
                    with engine.begin() as conn:
                        set_rls_context(conn, project_id=uuid.UUID('{pid}'), platform_role='admin')
                        conn.execute(text("DELETE FROM public.passthrough_rules WHERE project_id = CAST(:p AS pg_catalog.uuid) AND host_pattern = 'pt-real.internal'"), {{'p': '{pid}'}})
                    t_commit = time.monotonic()
                    r.publish('scope:events', json.dumps({{'type': 'passthrough_updated', 'project_id': '{pid}'}}))
                    print(f'PT_COMMIT_MONO:{{t_commit:.6f}}', flush=True)
                    """
                ),
            ]).stdout
            commit_mono = float([ln for ln in del_pub_out.splitlines() if ln.startswith("PT_COMMIT_MONO:")][-1].split(":", 1)[1])
            rest_out, err_out = proc.communicate(timeout=10.0)
            self.assertEqual(proc.returncode, 0, err_out)
            self.assertIn("PT_CLOSED_MONO:", rest_out)
            close_mono = float([ln for ln in rest_out.splitlines() if ln.startswith("PT_CLOSED_MONO:")][-1].split(":", 1)[1])
            rem_dt = close_mono - commit_mono
            mitm_p1 = _run(["docker", "logs", MITM_NAME], check=False)
            mitm_after_lines = (mitm_p1.stdout + "\n" + mitm_p1.stderr).splitlines()[mitm_before:]
            close_src = next((ln for ln in reversed(mitm_after_lines) if "PT_CLOSED source=" in ln), "unknown")
            print(f"\n[Task 6B PT removal] commit_to_close_s={rem_dt:.4f} src={close_src}", flush=True)
            self.assertLessEqual(rem_dt, 5.0, f"PT removal took {rem_dt:.3f}s (> 5s) src={close_src}")

            # Verify ZERO pass-through rows stored in proxy_history!
            pt_rows = int(_psql_super(f"SELECT count(*) FROM public.proxy_history WHERE host LIKE 'pt-%' AND project_id = '{pid}';").stdout.strip())
            self.assertEqual(pt_rows, 0)

            # Re-add pass-through rule and verify Stop-All closes tunnel <= 5 s!
            _psql_super(
                f"INSERT INTO public.passthrough_rules (id, project_id, host_pattern, is_wildcard, ports, justification, created_by) "
                f"SELECT gen_random_uuid(), '{pid}', 'pt-real.internal', false, ARRAY[18446], 'p2t6b-readd', created_by FROM public.projects WHERE id = '{pid}';"
            )
            time.sleep(1.7)
            pt_stop_code = textwrap.dedent(
                f"""
                import base64, json, socket, ssl, time, redis
                AUTH = 'Basic ' + base64.b64encode(b'u:{cred}').decode()
                s = socket.create_connection(('{MITM_IP}', 8888), timeout=5.0)
                s.sendall(f'CONNECT pt-real.internal:18446 HTTP/1.1\\r\\nHost: pt-real.internal:18446\\r\\nProxy-Authorization: {{AUTH}}\\r\\n\\r\\n'.encode())
                buf = b''
                while b'\\r\\n\\r\\n' not in buf: buf += s.recv(4096)
                assert b'200' in buf, buf
                ctx = ssl.create_default_context(cafile='/lab/pt-ca.crt')
                ts = ctx.wrap_socket(s, server_hostname='pt-real.internal')
                ts.sendall(b'GET /pt-stop HTTP/1.1\\r\\nHost: pt-real.internal:18446\\r\\nConnection: keep-alive\\r\\n\\r\\n')
                d_st = b''
                while b'\\r\\n\\r\\n' not in d_st:
                    ch = ts.recv(4096)
                    if not ch: break
                    d_st += ch
                assert b'200 OK' in d_st, d_st
                r = redis.Redis(host='{REDIS_IP}', port=6379, username='breachlab_app', password=open('/run/secrets/pw').read().strip())
                t0 = time.monotonic()
                r.set('proj:{pid}:kill_switch', '1')
                r.publish('kill_switch:events', json.dumps({{'type': 'kill_switch', 'scope_key': 'project:{pid}', 'stopped': True}}))
                ts.settimeout(5.5)
                try:
                    while ts.recv(64): pass
                except OSError:
                    pass
                dt = time.monotonic() - t0
                r.set('proj:{pid}:kill_switch', '0')
                r.publish('kill_switch:events', json.dumps({{'type': 'kill_switch', 'scope_key': 'project:{pid}', 'stopped': False}}))
                ts.close()
                assert dt <= 5.0, dt
                print(f'PT_STOP_ALL_S:{{dt:.3f}}')
                """
            )
            res = _run(["docker", "run", "--rm", "--network", NET,
                        "-v", f"{self._td / 'lab'}:/lab:ro",
                        "-v", f"{self._td / 'secrets' / 'redis_password'}:/run/secrets/pw:ro",
                        PROXY_IMG, "python", "-c", pt_stop_code])
            print(f"\n[Task 6B PT] rem_s={rem_dt:.3f} {res.stdout.strip()}", flush=True)
        finally:
            _run(["docker", "rm", "-f", "breachlab-p2t6b-ptcli"], check=False)

    def test_02_websocket_security_caps_frame_limits_and_5s_closure(self) -> None:
        self._reset_target_stats()
        pa = self._seed["proj_a"]
        pid = pa["project_id"]
        c0, c1, c2 = pa["creds"]
        cid1 = pa["cred_ids"][1]
        ws_script = textwrap.dedent(
            f"""
            import base64, hashlib, json, os, socket, struct, time, redis

            MITM = ('{MITM_IP}', 8888)
            PID = '{pid}'
            C0, C1, C2 = '{c0}', '{c1}', '{c2}'
            CID1 = '{cid1}'
            r = redis.Redis(host='{REDIS_IP}', port=6379, username='breachlab_app', password=open('/run/secrets/pw').read().strip(), decode_responses=True)

            def pa(sec): return 'Basic ' + base64.b64encode(f'u:{{sec}}'.encode()).decode()

            def ws_open(host, port, sec, *, offer_deflate=False):
                s = socket.create_connection(MITM, timeout=5.0)
                s.settimeout(5.0)
                key = base64.b64encode(os.urandom(16)).decode()
                req = (f'GET http://{{host}}:{{port}}/chat HTTP/1.1\\r\\nHost: {{host}}:{{port}}\\r\\n'
                       f'Proxy-Authorization: {{pa(sec)}}\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\n'
                       f'Sec-WebSocket-Key: {{key}}\\r\\nSec-WebSocket-Version: 13\\r\\n')
                if offer_deflate:
                    req += 'Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\\r\\n'
                s.sendall((req + '\\r\\n').encode('latin-1'))
                buf = b''
                while b'\\r\\n\\r\\n' not in buf:
                    d = s.recv(4096)
                    if not d: break
                    buf += d
                st = int(buf.split(b'\\r\\n', 1)[0].split()[1]) if buf else 0
                return s, st, buf

            def ws_send(s, opcode, data):
                mask = os.urandom(4)
                ln = len(data)
                hdr = bytes([0x80 | opcode])
                if ln < 126: hdr += bytes([0x80 | ln])
                elif ln < 65536: hdr += bytes([0x80 | 126]) + struct.pack('!H', ln)
                else: hdr += bytes([0x80 | 127]) + struct.pack('!Q', ln)
                masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
                s.sendall(hdr + mask + masked)

            def ws_recv(s, timeout=4.0):
                s.settimeout(timeout)
                def recvn(n):
                    out = bytearray()
                    while len(out) < n:
                        d = s.recv(n - len(out))
                        if not d: return None
                        out.extend(d)
                    return bytes(out)
                h = recvn(2)
                if not h: return None, None
                op = h[0] & 0x0F; ln = h[1] & 0x7F
                if ln == 126: ln = struct.unpack('!H', recvn(2))[0]
                elif ln == 127: ln = struct.unpack('!Q', recvn(8))[0]
                return op, recvn(ln) if ln else b''

            # 1. permessage-deflate offer stripped + text/binary echo + secret redaction payload.
            s1, st1, _ = ws_open('ws-target.internal', 18081, C0, offer_deflate=True)
            assert st1 == 101, st1
            ws_send(s1, 1, b'{{"password":"wsSecret42","msg":"hello"}}')
            op, echo = ws_recv(s1)
            assert op == 1 and b'wsSecret42' in echo, (op, echo)
            ws_send(s1, 2, b'\\x00\\x01\\x02bin')
            op2, echo2 = ws_recv(s1)
            assert op2 == 2 and echo2 == b'\\x00\\x01\\x02bin', (op2, echo2)
            s1.close()

            # 2. Upstream forcing permessage-deflate in 101 must be killed immediately!
            s_ext, st_ext, _ = ws_open('ws-badext.internal', 18082, C0)
            if st_ext == 101:
                try:
                    ws_send(s_ext, 1, b'ping')
                    op_e, d_e = ws_recv(s_ext, timeout=2.0)
                    assert op_e is None or op_e == 8, (op_e, d_e)
                except OSError:
                    pass
            s_ext.close()

            # 3. Frame > 1 MB (1,048,577 B) blocked & closes socket!
            s_big, st_big, _ = ws_open('ws-target.internal', 18081, C0)
            assert st_big == 101
            try:
                ws_send(s_big, 2, b'A' * (1_048_576 + 1))
                op_b, d_b = ws_recv(s_big, timeout=3.0)
                assert op_b is None or op_b == 8, (op_b, len(d_b or b''))
            except OSError:
                pass
            s_big.close()

            # 4. Frame budget (> 30 frames/s on 1 conn) terminates violating connection!
            s_rl, st_rl, _ = ws_open('ws-target.internal', 18081, C0)
            assert st_rl == 101
            killed_rl = False
            for i in range(45):
                try:
                    ws_send(s_rl, 1, f'f{{i}}'.encode())
                    op_r, _ = ws_recv(s_rl, timeout=1.5)
                    if op_r is None or op_r == 8:
                        killed_rl = True; break
                except OSError:
                    killed_rl = True; break
            s_rl.close()
            assert killed_rl, 'WS 30/s frame budget did not terminate connection'

            # 5. Concurrency caps (5 per target, 20 per project) + non-starvation of unrelated HTTP!
            open_socks = []
            try:
                for _ in range(5):
                    sk, st_k, _ = ws_open('ws1.internal', 18081, C0)
                    assert st_k == 101, st_k
                    open_socks.append(sk)
                s_over_t, st_over_t, _ = ws_open('ws1.internal', 18081, C0)
                s_over_t.close()
                assert st_over_t == 429, f'Expected 429 on 6th WS to target, got {{st_over_t}}'

                # Open 15 more across ws2..ws5 (5+5+5 = 15, total 20 = project cap!).
                for h_i in (2, 3, 4):
                    for _ in range(5):
                        sk, st_k, _ = ws_open(f'ws{{h_i}}.internal', 18081, C2)
                        assert st_k == 101, (h_i, st_k)
                        open_socks.append(sk)
                s_over_p, st_over_p, _ = ws_open('ws5.internal', 18081, C2)
                s_over_p.close()
                assert st_over_p == 429, f'Expected 429 on 21st WS in project, got {{st_over_p}}'

                # Unrelated HTTP MUST remain fast while all 20 WebSockets sit open!
                t_f0 = time.monotonic()
                sh = socket.create_connection(MITM, timeout=3.0)
                sh.sendall(f'GET http://target.internal:18080/fast HTTP/1.1\\r\\nHost: target.internal:18080\\r\\nProxy-Authorization: {{pa(C1)}}\\r\\nConnection: close\\r\\n\\r\\n'.encode())
                rb = b''
                while True:
                    d = sh.recv(4096)
                    if not d: break
                    rb += d
                sh.close()
                fast_ws_ms = (time.monotonic() - t_f0) * 1000.0
                assert b'200 OK' in rb and fast_ws_ms < 500.0, (rb[:80], fast_ws_ms)

                # Stop-All MUST close ALL 20 open WebSockets <= 5 s!
                t_st = time.monotonic()
                r.set(f'proj:{{PID}}:kill_switch', '1')
                r.publish('kill_switch:events', json.dumps({{'type': 'kill_switch', 'scope_key': f'project:{{PID}}', 'stopped': True}}))
                for sk in open_socks:
                    sk.settimeout(5.0)
                    try:
                        while sk.recv(64): pass
                    except OSError:
                        pass
                    sk.close()
                stop_ws_s = time.monotonic() - t_st
                assert stop_ws_s <= 5.0, stop_ws_s
                r.set(f'proj:{{PID}}:kill_switch', '0')
                r.publish('kill_switch:events', json.dumps({{'type': 'kill_switch', 'scope_key': f'project:{{PID}}', 'stopped': False}}))
            finally:
                for sk in open_socks:
                    try: sk.close()
                    except OSError: pass

            time.sleep(1.1)

            # 6. <= 5 s closure on credential revocation (C1) AND scope invalidation (C0)!
            s_rev, st_rev, _ = ws_open('ws-kill.internal', 18081, C1)
            assert st_rev == 101, st_rev
            t_rv = time.monotonic()
            r.publish('proxy_creds:revocations', json.dumps({{'type': 'proxy_credential_revoked', 'project_id': PID, 'credential_id': CID1}}))
            s_rev.settimeout(5.0)
            try:
                while s_rev.recv(64): pass
            except OSError:
                pass
            s_rev.close()
            rev_ws_s = time.monotonic() - t_rv
            assert rev_ws_s <= 5.0, rev_ws_s

            s_sc, st_sc, _ = ws_open('ws-scope.internal', 18081, C0)
            assert st_sc == 101, st_sc
            t_sc = time.monotonic()
            r.publish('scope:events', json.dumps({{'type': 'scope_invalidated', 'project_id': PID}}))
            s_sc.settimeout(5.0)
            try:
                while s_sc.recv(64): pass
            except OSError:
                pass
            s_sc.close()
            scope_ws_s = time.monotonic() - t_sc
            assert scope_ws_s <= 5.0, scope_ws_s

            print('WS_RESULT:' + json.dumps({{
                'fast_during_20ws_ms': round(fast_ws_ms, 2),
                'stop_20ws_s': round(stop_ws_s, 3),
                'revoke_ws_s': round(rev_ws_s, 3),
                'scope_ws_s': round(scope_ws_s, 3),
            }}))
            """
        )
        res = _run(["docker", "run", "--rm", "--network", NET,
                    "-v", f"{self._td / 'secrets' / 'redis_password'}:/run/secrets/pw:ro",
                    PROXY_IMG, "python", "-c", ws_script], timeout=120.0)
        line = [ln for ln in res.stdout.splitlines() if ln.startswith("WS_RESULT:")][-1]
        print(f"\n[Task 6B WS] {line}", flush=True)

        # Wait briefly for WS message queue flush, assert zero ws_ext_seen & secret redaction!
        time.sleep(2.0)
        tstats = self._get_target_stats()
        self.assertEqual(tstats["ws_ext_seen"], 0, tstats)

        ws_info = _psql_super(
            f"SELECT count(*), bool_or(search_text_redacted LIKE '%wsSecret42%'), bool_or(coalesce(preview_redacted,'') LIKE '%wsSecret42%') "
            f"FROM public.proxy_ws_messages WHERE project_id = '{pid}';"
        ).stdout.strip().split("|")
        self.assertGreaterEqual(int(ws_info[0]), 2, ws_info)
        self.assertEqual(ws_info[1], "f", ws_info)
        self.assertEqual(ws_info[2], "f", ws_info)

    def test_03_history_outage_graceful_shutdown_and_sigkill_zero_loss(self) -> None:
        self._reset_target_stats()
        pb = self._seed["proj_b"]
        pid = pb["project_id"]
        c0, c1, c2 = pb["creds"]

        # 1. Backend outage: stop internal_api -> ALL requests blocked 503 & 0 upstream hits!
        before_db = int(_psql_super(f"SELECT count(*) FROM public.proxy_history WHERE project_id = '{pid}';").stdout.strip())
        _run(["docker", "stop", INTAPI_NAME])
        outage_script = textwrap.dedent(
            f"""
            import base64, socket
            AUTH = 'Basic ' + base64.b64encode(b'u:{c0}').decode()
            sts = []
            for i in range(10):
                s = socket.create_connection(('{MITM_IP}', 8888), timeout=5.0)
                s.sendall(f'GET http://target.internal:18080/dur-outage-{{i}} HTTP/1.1\\r\\nHost: target.internal:18080\\r\\nProxy-Authorization: {{AUTH}}\\r\\nConnection: close\\r\\n\\r\\n'.encode())
                buf = b''
                while True:
                    d = s.recv(4096)
                    if not d: break
                    buf += d
                s.close()
                sts.append(int(buf.split(b'\\r\\n', 1)[0].split()[1]) if buf else 0)
            assert all(x == 503 for x in sts), sts
            print('OUTAGE_503_OK:', sts)
            """
        )
        _run(["docker", "run", "--rm", "--network", NET, PROXY_IMG, "python", "-c", outage_script])
        self.assertEqual(self._get_target_stats()["http_dur"], 0)

        # Restart internal_api -> wait for auto-recovery -> verify traffic resumes & is recorded!
        _run(["docker", "start", INTAPI_NAME])
        for _ in range(60):
            chk = _run(["docker", "logs", "--tail", "30", INTAPI_NAME], check=False)
            if "Application startup complete" in (chk.stdout + chk.stderr):
                break
            time.sleep(0.5)
        time.sleep(1.5)  # allow recovery worker tick

        graceful_script = textwrap.dedent(
            f"""
            import base64, concurrent.futures, socket
            CREDS = ('{c0}', '{c1}', '{c2}')
            def hit(i):
                auth = 'Basic ' + base64.b64encode(f'u:{{CREDS[i % 3]}}'.encode()).decode()
                h = f'pb-b{{(i % 5) + 1}}.internal'
                s = socket.create_connection(('{MITM_IP}', 8888), timeout=5.0)
                s.sendall(f'GET http://{{h}}:18080/dur-grace-{{i}} HTTP/1.1\\r\\nHost: {{h}}:18080\\r\\nProxy-Authorization: {{auth}}\\r\\nConnection: close\\r\\n\\r\\n'.encode())
                buf = b''
                while True:
                    d = s.recv(4096)
                    if not d: break
                    buf += d
                s.close()
                return int(buf.split(b'\\r\\n', 1)[0].split()[1]) if buf else 0
            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
                sts = list(ex.map(hit, range(20)))
            assert all(x == 200 for x in sts), sts
            print('GRACEFUL_REQ_OK:20')
            """
        )
        _run(["docker", "run", "--rm", "--network", NET, PROXY_IMG, "python", "-c", graceful_script])
        # 2. Graceful shutdown (SIGTERM) immediately after burst -> drains 100%!
        _run(["docker", "stop", "-t", "25", MITM_NAME])
        after_grace_hits = self._get_target_stats()["http_dur"]
        after_grace_rows = int(_psql_super(f"SELECT count(*) FROM public.proxy_history WHERE project_id = '{pid}' AND status_code = 200;").stdout.strip())
        self.assertEqual(after_grace_hits, 20)
        self.assertGreaterEqual(after_grace_rows - before_db, 20, (after_grace_rows, before_db))

        # 3. Restart proxy, send concurrent burst, and SIGKILL (`kill -9`) mid-traffic!
        self._start_mitmproxy()
        time.sleep(0.5)
        sigkill_script = textwrap.dedent(
            f"""
            import base64, concurrent.futures, socket, time
            CREDS = ('{c0}', '{c1}', '{c2}')
            def hit(i):
                auth = 'Basic ' + base64.b64encode(f'u:{{CREDS[i % 3]}}'.encode()).decode()
                h = f'pb-b{{(i % 5) + 1}}.internal'
                try:
                    s = socket.create_connection(('{MITM_IP}', 8888), timeout=3.0)
                    s.sendall(f'GET http://{{h}}:18080/dur-kill-{{i}} HTTP/1.1\\r\\nHost: {{h}}:18080\\r\\nProxy-Authorization: {{auth}}\\r\\nConnection: close\\r\\n\\r\\n'.encode())
                    s.recv(512)
                    s.close()
                except OSError:
                    pass
                time.sleep(0.02)
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
                futs = [ex.submit(hit, i) for i in range(60)]
                for f in futs: f.result()
            """
        )
        proc = subprocess.Popen(["docker", "run", "--rm", "--network", NET, PROXY_IMG, "python", "-c", sigkill_script])
        # Wait until live requests are actively hitting upstream before sending SIGKILL!
        wait_hit_t0 = time.monotonic()
        while time.monotonic() - wait_hit_t0 < 15.0:
            if self._get_target_stats()["http_dur"] >= after_grace_hits + 5:
                break
            time.sleep(0.05)
        _run(["docker", "kill", "-s", "KILL", MITM_NAME])
        proc.wait(timeout=30.0)

        total_dur_hits = self._get_target_stats()["http_dur"]
        total_dur_rows = int(_psql_super(f"SELECT count(*) FROM public.proxy_history WHERE project_id = '{pid}' AND url_redacted LIKE '%/dur-%';").stdout.strip())
        self.assertGreater(total_dur_hits, after_grace_hits, "SIGKILL test sent 0 extra requests before kill")
        self.assertGreaterEqual(total_dur_rows, total_dur_hits, f"LOST REQUESTS ON SIGKILL! upstream_hits={total_dur_hits}, db_rows={total_dur_rows}")
        print(f"\n[Task 6B Durability] outage_hits=0 graceful=20/20 sigkill_hits={total_dur_hits} sigkill_db_rows={total_dur_rows}", flush=True)

        # Restart mitmproxy cleanly for test_04.
        self._start_mitmproxy()
        time.sleep(0.5)

    def test_04_sustained_50rps_for_5_minutes_zero_loss(self) -> None:
        """Sustained 50 RPS for 300 s (15,000 reqs across 2 projects under unmodified SPEC §8.1 defaults)."""
        self._reset_target_stats()
        pa = self._seed["proj_a"]
        pb = self._seed["proj_b"]
        duration_s = int(os.environ.get("BL_BENCH_SECONDS", "300"))
        self.assertGreaterEqual(duration_s, 300, "Sustained test must run >= 5 minutes (300 s)")

        bench_before_db = int(
            _psql_super("SELECT count(*) FROM public.proxy_history WHERE url_redacted LIKE '%/bench/%';").stdout.strip()
        )
        cfg_json = json.dumps({"a_creds": pa["creds"], "b_creds": pb["creds"]})
        bench_script = textwrap.dedent(
            f"""
            import base64, concurrent.futures, json, socket, time

            CFG = json.loads({cfg_json!r})
            MITM = ('{MITM_IP}', 8888)
            DUR_S = {duration_s}
            A_HOSTS = [f'pa-b{{i}}.internal' for i in range(1, 6)]
            B_HOSTS = [f'pb-b{{i}}.internal' for i in range(1, 6)]
            A_AUTH = ['Basic ' + base64.b64encode(f'u:{{c}}'.encode()).decode() for c in CFG['a_creds']]
            B_AUTH = ['Basic ' + base64.b64encode(f'u:{{c}}'.encode()).decode() for c in CFG['b_creds']]

            def send_one(idx):
                is_a = (idx % 2 == 0)
                slot = idx // 2
                host = (A_HOSTS if is_a else B_HOSTS)[slot % 5]
                auth = (A_AUTH if is_a else B_AUTH)[slot % 3]
                t0 = time.monotonic()
                try:
                    s = socket.create_connection(MITM, timeout=5.0)
                    s.settimeout(5.0)
                    s.sendall(f'GET http://{{host}}:18080/bench/{{idx}} HTTP/1.1\\r\\nHost: {{host}}:18080\\r\\nProxy-Authorization: {{auth}}\\r\\nConnection: close\\r\\n\\r\\n'.encode())
                    buf = b''
                    while True:
                        d = s.recv(4096)
                        if not d: break
                        buf += d
                    s.close()
                    st = int(buf.split(b'\\r\\n', 1)[0].split()[1]) if buf else 0
                except OSError:
                    st = 0
                return st, (time.monotonic() - t0) * 1000.0

            ok = 0
            bad = {{}}
            lats = []
            # Align to start of next wall-clock second to avoid bucket straddling.
            now_w = time.time()
            time.sleep((int(now_w) + 1.05) - now_w)
            t_start = time.monotonic()
            import sys
            with concurrent.futures.ThreadPoolExecutor(max_workers=40) as ex:
                pending = []
                for sec_i in range(DUR_S):
                    for k in range(50):
                        idx = sec_i * 50 + k
                        target_t = t_start + sec_i + (k * 0.019)
                        rem = target_t - time.monotonic()
                        if rem > 0:
                            time.sleep(rem)
                        pending.append(ex.submit(send_one, idx))
                    # Reap completed futures periodically to keep RAM flat & emit progress.
                    if sec_i % 10 == 9:
                        still = []
                        win_ok = 0
                        win_bad = 0
                        for f in pending:
                            if f.done():
                                st, dt = f.result()
                                if st == 200: ok += 1; win_ok += 1
                                else: bad[str(st)] = bad.get(str(st), 0) + 1; win_bad += 1
                                lats.append(dt)
                            else:
                                still.append(f)
                        pending = still
                        print(f'PROG sec={{sec_i+1}} ok={{ok}} bad={{bad}} inflight={{len(pending)}}', file=sys.stderr, flush=True)
                for f in pending:
                    st, dt = f.result()
                    if st == 200: ok += 1
                    else: bad[str(st)] = bad.get(str(st), 0) + 1
                    lats.append(dt)
            elapsed = time.monotonic() - t_start
            lats.sort()
            print('BENCH5M:' + json.dumps({{
                'duration_s': round(elapsed, 2),
                'total': DUR_S * 50,
                'ok': ok,
                'bad': bad,
                'p50_ms': round(lats[len(lats) // 2], 2),
                'p95_ms': round(lats[min(len(lats) - 1, int(len(lats) * 0.95))], 2),
                'p99_ms': round(lats[min(len(lats) - 1, int(len(lats) * 0.99))], 2),
            }}))
            """
        )
        res = _run(["docker", "run", "--rm", "--name", "breachlab-p2t6b-benchcli", "--network", NET, PROXY_IMG, "python", "-c", bench_script], timeout=duration_s + 120.0)
        line = [ln for ln in res.stdout.splitlines() if ln.startswith("BENCH5M:")][-1]
        metrics = json.loads(line[len("BENCH5M:") :])

        # Wait up to 30 s for trailing complete-batch flushes.
        expected = duration_s * 50
        bench_hits = self._get_target_stats()["http_bench"]
        t_f0 = time.monotonic()
        done_rows = 0
        total_rows = 0
        while time.monotonic() - t_f0 < 30.0:
            row_s = _psql_super(
                "SELECT count(*), count(*) FILTER (WHERE status_code = 200) FROM public.proxy_history WHERE url_redacted LIKE '%/bench/%';"
            ).stdout.strip().split("|")
            total_rows, done_rows = int(row_s[0]) - bench_before_db, int(row_s[1]) - bench_before_db
            if done_rows >= bench_hits:
                break
            time.sleep(0.5)
        flush_s = round(time.monotonic() - t_f0, 2)
        metrics.update({"upstream_hits": bench_hits, "db_total_rows": total_rows, "db_status200_rows": done_rows, "flush_s": flush_s})
        print(f"\n[Task 6B 5m 50 RPS] {json.dumps(metrics)}", flush=True)

        self.assertGreaterEqual(metrics["ok"], int(expected * 0.995), metrics)
        self.assertGreaterEqual(total_rows, bench_hits, metrics)
        self.assertGreaterEqual(done_rows, bench_hits, metrics)
        self.assertLessEqual(metrics["p95_ms"], 50.0, metrics)

    def test_05_lost_pubsub_message_ends_access_within_5s_and_pubsub_down_fails_closed(self) -> None:
        """Even if a revocation, scope change, or Stop-All pub/sub message is lost, access ends <= 5 s; pub/sub down fails closed."""
        pa = self._seed["proj_a"]
        pid = pa["project_id"]
        c0, c1 = pa["creds"][0], pa["creds"][1]
        cid1 = pa["cred_ids"][1]

        def _open_ws_and_wait_close(host: str, cred: str) -> str:
            return textwrap.dedent(
                f"""
                import base64, hashlib, os, socket, time
                MITM = ('{MITM_IP}', 8888)
                AUTH = 'Basic ' + base64.b64encode(b'u:{cred}').decode()
                s = socket.create_connection(MITM, timeout=5.0)
                s.settimeout(6.5)
                key = base64.b64encode(os.urandom(16)).decode()
                s.sendall((
                    f'GET http://{host}:18081/ws-lost HTTP/1.1\\r\\n'
                    f'Host: {host}:18081\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\n'
                    f'Sec-WebSocket-Key: {{key}}\\r\\nSec-WebSocket-Version: 13\\r\\n'
                    f'Proxy-Authorization: {{AUTH}}\\r\\n\\r\\n'
                ).encode())
                buf = b''
                while b'\\r\\n\\r\\n' not in buf:
                    d = s.recv(4096)
                    if not d: break
                    buf += d
                assert b'101' in buf.split(b'\\r\\n', 1)[0], buf
                print('WS_OPEN', flush=True)
                t0 = time.monotonic()
                try:
                    while (time.monotonic() - t0) < 6.5:
                        d = s.recv(64)
                        if not d: break
                except OSError:
                    pass
                t_cl = time.monotonic()
                print(f'WS_CLOSED:{{t_cl - t0:.3f}}', flush=True)
                print(f'WS_CLOSED_MONO:{{t_cl:.6f}}', flush=True)
                s.close()
                """
            )

        def _http_status(host: str, cred: str) -> int:
            sc = textwrap.dedent(
                f"""
                import base64, socket
                AUTH = 'Basic ' + base64.b64encode(b'u:{cred}').decode()
                s = socket.create_connection(('{MITM_IP}', 8888), timeout=5.0)
                s.sendall(b'GET http://{host}:18080/lost-check HTTP/1.1\\r\\nHost: {host}:18080\\r\\nProxy-Authorization: ' + AUTH.encode() + b'\\r\\nConnection: close\\r\\n\\r\\n')
                buf = b''
                while True:
                    d = s.recv(4096)
                    if not d: break
                    buf += d
                s.close()
                print(int(buf.split(b'\\r\\n', 1)[0].split()[1]) if buf else 0)
                """
            )
            out = _run(["docker", "run", "--rm", "--network", NET, PROXY_IMG, "python", "-c", sc]).stdout.strip()
            return int(out)

        # 1. Lost Stop-All pub/sub message (Redis key flipped to '1' WITHOUT publishing kill_switch:events):
        ws1 = subprocess.Popen(
            ["docker", "run", "--rm", "-i", "--network", NET, PROXY_IMG, "python", "-c", _open_ws_and_wait_close("ws-stop.internal", c0)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            self.assertIn("WS_OPEN", ws1.stdout.readline())
            _run(["docker", "exec", INTAPI_NAME, "python", "-c",
                  f"import redis; r=redis.Redis(host='{REDIS_IP}', port=6379, username='breachlab_app', password=open('/run/secrets/redis_password').read().strip()); r.set('proj:{pid}:kill_switch', '1')"])
            t_stop = time.monotonic()
            out1, err1 = ws1.communicate(timeout=10.0)
            stop_dt = time.monotonic() - t_stop
            self.assertEqual(ws1.returncode, 0, err1)
            self.assertIn("WS_CLOSED:", out1)
            self.assertLessEqual(stop_dt, 5.0, f"Lost Stop-All pub/sub took {stop_dt:.2f}s")
            self.assertEqual(_http_status("target.internal", c0), 503)
        finally:
            ws1.kill()
            _run(["docker", "exec", INTAPI_NAME, "python", "-c",
                  f"import redis; r=redis.Redis(host='{REDIS_IP}', port=6379, username='breachlab_app', password=open('/run/secrets/redis_password').read().strip()); r.set('proj:{pid}:kill_switch', '0')"])

        # 2. Lost credential revocation pub/sub message (DB revoked WITHOUT publishing proxy_creds:revocations):
        self.assertEqual(_http_status("target.internal", c1), 200)
        ws2 = subprocess.Popen(
            ["docker", "run", "--rm", "-i", "--network", NET, PROXY_IMG, "python", "-c", _open_ws_and_wait_close("ws-kill.internal", c1)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            self.assertIn("WS_OPEN", ws2.stdout.readline())
            rev_out = _run([
                "docker", "exec", INTAPI_NAME, "python", "-c",
                textwrap.dedent(
                    f"""
                    import time, uuid
                    from sqlalchemy import text
                    from app.config import Settings
                    from app.db.rls import set_rls_context
                    from app.db.session import DatabaseConfig, build_engine
                    s = Settings.load()
                    engine = build_engine(DatabaseConfig(s.postgres_host, s.postgres_port, s.postgres_db, s.postgres_user, s.postgres_password))
                    with engine.begin() as conn:
                        set_rls_context(conn, project_id=uuid.UUID('{pid}'), platform_role='admin')
                        conn.execute(text("UPDATE public.proxy_credentials SET revoked_at = now() WHERE id = CAST(:id AS pg_catalog.uuid)"), {{'id': '{cid1}'}})
                    print(f'REV_COMMIT_MONO:{{time.monotonic():.6f}}', flush=True)
                    """
                ),
            ]).stdout
            rev_commit_mono = float([ln for ln in rev_out.splitlines() if ln.startswith("REV_COMMIT_MONO:")][-1].split(":", 1)[1])
            out2, err2 = ws2.communicate(timeout=10.0)
            self.assertEqual(ws2.returncode, 0, err2)
            self.assertIn("WS_CLOSED_MONO:", out2)
            rev_close_mono = float([ln for ln in out2.splitlines() if ln.startswith("WS_CLOSED_MONO:")][-1].split(":", 1)[1])
            rev_dt = rev_close_mono - rev_commit_mono
            self.assertLessEqual(rev_dt, 5.0, f"Lost revocation pub/sub took {rev_dt:.3f}s")
            self.assertEqual(_http_status("target.internal", c1), 407)
        finally:
            ws2.kill()

        # 3. Lost scope-change pub/sub message (scope rule deleted in DB WITHOUT publishing scope:events):
        self.assertEqual(_http_status("pa-b1.internal", c0), 200)
        ws3 = subprocess.Popen(
            ["docker", "run", "--rm", "-i", "--network", NET, PROXY_IMG, "python", "-c", _open_ws_and_wait_close("ws-scope.internal", c0)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            self.assertIn("WS_OPEN", ws3.stdout.readline(), ws3.stderr.read() if ws3.poll() is not None else "")
            t_sc = time.monotonic()
            _psql_super(f"DELETE FROM public.scope_rules WHERE project_id = '{pid}' AND host_pattern IN ('pa-b1.internal', 'ws-scope.internal');")
            out3, err3 = ws3.communicate(timeout=10.0)
            sc_dt = time.monotonic() - t_sc
            self.assertEqual(ws3.returncode, 0, err3)
            self.assertIn("WS_CLOSED:", out3)
            self.assertLessEqual(sc_dt, 5.0, f"Lost scope pub/sub took {sc_dt:.2f}s")
            self.assertEqual(_http_status("pa-b1.internal", c0), 403)
        finally:
            ws3.kill()

        # 4. Pub/sub subscription down (Redis stopped -> proxy fails closed 503 & closes live WS on proj_b):
        cb0 = self._seed["proj_b"]["creds"][0]
        ws4 = subprocess.Popen(
            ["docker", "run", "--rm", "-i", "--network", NET, PROXY_IMG, "python", "-c", _open_ws_and_wait_close("ws-target.internal", cb0)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            self.assertIn("WS_OPEN", ws4.stdout.readline(), ws4.stderr.read() if ws4.poll() is not None else "")
            t_down = time.monotonic()
            _run(["docker", "stop", REDIS_NAME])
            out4, err4 = ws4.communicate(timeout=10.0)
            down_dt = time.monotonic() - t_down
            self.assertEqual(ws4.returncode, 0, err4)
            self.assertIn("WS_CLOSED:", out4)
            self.assertLessEqual(down_dt, 5.0, f"Pub/sub down close took {down_dt:.2f}s")
            self.assertEqual(_http_status("target.internal", cb0), 503)
            print(
                f"\n[Task 6B Lost-PubSub & Down] stop_all_s={stop_dt:.3f} rev_s={rev_dt:.3f} scope_s={sc_dt:.3f} pubsub_down_s={down_dt:.3f}",
                flush=True,
            )
        finally:
            ws4.kill()
            _run(["docker", "start", REDIS_NAME], check=False)


if __name__ == "__main__":
    unittest.main()
