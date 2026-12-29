"""Isolated lab_targets_net integration & negative security tests for Task 9 Part B.

Runs strictly inside a temporary `--internal` Docker bridge network
(`breachlab_lab_test_net`, subnet 172.31.140.0/24) with ZERO internet egress and
ZERO connectivity to `backend`, `postgres`, `redis`, `worker`, `frontend`, or `reverse_proxy`.
"""

from __future__ import annotations

import ipaddress
import json
import subprocess
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
LAB_NET = "breachlab_lab_test_net"
LAB_SUBNET = "172.31.140.0/24"
SERVER_CONTAINER = "breachlab-egress-lab-srv"
CADDY_CONTAINER = "breachlab-egress-lab-caddy"
IMAGE = "breachlab-backend:phase1-task1"
CADDY_IMAGE = "breachlab-reverse-proxy:phase1-task1"


def _run(cmd: list[str], *, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=str(ROOT), input=input_text, capture_output=True, text=True, check=False)
    if check and proc.returncode != 0:
        raise AssertionError(
            f"Command failed (rc={proc.returncode}): {cmd[:8]}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


_SERVER_SCRIPT = textwrap.dedent(
    """
    import base64
    import hashlib
    import http.server
    import json
    import os
    import socket
    import socketserver
    import ssl
    import struct
    import sys
    import threading
    import time

    import h2.config
    import h2.connection
    import h2.events
    import hpack

    CERT_DIR = sys.argv[1]
    STATS = {'http_hits': 0, 'tls_hits': 0, 'h2_hits': 0, 'proxy_hits': 0, 'ws_hits': 0}
    LOCK = threading.Lock()

    class LabHTTPHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def log_message(self, fmt, *args):
            return
        def _send_json(self, code, data, extra_headers=None):
            raw = json.dumps(data).encode('utf-8')
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw)))
            if extra_headers:
                for k, v in extra_headers:
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)
        def do_GET(self):
            is_tls = isinstance(self.connection, ssl.SSLSocket)
            with LOCK:
                if is_tls:
                    STATS['tls_hits'] += 1
                else:
                    STATS['http_hits'] += 1
                snapshot = dict(STATS)
            if self.path == '/stats':
                return self._send_json(200, snapshot)
            if self.path == '/redirect-meta':
                return self._send_json(302, {}, [('Location', 'http://169.254.169.254/latest/meta-data/')])
            if self.path == '/redirect-loopback':
                return self._send_json(302, {}, [('Location', 'http://127.0.0.1:8080/admin')])
            if self.path == '/redirect-oos':
                return self._send_json(302, {}, [('Location', 'http://evil.outside.example/')])
            if self.path == '/redirect-loop':
                return self._send_json(302, {}, [('Location', '/redirect-loop')])
            if self.path == '/redirect-cross-origin':
                return self._send_json(302, {}, [('Location', 'http://other-lab.internal:18080/ok')])
            if self.path == '/redirect-downgrade':
                return self._send_json(302, {}, [('Location', 'http://lab-target.internal:18080/ok')])
            return self._send_json(200, {
                'path': self.path,
                'host': self.headers.get('Host'),
                'authorization': self.headers.get('Authorization'),
                'cookie': self.headers.get('Cookie'),
                'tls': is_tls,
                'stats': snapshot,
            })

    class ThreadingHTTP(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    def start_http():
        srv = ThreadingHTTP(('0.0.0.0', 18080), LabHTTPHandler)
        srv.serve_forever()

    def start_https():
        srv = ThreadingHTTP(('0.0.0.0', 18443), LabHTTPHandler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(f'{CERT_DIR}/srv.crt', f'{CERT_DIR}/srv.key')
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        srv.serve_forever()

    def _recv_exact(sock, n):
        buf = b''
        while len(buf) < n:
            chunk = sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError('eof')
            buf += chunk
        return buf

    def _encode_raw_h2_frame(ftype, flags, sid, payload):
        length = len(payload)
        return (
            bytes([(length >> 16) & 0xFF, (length >> 8) & 0xFF, length & 0xFF, ftype, flags])
            + struct.pack('!I', sid & 0x7FFFFFFF)
            + payload
        )

    def handle_h2(conn):
        try:
            sconn = h2.connection.H2Connection(
                config=h2.config.H2Configuration(client_side=False, header_encoding='latin-1')
            )
            sconn.initiate_connection()
            conn.sendall(sconn.data_to_send())
            req_headers = None
            req_ended = False
            while not req_ended:
                chunk = conn.recv(65536)
                if not chunk:
                    return
                events = sconn.receive_data(chunk)
                pending = sconn.data_to_send()
                if pending:
                    conn.sendall(pending)
                for ev in events:
                    if isinstance(ev, h2.events.RequestReceived):
                        req_headers = ev.headers
                    elif isinstance(ev, h2.events.StreamEnded):
                        req_ended = True

            hmap = dict(req_headers or ())
            req_path = hmap.get(':path', '/')

            if req_path == '/h2-oversized-header':
                block = hpack.Encoder().encode(
                    [(b':status', b'200'), (b'x-oversized', b'A' * 72000)],
                    huffman=False,
                )
                offset = 0
                first = True
                while offset < len(block):
                    piece = block[offset : offset + 16384]
                    offset += len(piece)
                    flags = 0x4 if offset >= len(block) else 0x0
                    ftype = 0x1 if first else 0x9
                    conn.sendall(_encode_raw_h2_frame(ftype, flags, 1, piece))
                    first = False
                return

            if req_path == '/h2-header-flood':
                flood = [(b':status', b'200')] + [(f'x-flood-{i:03d}'.encode('ascii'), b'1') for i in range(300)]
                block = hpack.Encoder().encode(flood, huffman=True)
                conn.sendall(_encode_raw_h2_frame(0x1, 0x4 | 0x1, 1, block))
                return

            if req_path == '/h2-continuation-flood':
                part0 = hpack.Encoder().encode([(b':status', b'200')], huffman=True)
                extra = hpack.Encoder().encode([(b'x-cont', b'flood')], huffman=True)
                conn.sendall(_encode_raw_h2_frame(0x1, 0x0, 1, part0))
                try:
                    for _ in range(80):
                        conn.sendall(_encode_raw_h2_frame(0x9, 0x0, 1, extra))
                except OSError:
                    pass
                return

            if req_path == '/h2-rst-headers':
                sconn.reset_stream(1, error_code=8)
                conn.sendall(sconn.data_to_send())
                return

            if req_path == '/h2-rst-body':
                sconn.send_headers(1, [(':status', '200'), ('content-type', 'text/plain')], end_stream=False)
                sconn.send_data(1, b'partial-prefix-', end_stream=False)
                sconn.reset_stream(1, error_code=8)
                conn.sendall(sconn.data_to_send())
                return

            with LOCK:
                STATS['h2_hits'] += 1
            body = json.dumps({'proto': 'h2', 'authority': hmap.get(':authority'), 'path': req_path}).encode('utf-8')
            resp_hdrs = [
                (':status', '200'),
                ('content-type', 'application/json'),
                ('x-huffman-check', 'ok-via-hpack'),
                ('content-length', str(len(body))),
            ]
            sconn.send_headers(1, resp_hdrs, end_stream=False)
            sconn.send_data(1, body, end_stream=True)
            conn.sendall(sconn.data_to_send())
            try:
                conn.settimeout(0.3)
                while conn.recv(4096):
                    pass
            except Exception:
                pass
            return
        except Exception as exc:
            print(f'H2_SRV_ERR: {exc}', file=sys.stderr, flush=True)
        finally:
            conn.close()

    def start_h2():
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(f'{CERT_DIR}/srv.crt', f'{CERT_DIR}/srv.key')
        ctx.set_alpn_protocols(['h2'])
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('0.0.0.0', 18444))
        s.listen(32)
        while True:
            raw, _ = s.accept()
            try:
                tls = ctx.wrap_socket(raw, server_side=True)
                threading.Thread(target=handle_h2, args=(tls,), daemon=True).start()
            except Exception:
                raw.close()

    def start_trap_proxy():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('0.0.0.0', 18999))
        s.listen(32)
        while True:
            conn, _ = s.accept()
            with LOCK:
                STATS['proxy_hits'] += 1
            conn.close()

    def handle_ws(conn):
        try:
            data = b''
            while b'\\r\\n\\r\\n' not in data:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                data += chunk
            text = data.decode('latin-1')
            key = ''
            for line in text.split('\\r\\n'):
                if line.lower().startswith('sec-websocket-key:'):
                    key = line.split(':', 1)[1].strip()
            accept = base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode('ascii')).digest()).decode('ascii')
            conn.sendall((
                'HTTP/1.1 101 Switching Protocols\\r\\n'
                'Upgrade: websocket\\r\\n'
                'Connection: Upgrade\\r\\n'
                f'Sec-WebSocket-Accept: {accept}\\r\\n\\r\\n'
            ).encode('latin-1'))
            with LOCK:
                STATS['ws_hits'] += 1
            while True:
                h = _recv_exact(conn, 2)
                op = h[0] & 0x0F
                masked = bool(h[1] & 0x80)
                length = h[1] & 0x7F
                if length == 126:
                    length = struct.unpack('!H', _recv_exact(conn, 2))[0]
                elif length == 127:
                    length = struct.unpack('!Q', _recv_exact(conn, 8))[0]
                mk = _recv_exact(conn, 4) if masked else b''
                payload = _recv_exact(conn, length) if length else b''
                if masked:
                    payload = bytes(b ^ mk[i & 3] for i, b in enumerate(payload))
                if op == 0x8:
                    return
                out = bytearray([0x80 | op])
                if len(payload) < 126:
                    out.append(len(payload))
                elif len(payload) <= 0xFFFF:
                    out.append(126)
                    out.extend(struct.pack('!H', len(payload)))
                else:
                    out.append(127)
                    out.extend(struct.pack('!Q', len(payload)))
                conn.sendall(bytes(out) + payload)
        except Exception:
            pass
        finally:
            conn.close()

    def start_ws():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('0.0.0.0', 18081))
        s.listen(32)
        while True:
            conn, _ = s.accept()
            threading.Thread(target=handle_ws, args=(conn,), daemon=True).start()

    for fn in (start_http, start_https, start_h2, start_trap_proxy, start_ws):
        threading.Thread(target=fn, daemon=True).start()
    print('LAB_READY', flush=True)
    while True:
        time.sleep(10)
    """
)


def _generate_test_certs(target_dir: Path) -> None:
    script = textwrap.dedent(
        f"""
        import datetime, ipaddress
        from pathlib import Path
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID

        out = Path('{target_dir}')
        now = datetime.datetime.now(datetime.timezone.utc)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'BreachLab Test Lab CA')])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name).issuer_name(ca_name)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(ca_key, hashes.SHA256())
        )
        srv_key = ec.generate_private_key(ec.SECP256R1())
        srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'lab-target.internal')])
        srv_cert = (
            x509.CertificateBuilder()
            .subject_name(srv_name).issuer_name(ca_name)
            .public_key(srv_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(
                x509.SubjectAlternativeName([
                    x509.DNSName('lab-target.internal'),
                    x509.DNSName('other-lab.internal'),
                ]),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )
        (out / 'ca.crt').write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
        (out / 'srv.crt').write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
        (out / 'srv.key').write_bytes(
            srv_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        for p in ('ca.crt', 'srv.crt', 'srv.key'):
            (out / p).chmod(0o444)
        """
    )
    _run(
        [
            "docker", "run", "--rm", "--network", "none",
            "-v", f"{target_dir}:{target_dir}",
            IMAGE, "python", "-c", script,
        ]
    )


class Task9PartBLabIntegrationTests(unittest.TestCase):
    tmp_dir: tempfile.TemporaryDirectory[str]
    cert_dir: Path
    server_ip: str
    caddy_ip: str

    @classmethod
    def setUpClass(cls) -> None:
        _run(["docker", "rm", "-f", SERVER_CONTAINER, CADDY_CONTAINER], check=False)
        _run(["docker", "network", "rm", LAB_NET], check=False)
        _run(["docker", "network", "create", "--internal", "--subnet", LAB_SUBNET, LAB_NET])

        cls.tmp_dir = tempfile.TemporaryDirectory(prefix=".tmp_bl_lab_", dir=str(ROOT))
        cls.cert_dir = Path(cls.tmp_dir.name)
        cls.cert_dir.chmod(0o755)
        (cls.cert_dir / "srv.py").write_text(_SERVER_SCRIPT, encoding="utf-8")
        (cls.cert_dir / "srv.py").chmod(0o444)
        caddyfile = textwrap.dedent(
            """
            {
            \tauto_https off
            \tadmin off
            }

            https://lab-target.internal:18445, https://other-lab.internal:18445 {
            \ttls /lab/srv.crt /lab/srv.key
            \theader X-Real-Server "caddy-h2"
            \theader X-Huffman-Header "real-caddy-http2-response"
            \trespond /real-h2* `{"server":"caddy","proto":"{http.request.proto}","host":"{http.request.host}","uri":"{http.request.uri}","probe":"{http.request.header.X-Probe}"}` 200
            \trespond `{"server":"caddy","proto":"{http.request.proto}"}` 200
            }
            """
        ).lstrip()
        (cls.cert_dir / "Caddyfile").write_text(caddyfile, encoding="utf-8")
        (cls.cert_dir / "Caddyfile").chmod(0o444)
        _generate_test_certs(cls.cert_dir)

        _run(
            [
                "docker", "run", "-d", "--name", SERVER_CONTAINER,
                "--network", LAB_NET,
                "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "-v", f"{ROOT / 'packages' / 'egress_guard'}:/egress_guard:ro",
                "-v", f"{cls.cert_dir}:/lab:ro",
                IMAGE, "python", "/lab/srv.py", "/lab",
            ]
        )
        cls.server_ip = _run(
            ["docker", "inspect", "-f", f"{{{{(index .NetworkSettings.Networks \"{LAB_NET}\").IPAddress}}}}", SERVER_CONTAINER]
        ).stdout.strip()
        assert cls.server_ip, "Failed to inspect lab server IP"

        _run(
            [
                "docker", "run", "-d", "--name", CADDY_CONTAINER,
                "--network", LAB_NET,
                "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
                "-e", "XDG_DATA_HOME=/tmp/data",
                "-e", "XDG_CONFIG_HOME=/tmp/config",
                "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "-v", f"{cls.cert_dir}:/lab:ro",
                CADDY_IMAGE, "caddy", "run", "--config", "/lab/Caddyfile", "--adapter", "caddyfile",
            ]
        )
        cls.caddy_ip = _run(
            ["docker", "inspect", "-f", f"{{{{(index .NetworkSettings.Networks \"{LAB_NET}\").IPAddress}}}}", CADDY_CONTAINER]
        ).stdout.strip()
        assert cls.caddy_ip, "Failed to inspect Caddy HTTP/2 server IP"

        # Wait until lab Python server prints LAB_READY and Caddy starts serving.
        ready = False
        for _ in range(40):
            logs = _run(["docker", "logs", SERVER_CONTAINER]).stdout
            c_logs = _run(["docker", "logs", CADDY_CONTAINER]).stdout + _run(["docker", "logs", CADDY_CONTAINER]).stderr
            if "LAB_READY" in logs and "serving initial configuration" in c_logs:
                ready = True
                break
            time.sleep(0.1)
        if not ready:
            raise AssertionError(
                "Lab servers failed to start:\nSRV:\n"
                + _run(["docker", "logs", SERVER_CONTAINER]).stderr
                + "\nCADDY:\n"
                + _run(["docker", "logs", CADDY_CONTAINER]).stderr
            )

    @classmethod
    def tearDownClass(cls) -> None:
        _run(["docker", "rm", "-f", SERVER_CONTAINER, CADDY_CONTAINER], check=False)
        _run(["docker", "network", "rm", LAB_NET], check=False)
        if hasattr(cls, "tmp_dir"):
            cls.tmp_dir.cleanup()

    def _run_client(self, code: str) -> str:
        env_args = [
            "-e", f"HTTP_PROXY=http://{self.server_ip}:18999",
            "-e", f"HTTPS_PROXY=http://{self.server_ip}:18999",
            "-e", f"ALL_PROXY=http://{self.server_ip}:18999",
            "-e", f"http_proxy=http://{self.server_ip}:18999",
            "-e", f"https_proxy=http://{self.server_ip}:18999",
            "-e", f"all_proxy=http://{self.server_ip}:18999",
            "-e", "PYTHONPATH=/egress_guard/src",
        ]
        proc = _run(
            [
                "docker", "run", "--rm", "--network", LAB_NET,
                "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                *env_args,
                "-v", f"{ROOT / 'packages' / 'egress_guard'}:/egress_guard:ro",
                "-v", f"{self.cert_dir}/ca.crt:/lab/ca.crt:ro",
                IMAGE, "python", "-c", code,
            ]
        )
        return proc.stdout

    def _client_preamble(self) -> str:
        return textwrap.dedent(
            f"""
            import ipaddress, json, threading, time
            from datetime import datetime, timedelta, timezone
            from egress_guard import (
                AuthorizationError,
                AuthorizationSnapshot,
                BlockedAddressError,
                BudgetReservation,
                DnsQueryResponse,
                DnsResolutionError,
                EgressGuardClient,
                EgressGuardError,
                FailClosedStateGuard,
                HeaderIntegrityError,
                InvalidUrlError,
                KillSwitchActiveError,
                LabTargetEntry,
                PassthroughRule,
                PlatformAddressConfig,
                ProjectPolicySnapshot,
                ScopeRule,
                ScopeViolationError,
                ValidatedDnsResolver,
                compute_scope_hash,
                evaluate_passthrough,
                open_passthrough_tunnel,
            )

            SRV_IP = '{self.server_ip}'
            CADDY_IP = '{self.caddy_ip}'
            NOW = datetime.now(timezone.utc)
            LAB_PORTS = frozenset({{18080, 18443, 18444, 18445, 18081}})

            class MutableState:
                def __init__(self, rules, *, lab_targets=(), auth_status='active', scope_hash=None, stopped=False, auth_id='az-1'):
                    self.rules = tuple(rules)
                    self.lab_targets = tuple(lab_targets)
                    self.auth_status = auth_status
                    self.scope_hash = scope_hash or compute_scope_hash(self.rules, self.lab_targets)
                    self.stopped = stopped
                    self.auth_id = auth_id
                    self.auth_expires = NOW + timedelta(hours=1)
                def is_stopped(self, project_id):
                    return self.stopped
                def get_policy_snapshot(self, project_id):
                    return ProjectPolicySnapshot(
                        project_id=project_id,
                        project_stopped=self.stopped,
                        global_stopped=False,
                        current_scope_version=1,
                        current_scope_hash=self.scope_hash,
                        scope_rules=self.rules,
                        lab_targets=self.lab_targets,
                        authorizations=(
                            AuthorizationSnapshot(
                                authorization_id=self.auth_id,
                                project_id=project_id,
                                status=self.auth_status,
                                approved_scope_hash=self.scope_hash if self.auth_id == 'az-1' else '0'*64,
                                effective_scope_hash=self.scope_hash if self.auth_id == 'az-1' else '0'*64,
                                start_at=NOW - timedelta(minutes=5),
                                expires_at=self.auth_expires,
                                allowed_modes=frozenset({{'proxy', 'repeater_manual'}}),
                            ),
                        ),
                    )
                def reserve_budget(self, project_id, user_id, host, port, byte_count):
                    return BudgetReservation(allowed=True)

            class MapDns:
                def __init__(self, mapping):
                    self.mapping = dict(mapping)
                    self.calls = 0
                def query(self, name, qtype):
                    self.calls += 1
                    if qtype == 'AAAA':
                        return DnsQueryResponse(ttl_seconds=60)
                    vals = self.mapping.get(name, ())
                    if isinstance(vals, tuple):
                        return DnsQueryResponse(addresses=vals, ttl_seconds=60)
                    return vals

            def mk_lab_entry():
                return LabTargetEntry(
                    entry_id='lt-lab',
                    project_id='p1',
                    cidr=ipaddress.ip_network(f'{{SRV_IP}}/32'),
                    ports=LAB_PORTS,
                    label='Lab test server',
                    expires_at=NOW + timedelta(days=1),
                )

            def mk_rules():
                return (
                    ScopeRule('r1', 'include', 'lab-target.internal', ports=(18080, 18443, 18444, 18445, 18081)),
                    ScopeRule('r2', 'include', 'other-lab.internal', ports=(18080, 18443)),
                    ScopeRule('r3', 'include', 'wrong-san.internal', ports=(18443, 18445)),
                )
            """
        )

    def test_01_backend_cannot_reach_lab_server(self) -> None:
        code = (
            f"import socket; s=socket.socket(); s.settimeout(1.5); "
            f"s.connect(('{self.server_ip}', 18080))"
        )
        proc = _run(["docker", "compose", "exec", "-T", "backend", "python", "-c", code], check=False)
        self.assertNotEqual(proc.returncode, 0, "backend MUST NOT be able to reach lab_targets_net!")

    def test_02_dns_rebinding_between_check_and_connect(self) -> None:
        code = self._client_preamble() + textwrap.dedent(
            """
            dns = MapDns({'lab-target.internal': (SRV_IP,)})
            clock = [10.0]
            resolver = ValidatedDnsResolver(dns, monotonic_fn=lambda: clock[0])
            st = MutableState(mk_rules(), lab_targets=(mk_lab_entry(),))
            connected_ips = []
            def flip_before_connect(pinned_ip, url):
                connected_ips.append(pinned_ip)
                # Flip DNS to metadata IP right between validation check and TCP connect()!
                dns.mapping['lab-target.internal'] = ('169.254.169.254',)
            client = EgressGuardClient(state_guard=FailClosedStateGuard(st), dns_resolver=resolver, on_before_connect=flip_before_connect)
            try:
                resp = client.request(project_id='p1', user_id='u1', method='GET', url='http://lab-target.internal:18080/ok', keep_alive=False)
                assert resp.status_code == 200 and resp.pinned_ip == SRV_IP and connected_ips == [SRV_IP]
                assert resp.lab_override is True
                # Force re-resolution (past 60s pin TTL) -> MUST detect rebind and block!
                clock[0] = 75.0
                try:
                    client.request(project_id='p1', user_id='u1', method='GET', url='http://lab-target.internal:18080/ok', keep_alive=False)
                    raise AssertionError('Expected EGRESS_DNS_REBIND_BLOCKED')
                except DnsResolutionError as exc:
                    assert exc.error_code == 'EGRESS_DNS_REBIND_BLOCKED', exc.error_code
                print('PASS')
            finally:
                client.close()
            """
        )
        self.assertIn("PASS", self._run_client(code))

    def test_03_redirects_blocked_cross_origin_stripped_loop_and_downgrade(self) -> None:
        code = self._client_preamble() + textwrap.dedent(
            """
            dns = MapDns({'lab-target.internal': (SRV_IP,), 'other-lab.internal': (SRV_IP,)})
            resolver = ValidatedDnsResolver(dns)
            st = MutableState(mk_rules(), lab_targets=(mk_lab_entry(),))
            client = EgressGuardClient(state_guard=FailClosedStateGuard(st), dns_resolver=resolver, ca_file='/lab/ca.crt')
            try:
                # Default follow_redirects=False returns raw 302.
                r0 = client.request(project_id='p1', user_id='u1', method='GET', url='http://lab-target.internal:18080/redirect-meta')
                assert r0.status_code == 302

                # Blocked targets: metadata, loopback, out-of-scope, loop, HTTPS->HTTP downgrade.
                for path, expected_cls in (
                    ('/redirect-meta', ScopeViolationError),
                    ('/redirect-loopback', ScopeViolationError),
                    ('/redirect-oos', ScopeViolationError),
                    ('/redirect-loop', EgressGuardError),
                ):
                    try:
                        client.request(project_id='p1', user_id='u1', method='GET', url=f'http://lab-target.internal:18080{path}', follow_redirects=True, max_redirects=4)
                        raise AssertionError(f'Expected block for {path}')
                    except expected_cls:
                        pass

                # HTTPS -> HTTP downgrade blocked.
                try:
                    client.request(project_id='p1', user_id='u1', method='GET', url='https://lab-target.internal:18443/redirect-downgrade', follow_redirects=True)
                    raise AssertionError('Expected HTTPS->HTTP downgrade block')
                except InvalidUrlError as exc:
                    assert exc.error_code == 'SCHEME_DOWNGRADE_BLOCKED', exc.error_code

                # Cross-origin redirect strips Authorization and Cookie!
                r_co = client.request(
                    project_id='p1', user_id='u1', method='GET',
                    url='http://lab-target.internal:18080/redirect-cross-origin',
                    headers=[('Authorization', 'Bearer secret-token'), ('Cookie', 'sid=abc')],
                    follow_redirects=True,
                )
                data = json.loads(r_co.body.decode('utf-8'))
                assert r_co.status_code == 200 and data['authorization'] is None and data['cookie'] is None, data
                print('PASS')
            finally:
                client.close()
            """
        )
        self.assertIn("PASS", self._run_client(code))

    def test_04_tls_hostname_and_cert_verification_with_pinned_ip(self) -> None:
        code = self._client_preamble() + textwrap.dedent(
            """
            dns = MapDns({'lab-target.internal': (SRV_IP,), 'wrong-san.internal': (SRV_IP,)})
            resolver = ValidatedDnsResolver(dns)
            st = MutableState(mk_rules(), lab_targets=(mk_lab_entry(),))
            # 1. Valid SAN + trusting test CA succeeds via pinned IP.
            c_ok = EgressGuardClient(state_guard=FailClosedStateGuard(st), dns_resolver=resolver, ca_file='/lab/ca.crt')
            try:
                r = c_ok.request(project_id='p1', user_id='u1', method='GET', url='https://lab-target.internal:18443/ok', keep_alive=False)
                assert r.status_code == 200 and json.loads(r.body)['tls'] is True
                # 2. Wrong hostname (not in cert SAN) on the EXACT SAME pinned IP MUST fail!
                try:
                    c_ok.request(project_id='p1', user_id='u1', method='GET', url='https://wrong-san.internal:18443/ok', keep_alive=False)
                    raise AssertionError('Expected TLS hostname mismatch error')
                except EgressGuardError as exc:
                    assert exc.error_code == 'UPSTREAM_TLS_ERROR', exc.error_code
            finally:
                c_ok.close()

            # 3. Without trusting test CA -> MUST fail (never silently disables verification!).
            c_no_ca = EgressGuardClient(state_guard=FailClosedStateGuard(st), dns_resolver=resolver)
            try:
                try:
                    c_no_ca.request(project_id='p1', user_id='u1', method='GET', url='https://lab-target.internal:18443/ok', keep_alive=False)
                    raise AssertionError('Expected TLS cert verification failure')
                except EgressGuardError as exc:
                    assert exc.error_code == 'UPSTREAM_TLS_ERROR', exc.error_code
                print('PASS')
            finally:
                c_no_ca.close()
            """
        )
        self.assertIn("PASS", self._run_client(code))

    def test_05_connection_reuse_prevented_after_scope_change_and_proxy_env_ignored(self) -> None:
        code = self._client_preamble() + textwrap.dedent(
            """
            dns = MapDns({'lab-target.internal': (SRV_IP,)})
            resolver = ValidatedDnsResolver(dns)
            st = MutableState(mk_rules(), lab_targets=(mk_lab_entry(),))
            client = EgressGuardClient(state_guard=FailClosedStateGuard(st), dns_resolver=resolver, ca_file='/lab/ca.crt')
            try:
                # Establish keep-alive connection and reuse it under identical scope_hash.
                r1 = client.request(project_id='p1', user_id='u1', method='GET', url='http://lab-target.internal:18080/ok', keep_alive=True)
                assert r1.status_code == 200 and r1.reused_connection is False
                r2 = client.request(project_id='p1', user_id='u1', method='GET', url='http://lab-target.internal:18080/ok', keep_alive=True)
                assert r2.status_code == 200 and r2.reused_connection is True

                # Scope tightened (exclude /ok) -> MUST NOT reuse pooled connection!
                new_rules = (*mk_rules(), ScopeRule('exc', 'exclude', 'lab-target.internal', path_prefix='/ok'))
                st.rules = new_rules
                st.scope_hash = compute_scope_hash(new_rules, st.lab_targets)
                try:
                    client.request(project_id='p1', user_id='u1', method='GET', url='http://lab-target.internal:18080/ok', keep_alive=True)
                    raise AssertionError('Expected ScopeViolationError after tightening')
                except ScopeViolationError:
                    pass

                # Even after re-allowing on a new scope_hash, old pooled socket MUST be discarded (reused_connection=False)!
                allow_again = mk_rules()
                st.rules = allow_again
                st.scope_hash = compute_scope_hash(allow_again, st.lab_targets) + ''
                # Bump hash distinctly via a harmless extra rule so old pool entry cannot match.
                allow_v3 = (*allow_again, ScopeRule('r-extra', 'include', 'third-lab.internal', ports=(80,)))
                st.rules = allow_v3
                st.scope_hash = compute_scope_hash(allow_v3, st.lab_targets)
                r3 = client.request(project_id='p1', user_id='u1', method='GET', url='http://lab-target.internal:18080/ok', keep_alive=True)
                assert r3.status_code == 200 and r3.reused_connection is False

                # Trap HTTP_PROXY/HTTPS_PROXY/ALL_PROXY env vars MUST have 0 hits!
                stats = json.loads(client.request(project_id='p1', user_id='u1', method='GET', url='http://lab-target.internal:18080/stats', keep_alive=False).body)
                assert stats['proxy_hits'] == 0, stats
                print('PASS')
            finally:
                client.close()
            """
        )
        self.assertIn("PASS", self._run_client(code))

    def test_06_host_h2_authority_mismatch_and_http2_pinned_tls(self) -> None:
        code = self._client_preamble() + textwrap.dedent(
            """
            dns = MapDns({'lab-target.internal': (SRV_IP,)})
            resolver = ValidatedDnsResolver(dns)
            st = MutableState(mk_rules(), lab_targets=(mk_lab_entry(),))
            client = EgressGuardClient(state_guard=FailClosedStateGuard(st), dns_resolver=resolver, ca_file='/lab/ca.crt')
            try:
                before = json.loads(client.request(project_id='p1', user_id='u1', method='GET', url='http://lab-target.internal:18080/stats', keep_alive=False).body)
                # Mismatched Host, dual Host, mismatched :authority, mismatched SNI -> all rejected before dial!
                for hdrs, h2_auth, sni in (
                    ([('Host', 'evil.example')], None, None),
                    ([('Host', 'lab-target.internal'), ('Host', 'evil.example')], None, None),
                    ([], 'evil.example:18444', None),
                    ([], None, 'evil.example'),
                ):
                    try:
                        client.request(
                            project_id='p1', user_id='u1', method='GET',
                            url='https://lab-target.internal:18444/ok',
                            headers=hdrs, h2_authority=h2_auth, tls_sni=sni,
                            protocol='h2',
                        )
                        raise AssertionError('Expected HeaderIntegrityError')
                    except HeaderIntegrityError as exc:
                        assert exc.error_code == 'HEADER_MISMATCH'

                after = json.loads(client.request(project_id='p1', user_id='u1', method='GET', url='http://lab-target.internal:18080/stats', keep_alive=False).body)
                assert after['h2_hits'] == before['h2_hits'], (before, after)

                # Valid HTTP/2 over TLS ALPN h2 with pinned IP succeeds and sends exact :authority!
                r_h2 = client.request(project_id='p1', user_id='u1', method='GET', url='https://lab-target.internal:18444/h2-check', protocol='h2', h2_authority='lab-target.internal:18444')
                d_h2 = json.loads(r_h2.body)
                assert r_h2.status_code == 200 and d_h2['proto'] == 'h2' and d_h2['authority'] == 'lab-target.internal:18444', d_h2
                # Trap proxy still untouched by HTTP/2!
                assert json.loads(client.request(project_id='p1', user_id='u1', method='GET', url='http://lab-target.internal:18080/stats', keep_alive=False).body)['proxy_hits'] == 0
                print('PASS')
            finally:
                client.close()
            """
        )
        self.assertIn("PASS", self._run_client(code))

    def test_07_ws_and_passthrough_terminate_within_5s_and_passthrough_blocks_private(self) -> None:
        code = self._client_preamble() + textwrap.dedent(
            """
            dns = MapDns({'lab-target.internal': (SRV_IP,), 'meta.internal': ('169.254.169.254',), 'lo.internal': ('127.0.0.1',)})
            resolver = ValidatedDnsResolver(dns)

            # 1. Pass-through rejects unlisted host AND refuses RFC1918 lab IP / metadata / loopback (NO lab override!).
            st_pt = MutableState(mk_rules(), lab_targets=(mk_lab_entry(),))
            guard_pt = FailClosedStateGuard(st_pt)
            for host, port, rules, expected in (
                ('lab-target.internal', 18080, (), ScopeViolationError),
                ('lab-target.internal', 18080, (PassthroughRule('pt1', 'lab-target.internal', (18080,)),), BlockedAddressError),
                ('meta.internal', 80, (PassthroughRule('pt2', 'meta.internal', (80,)),), BlockedAddressError),
                ('lo.internal', 80, (PassthroughRule('pt3', 'lo.internal', (80,)),), BlockedAddressError),
                ('lab-target.internal', 18080, (PassthroughRule('pt4', '*', (18080,)),), ScopeViolationError),
            ):
                try:
                    evaluate_passthrough(host, port, project_id='p1', rules=rules, state_guard=guard_pt, dns_resolver=resolver)
                    raise AssertionError(f'Expected block on passthrough {host}')
                except expected:
                    pass

            # 2. WebSocket echo works + terminates <= 5 s on Stop-All, revocation, and scope change!
            def test_ws_kill(trigger_name, trigger_fn):
                st = MutableState(mk_rules(), lab_targets=(mk_lab_entry(),))
                client = EgressGuardClient(state_guard=FailClosedStateGuard(st), dns_resolver=ValidatedDnsResolver(dns))
                try:
                    ws = client.connect_websocket(project_id='p1', user_id='u1', url='ws://lab-target.internal:18081/chat', watch_interval_s=0.1)
                    ws.send_text('hello-lab')
                    assert ws.recv_text(timeout=3.0) == 'hello-lab'
                    t0 = time.monotonic()
                    trigger_fn(st)
                    while not ws.closed and (time.monotonic() - t0) < 5.0:
                        time.sleep(0.05)
                    elapsed = time.monotonic() - t0
                    assert ws.closed and elapsed <= 5.0, (trigger_name, ws.closed, elapsed)
                    # Subsequent send MUST fail closed!
                    try:
                        ws.send_text('after-stop')
                        raise AssertionError(f'Send succeeded after {trigger_name}')
                    except EgressGuardError:
                        pass
                finally:
                    client.close()

            test_ws_kill('stop_all', lambda s: setattr(s, 'stopped', True))
            test_ws_kill('revocation', lambda s: setattr(s, 'auth_status', 'revoked'))
            test_ws_kill('scope_change', lambda s: setattr(s, 'scope_hash', 'f' * 64))

            # 3. GuardedPassthroughTunnel terminates <= 5 s on Stop-All and on rule removal.
            import socket
            from egress_guard import GuardedPassthroughTunnel, PassthroughDecision
            for trig_name in ('stop_all', 'rule_removed'):
                st_t = MutableState(mk_rules(), lab_targets=())
                rules_holder = [list((PassthroughRule('pt-live', 'ext.example.com', (443,)),))]
                sa, sb = socket.socketpair()
                try:
                    tun = GuardedPassthroughTunnel(
                        sock=sa,
                        decision=PassthroughDecision(True, 'ext.example.com', 443, '93.184.216.34', 'pt-live'),
                        project_id='p1',
                        state_guard=FailClosedStateGuard(st_t),
                        get_current_rules=lambda: rules_holder[0],
                        watch_interval_s=0.1,
                    )
                    t0 = time.monotonic()
                    if trig_name == 'stop_all':
                        st_t.stopped = True
                    else:
                        rules_holder[0] = []
                    while not tun.closed and (time.monotonic() - t0) < 5.0:
                        time.sleep(0.05)
                    elapsed = time.monotonic() - t0
                    assert tun.closed and elapsed <= 5.0, (trig_name, tun.closed, elapsed)
                finally:
                    sb.close()

            # Confirm WebSocket also ignored HTTP_PROXY/ALL_PROXY trap.
            st_s = MutableState(mk_rules(), lab_targets=(mk_lab_entry(),))
            c_s = EgressGuardClient(state_guard=FailClosedStateGuard(st_s), dns_resolver=ValidatedDnsResolver(dns))
            try:
                stats = json.loads(c_s.request(project_id='p1', user_id='u1', method='GET', url='http://lab-target.internal:18080/stats', keep_alive=False).body)
                assert stats['proxy_hits'] == 0, stats
            finally:
                c_s.close()
            print('PASS')
            """
        )
        self.assertIn("PASS", self._run_client(code))

    def test_08_real_caddy_http2_huffman_and_fault_injection(self) -> None:
        code = self._client_preamble() + textwrap.dedent(
            """
            # 1. Real Caddy HTTP/2 server on isolated lab network (Go net/http2 + Huffman HPACK headers)
            dns_caddy = MapDns({'lab-target.internal': (CADDY_IP,), 'wrong-san.internal': (CADDY_IP,)})
            resolver_caddy = ValidatedDnsResolver(dns_caddy)
            caddy_lab = LabTargetEntry(
                entry_id='lt-caddy',
                project_id='p1',
                cidr=ipaddress.ip_network(f'{CADDY_IP}/32'),
                ports=LAB_PORTS,
                label='Caddy HTTP/2 lab server',
                expires_at=NOW + timedelta(days=1),
            )
            st = MutableState(mk_rules(), lab_targets=(mk_lab_entry(), caddy_lab))
            client = EgressGuardClient(state_guard=FailClosedStateGuard(st), dns_resolver=resolver_caddy, ca_file='/lab/ca.crt')
            try:
                r = client.request(
                    project_id='p1',
                    user_id='u1',
                    method='GET',
                    url='https://lab-target.internal:18445/real-h2?probe=h2live',
                    headers=[('X-Probe', 'h2-real-val')],
                    protocol='h2',
                    h2_authority='lab-target.internal:18445',
                )
                assert r.status_code == 200, (r.status_code, r.body)
                assert r.pinned_ip == CADDY_IP
                assert r.get_header('x-real-server') == 'caddy-h2', r.headers
                assert r.get_header('x-huffman-header') == 'real-caddy-http2-response', r.headers
                body = json.loads(r.body.decode('utf-8'))
                assert body == {
                    'server': 'caddy',
                    'proto': 'HTTP/2.0',
                    'host': 'lab-target.internal',
                    'uri': '/real-h2?probe=h2live',
                    'probe': 'h2-real-val',
                }, body

                # POST over real Caddy HTTP/2 also works
                r_post = client.request(
                    project_id='p1',
                    user_id='u1',
                    method='POST',
                    url='https://lab-target.internal:18445/real-h2?mode=post',
                    headers=[('X-Probe', 'post-probe')],
                    body=b'payload=hello-caddy-h2',
                    protocol='h2',
                )
                assert r_post.status_code == 200
                assert json.loads(r_post.body.decode('utf-8'))['proto'] == 'HTTP/2.0'

                # Wrong hostname SAN on Caddy's pinned IP still fails TLS verification!
                try:
                    client.request(project_id='p1', user_id='u1', method='GET', url='https://wrong-san.internal:18445/real-h2', protocol='h2')
                    raise AssertionError('Expected TLS hostname failure on wrong SAN')
                except EgressGuardError as exc:
                    assert exc.error_code == 'UPSTREAM_TLS_ERROR', exc.error_code
            finally:
                client.close()

            # 2. HTTP/2 DoS & protocol faults on mock H2 server: oversized headers, header flood, CONTINUATION flood, RST_STREAM
            dns_srv = MapDns({'lab-target.internal': (SRV_IP,)})
            client_srv = EgressGuardClient(state_guard=FailClosedStateGuard(st), dns_resolver=ValidatedDnsResolver(dns_srv), ca_file='/lab/ca.crt')
            try:
                for fault_path in (
                    '/h2-oversized-header',
                    '/h2-header-flood',
                    '/h2-continuation-flood',
                    '/h2-rst-headers',
                    '/h2-rst-body',
                ):
                    try:
                        client_srv.request(
                            project_id='p1',
                            user_id='u1',
                            method='GET',
                            url=f'https://lab-target.internal:18444{fault_path}',
                            protocol='h2',
                        )
                        raise AssertionError(f'Expected fail-closed error for {fault_path}')
                    except EgressGuardError as exc:
                        assert exc.error_code == 'UPSTREAM_PROTOCOL_ERROR', (fault_path, exc.error_code, exc.message)
                        assert exc.http_status == 502, (fault_path, exc.http_status)

                # Healthy H2 request & trap-proxy check still pass cleanly afterwards
                r_ok = client_srv.request(project_id='p1', user_id='u1', method='GET', url='https://lab-target.internal:18444/h2-check', protocol='h2')
                assert r_ok.status_code == 200 and r_ok.get_header('x-huffman-check') == 'ok-via-hpack', r_ok.headers
                stats = json.loads(client_srv.request(project_id='p1', user_id='u1', method='GET', url='http://lab-target.internal:18080/stats', keep_alive=False).body)
                assert stats['proxy_hits'] == 0, stats
                print('PASS')
            finally:
                client_srv.close()
            """
        )
        self.assertIn("PASS", self._run_client(code))


if __name__ == "__main__":
    unittest.main()
