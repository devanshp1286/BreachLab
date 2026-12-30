"""Isolated end-to-end runner for the Phase 2 Task 0 mitmproxy + egress_guard spike.

Creates an `--internal` Docker network (`breachlab_p2_spike_net`, `172.31.145.0/24`)
with ZERO internet access and ZERO access to production `breachlab` services.
Tears down every container and network on exit.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
import textwrap
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NET = "breachlab_p2_spike_net"
SUBNET = "172.31.145.0/24"
SRV_NAME = "breachlab-p2-spike-srv"
CADDY_NAME = "breachlab-p2-spike-caddy"
MITM_NAME = "breachlab-p2-spike-mitm"
SRV_IP = "172.31.145.10"
CADDY_IP = "172.31.145.20"
MITM_IP = "172.31.145.30"
SPIKE_IMAGE = "breachlab-p2-spike:throwaway"
CADDY_IMAGE = "breachlab-reverse-proxy:phase1-task1"


def _run(cmd: list[str], *, check: bool = True, timeout: float = 90.0) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, check=False, timeout=timeout)
    if check and proc.returncode != 0:
        raise AssertionError(
            f"Command failed (rc={proc.returncode}): {cmd[:10]}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


_TARGET_SCRIPT = textwrap.dedent(
    """
    import base64, hashlib, http.server, json, socket, socketserver, ssl, struct, sys, threading, time

    CERT_DIR = sys.argv[1]
    STATS = {'http_hits': 0, 'https_hits': 0, 'ws_hits': 0, 'ws_ext_seen': [], 'passthrough_hits': 0, 'proxy_trap_hits': 0, 'uploads': []}
    LOCK = threading.Lock()

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def log_message(self, fmt, *args): return
        def _send_json(self, code, data):
            raw = json.dumps(data).encode('utf-8')
            self.send_response(code)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        def do_GET(self):
            is_tls = isinstance(self.connection, ssl.SSLSocket)
            with LOCK:
                STATS['https_hits' if is_tls else 'http_hits'] += 1
            if self.path == '/stats':
                with LOCK: return self._send_json(200, STATS)
            if self.path == '/stream':
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.send_header('Transfer-Encoding', 'chunked')
                self.end_headers()
                c1 = b'FIRST-CHUNK-'
                self.wfile.write(f'{len(c1):x}\\r\\n'.encode() + c1 + b'\\r\\n')
                self.wfile.flush()
                time.sleep(1.0)
                c2 = b'SECOND-CHUNK'
                self.wfile.write(f'{len(c2):x}\\r\\n'.encode() + c2 + b'\\r\\n0\\r\\n\\r\\n')
                self.wfile.flush()
                return
            if self.path == '/slow':
                time.sleep(1.2)
                return self._send_json(200, {'slow': True})
            if self.path == '/fast':
                return self._send_json(200, {'fast': True})
            return self._send_json(200, {'hello': 'world', 'tls': is_tls, 'path': self.path})
        def do_POST(self):
            if self.headers.get('Transfer-Encoding', '').lower() == 'chunked':
                buf = bytearray()
                while True:
                    line = self.rfile.readline()
                    if not line: break
                    size = int(line.strip().split(b';', 1)[0], 16)
                    if size == 0:
                        self.rfile.readline()
                        break
                    data = b''
                    while len(data) < size:
                        d = self.rfile.read(size - len(data))
                        if not d: break
                        data += d
                    buf.extend(data)
                    self.rfile.readline()
                with LOCK: STATS['uploads'].append(bytes(buf).decode('utf-8', 'replace'))
                return self._send_json(200, {'received': len(buf), 'sha256': hashlib.sha256(buf).hexdigest()})
            length = int(self.headers.get('Content-Length', '0'))
            body = self.rfile.read(length) if length else b''
            return self._send_json(200, {'received': len(body)})

    class ThreadedHTTP(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    def start_http():
        ThreadedHTTP(('0.0.0.0', 18080), Handler).serve_forever()

    def start_https(port, is_pt=False):
        class PT(Handler):
            def do_GET(self):
                if is_pt:
                    with LOCK: STATS['passthrough_hits'] += 1
                    return self._send_json(200, {'passthrough': True})
                return super().do_GET()
        srv = ThreadedHTTP(('0.0.0.0', port), PT)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(f'{CERT_DIR}/srv.crt', f'{CERT_DIR}/srv.key')
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        srv.serve_forever()

    def start_trap():
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('0.0.0.0', 18999)); s.listen(16)
        while True:
            c, _ = s.accept()
            with LOCK: STATS['proxy_trap_hits'] += 1
            c.close()

    def _recv_exact(sock, n):
        b = b''
        while len(b) < n:
            c = sock.recv(n - len(b))
            if not c: raise ConnectionError('eof')
            b += c
        return b

    def handle_ws(conn):
        try:
            data = b''
            while b'\\r\\n\\r\\n' not in data:
                c = conn.recv(4096)
                if not c: return
                data += c
            text = data.decode('latin-1')
            key = ''
            ext = None
            for ln in text.split('\\r\\n'):
                if ln.lower().startswith('sec-websocket-key:'):
                    key = ln.split(':', 1)[1].strip()
                elif ln.lower().startswith('sec-websocket-extensions:'):
                    ext = ln.split(':', 1)[1].strip()
            with LOCK:
                STATS['ws_hits'] += 1
                STATS['ws_ext_seen'].append(ext)
            acc = base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
            conn.sendall(
                f'HTTP/1.1 101 Switching Protocols\\r\\nUpgrade: websocket\\r\\nConnection: Upgrade\\r\\nSec-WebSocket-Accept: {acc}\\r\\n\\r\\n'.encode()
            )
            while True:
                h = _recv_exact(conn, 2)
                op = h[0] & 0x0F
                masked = bool(h[1] & 0x80)
                length = h[1] & 0x7F
                if length == 126: length = struct.unpack('!H', _recv_exact(conn, 2))[0]
                elif length == 127: length = struct.unpack('!Q', _recv_exact(conn, 8))[0]
                mk = _recv_exact(conn, 4) if masked else b''
                payload = _recv_exact(conn, length) if length else b''
                if masked: payload = bytes(x ^ mk[i & 3] for i, x in enumerate(payload))
                if op == 0x8: return
                out = bytearray([0x80 | op])
                if len(payload) < 126: out.append(len(payload))
                elif len(payload) <= 0xFFFF:
                    out.append(126); out.extend(struct.pack('!H', len(payload)))
                else:
                    out.append(127); out.extend(struct.pack('!Q', len(payload)))
                conn.sendall(bytes(out) + payload)
        except Exception:
            pass
        finally:
            conn.close()

    def start_wss():
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(f'{CERT_DIR}/srv.crt', f'{CERT_DIR}/srv.key')
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('0.0.0.0', 18081)); s.listen(16)
        while True:
            raw, _ = s.accept()
            try:
                tls_c = ctx.wrap_socket(raw, server_side=True)
                threading.Thread(target=handle_ws, args=(tls_c,), daemon=True).start()
            except Exception:
                raw.close()

    for fn in (start_http, lambda: start_https(18443), lambda: start_https(18446, True), start_trap, start_wss):
        threading.Thread(target=fn, daemon=True).start()
    print('TARGET_READY', flush=True)
    while True:
        time.sleep(10)
    """
)


def _gen_certs(out_dir: Path) -> None:
    script = textwrap.dedent(
        f"""
        import datetime
        from pathlib import Path
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        from cryptography.x509.oid import NameOID

        out = Path('{out_dir}')
        now = datetime.datetime.now(datetime.timezone.utc)

        # Project CA (RSA 3072, 365 days) -> combined PEM for mitmproxy confdir.
        pca_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        pca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'BreachLab Spike Project CA')])
        pca_cert = (
            x509.CertificateBuilder()
            .subject_name(pca_name).issuer_name(pca_name)
            .public_key(pca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=False, content_commitment=False, key_encipherment=False, data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .sign(pca_key, hashes.SHA256())
        )
        pca_dir = out / 'mitm_conf'
        pca_dir.mkdir(exist_ok=True)
        pca_key_pem = pca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        pca_cert_pem = pca_cert.public_bytes(serialization.Encoding.PEM)
        from mitmproxy import certs
        (pca_dir / 'mitmproxy-ca.pem').write_bytes(pca_key_pem + pca_cert_pem)
        (pca_dir / 'mitmproxy-ca-cert.pem').write_bytes(pca_cert_pem)
        (pca_dir / 'mitmproxy-dhparam.pem').write_bytes(certs.DEFAULT_DHPARAM)
        (out / 'project-ca.crt').write_bytes(pca_cert_pem)

        # Upstream target CA & server cert (separate trust root so pass-through proves real cert!).
        uca_key = ec.generate_private_key(ec.SECP256R1())
        uca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Spike Upstream Target CA')])
        uca_cert = (
            x509.CertificateBuilder()
            .subject_name(uca_name).issuer_name(uca_name)
            .public_key(uca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(uca_key, hashes.SHA256())
        )
        srv_key = ec.generate_private_key(ec.SECP256R1())
        srv_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'lab-target.internal')])
        srv_cert = (
            x509.CertificateBuilder()
            .subject_name(srv_name).issuer_name(uca_name)
            .public_key(srv_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=7))
            .add_extension(
                x509.SubjectAlternativeName([
                    x509.DNSName('lab-target.internal'),
                    x509.DNSName('lab-h2.internal'),
                    x509.DNSName('passthrough.internal'),
                ]),
                critical=False,
            )
            .sign(uca_key, hashes.SHA256())
        )
        (out / 'upstream-ca.crt').write_bytes(uca_cert.public_bytes(serialization.Encoding.PEM))
        (out / 'srv.crt').write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
        (out / 'srv.key').write_bytes(srv_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        for p in (
            pca_dir / 'mitmproxy-ca.pem',
            pca_dir / 'mitmproxy-ca-cert.pem',
            pca_dir / 'mitmproxy-dhparam.pem',
            out / 'project-ca.crt',
            out / 'upstream-ca.crt',
            out / 'srv.crt',
            out / 'srv.key',
        ):
            p.chmod(0o444)
        pca_dir.chmod(0o555)
        """
    )
    _run(["docker", "run", "--rm", "--network", "none", "-v", f"{out_dir}:{out_dir}", SPIKE_IMAGE, "python", "-c", script])


_CLIENT_TEST = textwrap.dedent(
    f"""
    import concurrent.futures, hashlib, json, socket, ssl, threading, time
    import h11, h2.config, h2.connection, h2.events, wsproto, wsproto.events
    from cryptography import x509

    MITM = ('{MITM_IP}', 8888)
    PCA_FILE = '/lab/project-ca.crt'
    UCA_FILE = '/lab/upstream-ca.crt'

    def connect_tunnel(host, port):
        s = socket.create_connection(MITM, timeout=5.0)
        s.sendall(f'CONNECT {{host}}:{{port}} HTTP/1.1\\r\\nHost: {{host}}:{{port}}\\r\\n\\r\\n'.encode())
        buf = b''
        while b'\\r\\n\\r\\n' not in buf:
            d = s.recv(4096)
            if not d: raise RuntimeError(f'CONNECT EOF: {{buf!r}}')
            buf += d
        status_line = buf.split(b'\\r\\n', 1)[0].decode('latin-1')
        return s, status_line, buf

    def wrap_tls(sock, server_name, cafile, alpn=()):
        ctx = ssl.create_default_context(cafile=cafile)
        if alpn: ctx.set_alpn_protocols(list(alpn))
        return ctx.wrap_socket(sock, server_hostname=server_name)

    def h1_get(sock, host, port, path):
        sock.sendall(f'GET {{path}} HTTP/1.1\\r\\nHost: {{host}}:{{port}}\\r\\nConnection: close\\r\\n\\r\\n'.encode())
        buf = b''
        while True:
            d = sock.recv(65536)
            if not d: break
            buf += d
        return buf

    results = {{}}

    # 1. Out-of-scope CONNECT must return 403 and zero upstream dial.
    s, st, _ = connect_tunnel('evil.internal', 18443)
    s.close()
    assert ' 403 ' in st, st
    results['oos_connect'] = st

    # 2. HTTPS MITM using ONLY the RSA-3072 Project CA; verify ECDSA P-256 leaf cert!
    s, st, _ = connect_tunnel('lab-target.internal', 18443)
    assert ' 200 ' in st, st
    tls_s = wrap_tls(s, 'lab-target.internal', PCA_FILE)
    der = tls_s.getpeercert(binary_form=True)
    cert = x509.load_der_x509_certificate(der)
    issuer_cn = cert.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    leaf_key_cls = type(cert.public_key()).__name__
    assert 'BreachLab Spike Project CA' in issuer_cn, issuer_cn
    assert 'ECPublicKey' in leaf_key_cls or 'EllipticCurve' in leaf_key_cls, leaf_key_cls
    resp = h1_get(tls_s, 'lab-target.internal', 18443, '/hello')
    tls_s.close()
    assert b'200 OK' in resp and b'"hello": "world"' in resp, resp[:200]
    results['https_mitm'] = {{'issuer': issuer_cn, 'leaf_key': leaf_key_cls, 'ok': True}}

    # 3. HTTP/2 client <-> mitmproxy <-> REAL Caddy HTTP/2 + :authority mismatch block.
    s, st, _ = connect_tunnel('lab-h2.internal', 18445)
    assert ' 200 ' in st, st
    tls_h2 = wrap_tls(s, 'lab-h2.internal', PCA_FILE, alpn=('h2',))
    negotiated_alpn = tls_h2.selected_alpn_protocol()
    assert negotiated_alpn == 'h2', negotiated_alpn
    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True, header_encoding='utf-8'))
    conn.initiate_connection()
    conn.send_headers(1, [(':method', 'GET'), (':scheme', 'https'), (':authority', 'lab-h2.internal:18445'), (':path', '/real-h2')], end_stream=True)
    tls_h2.sendall(conn.data_to_send())
    h2_hdrs = {{}}; h2_body = b''; h2_done = False
    while not h2_done:
        d = tls_h2.recv(65536)
        if not d: break
        for ev in conn.receive_data(d):
            if isinstance(ev, h2.events.ResponseReceived): h2_hdrs = dict(ev.headers)
            elif isinstance(ev, h2.events.DataReceived):
                h2_body += ev.data; conn.acknowledge_received_data(ev.flow_controlled_length, ev.stream_id)
            elif isinstance(ev, h2.events.StreamEnded): h2_done = True
        p = conn.data_to_send()
        if p: tls_h2.sendall(p)
    h2_json = json.loads(h2_body.decode('utf-8'))
    assert h2_hdrs.get(':status') == '200' and h2_json['proto'] == 'HTTP/2.0', (h2_hdrs, h2_json)

    # Second stream on SAME H2 connection with mismatched :authority -> MUST be 403!
    conn.send_headers(3, [(':method', 'GET'), (':scheme', 'https'), (':authority', 'evil.internal:18445'), (':path', '/real-h2')], end_stream=True)
    tls_h2.sendall(conn.data_to_send())
    bad_hdrs = {{}}; bad_done = False
    while not bad_done:
        d = tls_h2.recv(65536)
        if not d: break
        for ev in conn.receive_data(d):
            if isinstance(ev, h2.events.ResponseReceived) and ev.stream_id == 3: bad_hdrs = dict(ev.headers)
            elif isinstance(ev, h2.events.StreamEnded) and ev.stream_id == 3: bad_done = True
        p = conn.data_to_send()
        if p: tls_h2.sendall(p)
    tls_h2.close()
    assert bad_hdrs.get(':status') == '403', bad_hdrs
    results['http2_real_caddy'] = {{'client_alpn': negotiated_alpn, 'upstream_proto': h2_json['proto'], 'mismatch_status': bad_hdrs.get(':status')}}

    # 4. WebSocket wss:// echo + permessage-deflate offer stripped + forbidden frame close <= 5 s.
    s, st, _ = connect_tunnel('lab-target.internal', 18081)
    assert ' 200 ' in st, st
    tls_ws = wrap_tls(s, 'lab-target.internal', PCA_FILE)
    ws = wsproto.WSConnection(wsproto.ConnectionType.CLIENT)
    tls_ws.sendall(ws.send(wsproto.events.Request(
        host='lab-target.internal:18081',
        target='/ws',
        extra_headers=[(b'Sec-WebSocket-Extensions', b'permessage-deflate; client_max_window_bits')],
    )))
    accepted = False; got_ext = None; echoed = []
    while not accepted:
        for ev in ws.events():
            if isinstance(ev, wsproto.events.AcceptConnection):
                accepted = True
                got_ext = ev.extensions
            elif isinstance(ev, wsproto.events.RejectConnection):
                raise AssertionError(f'WS rejected: {{ev.status_code}} {{ev.headers}}')
        if not accepted: ws.receive_data(tls_ws.recv(4096))
    assert not got_ext, f'Expected stripped extensions, got {{got_ext}}'
    for txt in ('hello-1', 'hello-2'):
        tls_ws.sendall(ws.send(wsproto.events.TextMessage(data=txt)))
        while len(echoed) < (1 if txt == 'hello-1' else 2):
            ws.receive_data(tls_ws.recv(4096))
            for ev in ws.events():
                if isinstance(ev, wsproto.events.TextMessage): echoed.append(ev.data)
    assert echoed == ['hello-1', 'hello-2'], echoed
    t_kill = time.monotonic()
    tls_ws.sendall(ws.send(wsproto.events.TextMessage(data='FORBID_FRAME')))
    closed_ok = False
    tls_ws.settimeout(5.0)
    try:
        while True:
            d = tls_ws.recv(4096)
            if not d: closed_ok = True; break
            ws.receive_data(d)
            if any(isinstance(ev, wsproto.events.CloseConnection) for ev in ws.events()):
                closed_ok = True; break
    except (OSError, ssl.SSLError):
        closed_ok = True
    kill_s = time.monotonic() - t_kill
    tls_ws.close()
    assert closed_ok and kill_s <= 5.0, (closed_ok, kill_s)
    results['websocket'] = {{'echoed': echoed, 'extensions_negotiated': str(got_ext), 'kill_seconds': round(kill_s, 3)}}

    # 5. Pass-through blind TLS tunnel (must present UPSTREAM CA, NOT Project CA!).
    s, st, _ = connect_tunnel('passthrough.internal', 18446)
    assert ' 200 ' in st, st
    tls_pt = wrap_tls(s, 'passthrough.internal', UCA_FILE)
    pt_cert = x509.load_der_x509_certificate(tls_pt.getpeercert(binary_form=True))
    pt_issuer = pt_cert.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    assert 'Spike Upstream Target CA' in pt_issuer, pt_issuer
    pt_resp = h1_get(tls_pt, 'passthrough.internal', 18446, '/')
    tls_pt.close()
    assert b'200 OK' in pt_resp and b'"passthrough": true' in pt_resp, pt_resp[:200]
    results['passthrough_blind_tls'] = {{'issuer_seen_by_client': pt_issuer, 'ok': True}}

    # 6. Response streaming: FIRST-CHUNK- MUST arrive well before the 1.0 s sleep finishes!
    s, st, _ = connect_tunnel('lab-target.internal', 18443)
    tls_st = wrap_tls(s, 'lab-target.internal', PCA_FILE)
    t0 = time.monotonic()
    tls_st.sendall(b'GET /stream HTTP/1.1\\r\\nHost: lab-target.internal:18443\\r\\nConnection: close\\r\\n\\r\\n')
    first_chunk_t = None; full = b''
    while True:
        d = tls_st.recv(4096)
        if not d: break
        full += d
        if first_chunk_t is None and b'FIRST-CHUNK-' in full:
            first_chunk_t = time.monotonic() - t0
    total_stream_t = time.monotonic() - t0
    tls_st.close()
    assert first_chunk_t is not None and first_chunk_t < 0.5, (first_chunk_t, total_stream_t, full)
    assert b'SECOND-CHUNK' in full, full
    results['streaming_response'] = {{'first_chunk_s': round(first_chunk_t, 3), 'total_s': round(total_stream_t, 3)}}

    # 7. Safe chunked upload streaming + CL+TE smuggling rejected.
    s, st, _ = connect_tunnel('lab-target.internal', 18443)
    tls_up = wrap_tls(s, 'lab-target.internal', PCA_FILE)
    chunks = [b'alpha-' * 1000, b'beta-' * 2000, b'gamma-' * 1500]
    expected_sha = hashlib.sha256(b''.join(chunks)).hexdigest()
    tls_up.sendall(b'POST /upload HTTP/1.1\\r\\nHost: lab-target.internal:18443\\r\\nTransfer-Encoding: chunked\\r\\nConnection: close\\r\\n\\r\\n')
    for ch in chunks:
        tls_up.sendall(f'{{len(ch):x}}\\r\\n'.encode() + ch + b'\\r\\n')
        time.sleep(0.1)
    tls_up.sendall(b'0\\r\\n\\r\\n')
    up_resp = b''
    while True:
        d = tls_up.recv(4096)
        if not d: break
        up_resp += d
    tls_up.close()
    up_json = json.loads(up_resp.split(b'\\r\\n\\r\\n', 1)[1].decode())
    assert up_json['sha256'] == expected_sha, up_json

    # CL + TE smuggling must be rejected before reaching upstream!
    s, st, _ = connect_tunnel('lab-target.internal', 18443)
    tls_sm = wrap_tls(s, 'lab-target.internal', PCA_FILE)
    tls_sm.sendall(b'POST /upload HTTP/1.1\\r\\nHost: lab-target.internal:18443\\r\\nContent-Length: 4\\r\\nTransfer-Encoding: chunked\\r\\nConnection: close\\r\\n\\r\\n0\\r\\n\\r\\n')
    sm_resp = b''
    while True:
        d = tls_sm.recv(4096)
        if not d: break
        sm_resp += d
    tls_sm.close()
    assert sm_resp.startswith(b'HTTP/1.1 400') or sm_resp.startswith(b'HTTP/1.1 403'), sm_resp[:120]
    results['chunked_upload'] = {{'bytes': up_json['received'], 'smuggle_status': sm_resp.split(b'\\r\\n', 1)[0].decode('latin-1')}}

    # 8. Non-blocking asyncio loop: 4 concurrent /slow (1.2 s) + 1 /fast started at +0.15 s.
    def _do_get(path):
        ss, _, _ = connect_tunnel('lab-target.internal', 18443)
        tt = wrap_tls(ss, 'lab-target.internal', PCA_FILE)
        t_start = time.monotonic()
        rr = h1_get(tt, 'lab-target.internal', 18443, path)
        tt.close()
        return time.monotonic() - t_start, rr.split(b'\\r\\n', 1)[0].decode('latin-1')

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as ex:
        slow_futs = [ex.submit(_do_get, '/slow') for _ in range(4)]
        time.sleep(0.15)
        fast_dt, fast_st = _do_get('/fast')
        slow_res = [f.result() for f in slow_futs]
    assert '200' in fast_st and fast_dt < 0.4, (fast_dt, fast_st)
    assert all('200' in st_ for _, st_ in slow_res), slow_res
    results['event_loop_concurrency'] = {{'fast_during_slow_s': round(fast_dt, 3), 'slow_max_s': round(max(d for d, _ in slow_res), 3)}}

    # Fetch target server stats directly (isolated lab network).
    raw_stats = socket.create_connection(('{SRV_IP}', 18080), timeout=3.0)
    raw_stats.sendall(b'GET /stats HTTP/1.1\\r\\nHost: {SRV_IP}:18080\\r\\nConnection: close\\r\\n\\r\\n')
    st_buf = b''
    while True:
        d = raw_stats.recv(4096)
        if not d: break
        st_buf += d
    raw_stats.close()
    results['target_stats'] = json.loads(st_buf.split(b'\\r\\n\\r\\n', 1)[1].decode())

    print('SPIKE_CLIENT_OK:' + json.dumps(results))
    """
)


def main() -> None:
    _run(["docker", "rm", "-f", SRV_NAME, CADDY_NAME, MITM_NAME], check=False)
    _run(["docker", "network", "rm", NET], check=False)
    _run(["docker", "network", "create", "--internal", "--subnet", SUBNET, NET])
    try:
        td_path = Path(tempfile.mkdtemp(prefix=".tmp_p2_spike_", dir=str(ROOT)))
        try:
            td_path.chmod(0o755)
            (td_path / "srv.py").write_text(_TARGET_SCRIPT, encoding="utf-8")
            (td_path / "srv.py").chmod(0o444)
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
            (td_path / "Caddyfile").write_text(caddyfile, encoding="utf-8")
            (td_path / "Caddyfile").chmod(0o444)
            _gen_certs(td_path)

            # Start target server (HTTPS, WS, streaming, chunked upload, pass-through TLS, trap proxy).
            _run([
                "docker", "run", "-d", "--name", SRV_NAME, "--network", NET, "--ip", SRV_IP,
                "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "-v", f"{td_path}:/lab:ro",
                SPIKE_IMAGE, "python", "/lab/srv.py", "/lab",
            ])
            # Start real Caddy HTTP/2 server.
            _run([
                "docker", "run", "-d", "--name", CADDY_NAME, "--network", NET, "--ip", CADDY_IP,
                "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
                "-e", "XDG_DATA_HOME=/tmp/data", "-e", "XDG_CONFIG_HOME=/tmp/config",
                "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "-v", f"{td_path}:/lab:ro",
                CADDY_IMAGE, "caddy", "run", "--config", "/lab/Caddyfile", "--adapter", "caddyfile",
            ])
            # Start mitmproxy 12.3.2 with hard-disabled open_connection + proxy env traps.
            _run([
                "docker", "run", "-d", "--name", MITM_NAME, "--network", NET, "--ip", MITM_IP,
                "--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=32m,uid=1000,gid=1000,mode=0700",
                "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "-e", f"SPIKE_SRV_IP={SRV_IP}",
                "-e", f"SPIKE_CADDY_IP={CADDY_IP}",
                "-e", "SPIKE_CA_DIR=/lab",
                "-e", "HOME=/tmp",
                "-e", f"HTTP_PROXY=http://{SRV_IP}:18999",
                "-e", f"HTTPS_PROXY=http://{SRV_IP}:18999",
                "-e", f"ALL_PROXY=http://{SRV_IP}:18999",
                "-v", f"{ROOT / 'spikes' / 'phase2_mitmproxy' / 'spike_addon.py'}:/spike/spike_addon.py:ro",
                "-v", f"{td_path}:/lab:ro",
                SPIKE_IMAGE,
                "mitmdump",
                "--listen-host", "0.0.0.0",
                "--listen-port", "8888",
                "--set", "confdir=/lab/mitm_conf",
                "--set", "connection_strategy=lazy",
                "--set", "upstream_cert=false",
                "--set", "ssl_insecure=false",
                "--set", "ssl_verify_upstream_trusted_ca=/lab/upstream-ca.crt",
                "--set", "http2=true",
                "--set", "websocket=true",
                "--set", "anticomp=false",
                "-s", "/spike/spike_addon.py",
            ])

            # Wait for all 3 services ready.
            ready = False
            for _ in range(50):
                s_log = _run(["docker", "logs", SRV_NAME], check=False).stdout
                c_res = _run(["docker", "logs", CADDY_NAME], check=False)
                m_res = _run(["docker", "logs", MITM_NAME], check=False)
                if "TARGET_READY" in s_log and "serving initial configuration" in (c_res.stdout + c_res.stderr) and "listening at" in (m_res.stdout + m_res.stderr).lower():
                    ready = True
                    break
                time.sleep(0.2)
            if not ready:
                raise AssertionError(
                    "Spike services did not become ready:\n"
                    f"SRV: {_run(['docker', 'logs', SRV_NAME], check=False).stdout}\n"
                    f"CADDY: {_run(['docker', 'logs', CADDY_NAME], check=False).stderr}\n"
                    f"MITM: {_run(['docker', 'logs', MITM_NAME], check=False).stdout} {_run(['docker', 'logs', MITM_NAME], check=False).stderr}"
                )

            # Direct unit check inside mitmproxy container: unticketed open_connection & UDP MUST throw/block!
            dial_probe = textwrap.dedent(
                """
                import asyncio, sys
                sys.path.insert(0, '/spike')
                import spike_addon
                from mitmproxy.connection import Server
                from mitmproxy.proxy import commands
                class DummyH:
                    def __init__(self): self.ev = None
                    async def server_event(self, ev): self.ev = ev
                    async def handle_hook(self, h): pass
                async def main():
                    h = DummyH()
                    srv = Server(address=('lab-target.internal', 18443))
                    await spike_addon._egress_guarded_open_connection(h, commands.OpenConnection(srv))
                    assert srv.error == 'NATIVE_DIAL_BLOCKED', srv.error
                    srv_u = Server(address=('lab-target.internal', 443), transport_protocol='udp')
                    await spike_addon._egress_guarded_open_connection(h, commands.OpenConnection(srv_u))
                    assert srv_u.error == 'UDP_DIAL_BLOCKED', srv_u.error
                    print('DIRECT_DIAL_BLOCK_OK')
                asyncio.run(main())
                """
            )
            probe_res = _run(["docker", "exec", MITM_NAME, "python", "-c", dial_probe], check=False)
            if probe_res.returncode != 0:
                m_logs = _run(["docker", "logs", MITM_NAME], check=False)
                raise AssertionError(
                    f"dial_probe failed (rc={probe_res.returncode}):\n"
                    f"PROBE_ERR:\n{probe_res.stderr}\n"
                    f"MITM_STDOUT:\n{m_logs.stdout}\n"
                    f"MITM_STDERR:\n{m_logs.stderr}"
                )
            probe_out = probe_res.stdout
            assert "DIRECT_DIAL_BLOCK_OK" in probe_out, probe_out

            # Run end-to-end client test inside isolated spike network.
            client_res = _run([
                "docker", "run", "--rm", "--network", NET,
                "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "-v", f"{td_path}:/lab:ro",
                SPIKE_IMAGE, "python", "-c", _CLIENT_TEST,
            ], check=False)
            if client_res.returncode != 0:
                m_logs = _run(["docker", "logs", MITM_NAME], check=False)
                raise AssertionError(
                    f"client test failed (rc={client_res.returncode}):\n"
                    f"CLIENT_OUT:\n{client_res.stdout}\nCLIENT_ERR:\n{client_res.stderr}\n"
                    f"MITM_STDOUT:\n{m_logs.stdout}\nMITM_STDERR:\n{m_logs.stderr}"
                )
            client_out = client_res.stdout
            client_line = [ln for ln in client_out.splitlines() if ln.startswith("SPIKE_CLIENT_OK:")][-1]
            client_data = json.loads(client_line[len("SPIKE_CLIENT_OK:"):])

            # Read addon metrics from mitmproxy container.
            metrics_raw = _run(["docker", "exec", MITM_NAME, "cat", "/tmp/spike_metrics.json"]).stdout
            metrics = json.loads(metrics_raw)

            # Log lag events relative to first client request (no silent assertion weakening).
            print(json.dumps({"client_summary": {k: v for k, v in client_data.items() if k != "target_stats"}, "target_stats_summary": {k: (len(v) if k == "uploads" else v) for k, v in client_data["target_stats"].items()}, "mitm_metrics": metrics}, indent=2))

            # Assert target & addon invariants.
            assert client_data["target_stats"]["proxy_trap_hits"] == 0, client_data["target_stats"]
            assert client_data["target_stats"]["ws_ext_seen"] == [None], client_data["target_stats"]
            assert metrics["passthrough_private_ip_blocked"] is True, metrics
            assert metrics["passthrough_request_hits"] == 0, metrics
            assert metrics["ticketed_dials"] >= 5, metrics
            assert metrics["ticketed_passthrough_dials"] == 1, metrics
            assert metrics["authority_mismatch_blocked"] >= 1, metrics
            assert metrics["cl_te_blocked"] >= 1, metrics
            assert metrics["ws_offers_stripped"] >= 1, metrics
            assert metrics["ws_frames_blocked"] >= 1, metrics
            assert metrics["loop_lag_ms_p95"] < 10.0, metrics
            first_req_t = metrics.get("first_request_t") or 0.0
            during_traffic = [e for e in metrics["loop_lag_events_over_10ms"] if e["t"] >= first_req_t]
            print(f"LAG_EVENTS_DURING_TRAFFIC={during_traffic}")
            print("SPIKE_CORE_CHECKS_PASSED")
        finally:
            import shutil
            pca_dir = td_path / "mitm_conf"
            if pca_dir.exists():
                pca_dir.chmod(0o755)
            for p in td_path.rglob("*"):
                try:
                    p.chmod(0o755 if p.is_dir() else 0o644)
                except OSError:
                    pass
            shutil.rmtree(td_path, ignore_errors=True)
    finally:
        _run(["docker", "rm", "-f", SRV_NAME, CADDY_NAME, MITM_NAME], check=False)
        _run(["docker", "network", "rm", NET], check=False)


if __name__ == "__main__":
    main()
