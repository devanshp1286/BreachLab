"""Task 1 infrastructure, hardening, network-isolation, and auth verification tests."""

from __future__ import annotations

import json
import os
import ssl
import subprocess
import unittest
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EDGE_HTTPS_PORT = os.environ.get("EDGE_HTTPS_PORT", "443")


def _run(cmd: list[str], *, env: dict[str, str] | None = None, check: bool = True) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        cmd,
        cwd=str(ROOT),
        env=merged_env,
        capture_output=True,
        text=True,
        check=check,
    )


def _compose_json(*extra_args: str) -> dict:
    proc = _run(["docker", "compose", *extra_args, "config", "--format", "json"])
    return json.loads(proc.stdout)


class ComposeStaticSecurityTests(unittest.TestCase):
    def test_compose_configs_valid(self) -> None:
        base = _compose_json()
        lab = _compose_json("-f", "compose.yaml", "-f", "compose.lab.yaml")
        self.assertIn("backend", base["services"])
        self.assertIn("lab_juice_shop", lab["services"])
        self.assertTrue(lab["networks"]["lab_targets_net"]["internal"])

    def test_only_reverse_proxy_publishes_port_and_uses_edge_net(self) -> None:
        cfg = _compose_json()
        networks = cfg["networks"]
        for name, svc in cfg["services"].items():
            ports = svc.get("ports") or []
            if name == "reverse_proxy":
                self.assertEqual(len(ports), 1, "reverse_proxy must publish exactly 1 HTTPS port")
                self.assertEqual(ports[0].get("host_ip"), "127.0.0.1")
                self.assertEqual(int(ports[0].get("target")), 8443)
                self.assertIn("edge_net", svc["networks"])
                self.assertIn("proxy_internal_net", svc["networks"])
                self.assertNotIn("app_internal_net", svc["networks"])
                self.assertNotIn("data_net", svc["networks"])
            elif name == "mitmproxy":
                # Phase 2 Decision D1 & D2: loopback-only proxy listener on proxy_client_net; zero data_net/edge_net/proxy_internal_net.
                self.assertEqual(len(ports), 1, "mitmproxy must publish exactly 1 loopback proxy port")
                self.assertEqual(ports[0].get("host_ip"), "127.0.0.1")
                self.assertEqual(int(ports[0].get("target")), 8888)
                self.assertIn("proxy_client_net", svc["networks"])
                self.assertIn("proxy_control_net", svc["networks"])
                self.assertIn("egress_net", svc["networks"])
                self.assertNotIn("app_internal_net", svc["networks"])
                self.assertNotIn("edge_net", svc["networks"])
                self.assertNotIn("proxy_internal_net", svc["networks"])
                self.assertNotIn("data_net", svc["networks"])
                secret_targets = {s.get("source") for s in (svc.get("secrets") or [])}
                for forbidden in (
                    "kek",
                    "audit_hmac_key",
                    "session_hash_salt",
                    "pg_superuser_password",
                    "pg_migrator_password",
                    "pg_app_rw_password",
                    "pg_audit_append_password",
                    "redis_password",
                    "internal_api_tls_key",
                    "internal_mtls_ca_key",
                    "dev_tls_key",
                ):
                    self.assertNotIn(forbidden, secret_targets, f"mitmproxy must never mount {forbidden}")
            else:
                self.assertEqual(ports, [], f"Service {name} must not publish host ports")
                self.assertIn("data_net", svc["networks"]) if name in {"postgres", "backend", "internal_api", "worker", "migrator"} else None
                if name == "internal_api":
                    self.assertIn("proxy_control_net", svc["networks"])
                    self.assertIn("data_net", svc["networks"])
                    self.assertNotIn("app_internal_net", svc["networks"])
                    self.assertNotIn("proxy_internal_net", svc["networks"])
                    self.assertNotIn("edge_net", svc["networks"])
                    secret_targets = {s.get("source") for s in (svc.get("secrets") or [])}
                    self.assertIn("proxy_control_token", secret_targets)
                    self.assertIn("internal_api_tls_key", secret_targets)
                    self.assertNotIn("internal_mtls_ca_key", secret_targets)
                    self.assertNotIn("proxy_mtls_client_key", secret_targets)
                if name == "backend":
                    self.assertNotIn("proxy_control_net", svc["networks"])
                    secret_targets = {s.get("source") for s in (svc.get("secrets") or [])}
                    self.assertNotIn("proxy_control_token", secret_targets)
                    self.assertNotIn("internal_api_tls_key", secret_targets)
                for net_name in svc.get("networks", {}):
                    self.assertTrue(
                        networks[net_name].get("internal") is True,
                        f"Service {name} attaches to non-internal network {net_name}",
                    )

    def test_runtime_hardening_applied_to_all_services(self) -> None:
        cfg = _compose_json()
        for name, svc in cfg["services"].items():
            self.assertTrue(svc.get("read_only") is True, f"{name} must use read_only rootfs")
            self.assertIn("ALL", svc.get("cap_drop", []), f"{name} must cap_drop ALL")
            self.assertIn("no-new-privileges:true", svc.get("security_opt", []), f"{name} must set no-new-privileges")
            self.assertIsNotNone(svc.get("pids_limit"), f"{name} must set pids_limit")
            self.assertIsNotNone(svc.get("mem_limit"), f"{name} must set mem_limit")
            self.assertIsNotNone(svc.get("cpus"), f"{name} must set cpus")
            user = str(svc.get("user", ""))
            self.assertTrue(user and not user.startswith("0:"), f"{name} must run as non-root")
            for vol in svc.get("volumes") or []:
                self.assertNotIn("docker.sock", str(vol), f"{name} must never mount docker.sock")

    def test_image_digests_pinned_on_upstream_services(self) -> None:
        cfg = _compose_json()
        for svc_name in ("postgres", "redis"):
            image = cfg["services"][svc_name]["image"]
            self.assertIn("@sha256:", image, f"{svc_name} image must be pinned by digest")
        for dockerfile in (
            ROOT / "docker" / "caddy" / "Dockerfile",
            ROOT / "frontend" / "Dockerfile",
            ROOT / "backend" / "Dockerfile",
            ROOT / "proxy" / "Dockerfile",
        ):
            from_lines = [line for line in dockerfile.read_text(encoding="utf-8").splitlines() if line.startswith("FROM ")]
            self.assertTrue(from_lines, f"{dockerfile} missing FROM")
            for line in from_lines:
                self.assertIn("@sha256:", line, f"{dockerfile} base image must be pinned by digest")


class LiveStackTests(unittest.TestCase):
    def _tls_context(self) -> ssl.SSLContext:
        cert_path = ROOT / "secrets" / "dev_tls_cert.pem"
        ctx = ssl.create_default_context(cafile=str(cert_path))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    def test_all_services_healthy_and_unpublished_except_edge(self) -> None:
        proc = _run(["docker", "compose", "ps", "--format", "json"])
        rows = [json.loads(line) for line in proc.stdout.strip().splitlines() if line.strip()]
        self.assertEqual(len(rows), 8, f"Expected 8 running services, got {len(rows)}")
        for row in rows:
            self.assertEqual(row.get("State"), "running", row)
            self.assertEqual(row.get("Health"), "healthy", row)

        for svc in ("postgres", "redis", "backend", "internal_api", "frontend", "worker"):
            insp = _run(["docker", "inspect", f"breachlab-{svc}-1", "--format", "{{json .NetworkSettings.Ports}}"])
            ports_map = json.loads(insp.stdout.strip()) or {}
            published = {k: v for k, v in ports_map.items() if v}
            self.assertEqual(published, {}, f"{svc} must not publish any host ports, got {published}")

        edge_insp = _run(["docker", "inspect", "breachlab-reverse_proxy-1", "--format", "{{json .NetworkSettings.Ports}}"])
        edge_ports = {k: v for k, v in (json.loads(edge_insp.stdout.strip()) or {}).items() if v}
        self.assertEqual(
            edge_ports,
            {"8443/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(EDGE_HTTPS_PORT)}]},
        )

        proxy_insp = _run(["docker", "inspect", "breachlab-mitmproxy-1", "--format", "{{json .NetworkSettings.Ports}}"])
        proxy_ports = {k: v for k, v in (json.loads(proxy_insp.stdout.strip()) or {}).items() if v}
        self.assertEqual(
            proxy_ports,
            {"8888/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(os.environ.get("PROXY_PORT", "8888"))}]},
        )

    def test_internal_api_unreachable_from_caddy_frontend_and_host_and_enforces_mtls(self) -> None:
        # 1. Host port 8001 must not be reachable.
        import socket as _sock
        with self.assertRaises(OSError):
            _sock.create_connection(("127.0.0.1", int(os.environ.get("INTERNAL_API_PORT", "8001"))), timeout=1.5).close()

        # 2. Caddy must NOT route /internal/* to internal_api (returns SPA HTML 200 or 404, never internal JSON API).
        req = urllib.request.Request(
            f"https://127.0.0.1:{EDGE_HTTPS_PORT}/internal/v1/health",
            headers={"Host": "localhost"},
        )
        with urllib.request.urlopen(req, context=self._tls_context(), timeout=5) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            self.assertNotIn('"checks"', body)
            self.assertIn("text/html", (resp.headers.get("Content-Type") or "").lower())

        # 3. Caddy & frontend containers (proxy_internal_net only) must NOT reach internal-api:8001.
        for svc in ("reverse_proxy", "frontend"):
            res = _run(
                [
                    "docker",
                    "compose",
                    "exec",
                    "-T",
                    svc,
                    "sh",
                    "-c",
                    "nc -z -w 2 internal-api 8001 2>&1 || wget -q -T 2 -O /dev/null https://internal-api:8001/internal/v1/health 2>&1",
                ],
                check=False,
            )
            self.assertNotEqual(res.returncode, 0, f"{svc} must NOT be able to reach internal-api:8001")

        # 4. Public backend:8000 must NOT expose any /internal/v1/* route.
        pub_check = _run(
            [
                "docker",
                "compose",
                "exec",
                "-T",
                "backend",
                "python",
                "-c",
                (
                    "import urllib.request, urllib.error, sys\n"
                    "for path in ('/internal/v1/health', '/internal/v1/policy', '/internal/v1/auth/verify'):\n"
                    "    try:\n"
                    "        urllib.request.urlopen('http://127.0.0.1:8000' + path, timeout=3)\n"
                    "        sys.exit(1)\n"
                    "    except urllib.error.HTTPError as e:\n"
                    "        assert e.code == 404, (path, e.code)\n"
                    "print('PUBLIC_NO_INTERNAL_ROUTES')\n"
                ),
            ]
        )
        self.assertIn("PUBLIC_NO_INTERNAL_ROUTES", pub_check.stdout)

        # 5. Live mitmproxy MUST NOT reach backend:8000, postgres:5432, worker:8000, or frontend:8080;
        #    backend MUST NOT reach internal-api:8001; and internal_api:8001 rejects missing client cert & TLS 1.1 from proxy_control_net.
        iso_proxy = _run(
            [
                "docker",
                "compose",
                "exec",
                "-T",
                "mitmproxy",
                "python",
                "-c",
                (
                    "import socket\n"
                    "for h, p in (('backend', 8000), ('postgres', 5432), ('worker', 8000), ('frontend', 8080)):\n"
                    "    try:\n"
                    "        s = socket.create_connection((h, p), timeout=1.5)\n"
                    "        s.close()\n"
                    "        raise SystemExit(f'REACHED:{h}:{p}')\n"
                    "    except OSError:\n"
                    "        pass\n"
                    "print('MITMPROXY_ISOLATED_FROM_APP_AND_DATA')\n"
                ),
            ]
        )
        self.assertIn("MITMPROXY_ISOLATED_FROM_APP_AND_DATA", iso_proxy.stdout)
        iso_backend = _run(
            [
                "docker",
                "compose",
                "exec",
                "-T",
                "backend",
                "python",
                "-c",
                (
                    "import socket\n"
                    "try:\n"
                    "    s = socket.create_connection(('internal-api', 8001), timeout=1.5)\n"
                    "    s.close()\n"
                    "    raise SystemExit('BACKEND_REACHED_INTERNAL_API')\n"
                    "except OSError:\n"
                    "    print('BACKEND_ISOLATED_FROM_INTERNAL_API')\n"
                ),
            ]
        )
        self.assertIn("BACKEND_ISOLATED_FROM_INTERNAL_API", iso_backend.stdout)
        mtls_probe = _run(
            [
                "docker",
                "compose",
                "exec",
                "-T",
                "mitmproxy",
                "python",
                "-c",
                (
                    "import socket, ssl, sys\n"
                    "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n"
                    "ctx.check_hostname = False\n"
                    "ctx.verify_mode = ssl.CERT_NONE\n"
                    "ctx.minimum_version = ssl.TLSVersion.TLSv1_2\n"
                    "s = socket.create_connection(('internal-api', 8001), timeout=3)\n"
                    "ok_no_cert = False\n"
                    "try:\n"
                    "    ss = ctx.wrap_socket(s, server_hostname='internal-api')\n"
                    "    ss.sendall(b'GET /internal/v1/health HTTP/1.1\\r\\nHost: internal-api\\r\\nConnection: close\\r\\n\\r\\n')\n"
                    "    data = ss.recv(128)\n"
                    "    ok_no_cert = (data == b'')\n"
                    "    ss.close()\n"
                    "except ssl.SSLError:\n"
                    "    ok_no_cert = True\n"
                    "    s.close()\n"
                    "assert ok_no_cert, 'internal-api accepted request without client cert'\n"
                    "print('MTLS_REJECTED_NO_CLIENT_CERT')\n"
                ),
            ]
        )
        self.assertIn("MTLS_REJECTED_NO_CLIENT_CERT", mtls_probe.stdout)

        # 6. internal_api cannot reach the internet either.
        egress = _run(
            [
                "docker",
                "compose",
                "exec",
                "-T",
                "internal_api",
                "python",
                "-c",
                (
                    "import socket, sys\n"
                    "for host, port in (('1.1.1.1', 443), ('8.8.8.8', 53)):\n"
                    "    try:\n"
                    "        s = socket.create_connection((host, port), timeout=2)\n"
                    "        s.close()\n"
                    "        sys.exit(1)\n"
                    "    except OSError:\n"
                    "        pass\n"
                    "print('INTERNAL_API_NO_INTERNET')\n"
                ),
            ]
        )
        self.assertIn("INTERNAL_API_NO_INTERNET", egress.stdout)

    def test_https_health_and_security_headers(self) -> None:
        url = f"https://127.0.0.1:{EDGE_HTTPS_PORT}/api/v1/health"
        req = urllib.request.Request(url, headers={"Host": "localhost"})
        with urllib.request.urlopen(req, context=self._tls_context(), timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            body = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(body, {"status": "ok", "checks": {"database": "ok", "redis": "ok"}})
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
            self.assertIn("max-age=", resp.headers.get("Strict-Transport-Security", ""))
            self.assertIsNotNone(resp.headers.get("Content-Security-Policy"))
            self.assertIsNone(resp.headers.get("Server"))
            self.assertIsNotNone(resp.headers.get("X-Request-ID"))

        root_req = urllib.request.Request(f"https://127.0.0.1:{EDGE_HTTPS_PORT}/", headers={"Host": "localhost"})
        with urllib.request.urlopen(root_req, context=self._tls_context(), timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            html = resp.read().decode("utf-8")
            self.assertIn("BreachLab", html)

    def test_backend_cannot_reach_internet(self) -> None:
        script = (
            "import socket, sys\n"
            "failures = []\n"
            "for label, fn in [\n"
            "    ('tcp_1_1_1_1_443', lambda: socket.create_connection(('1.1.1.1', 443), timeout=2)),\n"
            "    ('tcp_8_8_8_8_53', lambda: socket.create_connection(('8.8.8.8', 53), timeout=2)),\n"
            "    ('dns_example_com', lambda: socket.getaddrinfo('example.com', 443)),\n"
            "]:\n"
            "    try:\n"
            "        res = fn()\n"
            "        if hasattr(res, 'close'): res.close()\n"
            "        failures.append(f'{label}: UNEXPECTED_SUCCESS')\n"
            "    except OSError as e:\n"
            "        print(f'{label}: BLOCKED ({type(e).__name__}: {e})')\n"
            "if failures:\n"
            "    print('; '.join(failures), file=sys.stderr)\n"
            "    sys.exit(1)\n"
        )
        proc = _run(["docker", "compose", "exec", "-T", "backend", "python", "-c", script])
        self.assertIn("tcp_1_1_1_1_443: BLOCKED", proc.stdout)
        self.assertIn("tcp_8_8_8_8_53: BLOCKED", proc.stdout)
        self.assertIn("dns_example_com: BLOCKED", proc.stdout)

    def test_postgres_rejects_wrong_auth_and_roles_least_privilege(self) -> None:
        wrong_auth = _run(
            [
                "docker",
                "compose",
                "exec",
                "-T",
                "backend",
                "python",
                "-c",
                (
                    "import psycopg, sys\n"
                    "try:\n"
                    "    psycopg.connect(host='postgres', dbname='breachlab', user='app_rw', "
                    "password='wrong-password-attempt-00000000', connect_timeout=3)\n"
                    "    sys.exit(1)\n"
                    "except psycopg.OperationalError as e:\n"
                    "    print('PG_WRONG_AUTH_REJECTED')\n"
                ),
            ]
        )
        self.assertIn("PG_WRONG_AUTH_REJECTED", wrong_auth.stdout)

        role_check = _run(
            [
                "docker",
                "compose",
                "exec",
                "-T",
                "postgres",
                "sh",
                "-c",
                (
                    "PGPASSWORD=\"$(cat /run/secrets/pg_superuser_password)\" "
                    "psql -U postgres -d breachlab -At -c "
                    "\"SELECT rolname, rolcanlogin, rolsuper, rolbypassrls FROM pg_roles "
                    "WHERE rolname IN ('migrator','app_rw','audit_append','audit_chain_owner') ORDER BY rolname;\""
                ),
            ]
        )
        expected = [
            "app_rw|t|f|f",
            "audit_append|t|f|f",
            "audit_chain_owner|f|f|t",
            "migrator|t|f|f",
        ]
        self.assertEqual(role_check.stdout.strip().splitlines(), expected)

        scram_check = _run(
            [
                "docker",
                "compose",
                "exec",
                "-T",
                "postgres",
                "sh",
                "-c",
                "PGPASSWORD=\"$(cat /run/secrets/pg_superuser_password)\" psql -U postgres -d breachlab -At -c \"SHOW password_encryption;\"",
            ]
        )
        self.assertEqual(scram_check.stdout.strip(), "scram-sha-256")

    def test_redis_rejects_unauth_wrong_auth_and_dangerous_commands(self) -> None:
        unauth = _run(
            ["docker", "compose", "exec", "-T", "redis", "redis-cli", "-h", "127.0.0.1", "PING"],
            check=False,
        )
        self.assertIn("NOAUTH", unauth.stdout + unauth.stderr)

        wrong = _run(
            [
                "docker",
                "compose",
                "exec",
                "-T",
                "redis",
                "sh",
                "-c",
                "REDISCLI_AUTH='definitely-wrong-password-12345678' redis-cli --user breachlab_app -h 127.0.0.1 PING",
            ],
            check=False,
        )
        self.assertIn("WRONGPASS", wrong.stdout + wrong.stderr)

        for cmd in ("FLUSHALL", "CONFIG GET *", "MODULE LIST"):
            res = _run(
                [
                    "docker",
                    "compose",
                    "exec",
                    "-T",
                    "redis",
                    "sh",
                    "-c",
                    f"REDISCLI_AUTH=\"$(cat /run/secrets/redis_password)\" redis-cli --user breachlab_app -h 127.0.0.1 {cmd}",
                ],
                check=False,
            )
            self.assertIn("NOPERM", res.stdout + res.stderr, f"Redis should deny {cmd}")


if __name__ == "__main__":
    unittest.main()
