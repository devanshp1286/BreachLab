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
            else:
                self.assertEqual(ports, [], f"Service {name} must not publish host ports")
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
        self.assertEqual(len(rows), 6, f"Expected 6 running services, got {len(rows)}")
        for row in rows:
            self.assertEqual(row.get("State"), "running", row)
            self.assertEqual(row.get("Health"), "healthy", row)

        for svc in ("postgres", "redis", "backend", "frontend", "worker"):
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
