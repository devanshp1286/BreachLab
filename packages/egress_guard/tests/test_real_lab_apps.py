"""Real OWASP Juice Shop and DVWA integration tests for egress_guard.

Runs strictly inside an isolated `--internal` Docker bridge network
(`breachlab_real_lab_net`, subnet `172.31.141.0/24`) with ZERO internet egress,
ZERO host-published ports, and ZERO connectivity from `breachlab-backend-1`.
"""

from __future__ import annotations

import json
import subprocess
import textwrap
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
LAB_NET = "breachlab_real_lab_net"
LAB_SUBNET = "172.31.141.0/24"
JUICE_NAME = "breachlab-real-lab-juice"
DVWA_NAME = "breachlab-real-lab-dvwa"
JUICE_IP = "172.31.141.10"
DVWA_IP = "172.31.141.20"
JUICE_IMAGE = "bkimminich/juice-shop:v17.1.1"
DVWA_IMAGE_CANDIDATES = ("vulnerables/web-dvwa:1.10", "vulnerables/web-dvwa:latest")
CLIENT_IMAGE = "breachlab-backend:phase1-task1"


def _run(
    cmd: list[str],
    *,
    check: bool = True,
    timeout: float = 120.0,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"Command failed (rc={proc.returncode}): {cmd[:10]}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def _resolve_dvwa_image() -> str:
    for tag in DVWA_IMAGE_CANDIDATES:
        probe = _run(["docker", "image", "inspect", tag], check=False)
        if probe.returncode == 0:
            return tag
    raise AssertionError(
        f"None of the DVWA lab images are available locally: {DVWA_IMAGE_CANDIDATES}"
    )


def _image_exists(tag: str) -> bool:
    return _run(["docker", "image", "inspect", tag], check=False).returncode == 0


class RealLabAppsEgressGuardTests(unittest.TestCase):
    dvwa_image: str
    dvwa_cap_mode: str = "cap_drop_all"

    @classmethod
    def setUpClass(cls) -> None:
        if not _image_exists(JUICE_IMAGE):
            raise AssertionError(f"Missing Juice Shop image locally: {JUICE_IMAGE}")
        cls.dvwa_image = _resolve_dvwa_image()

        _run(["docker", "rm", "-f", JUICE_NAME, DVWA_NAME], check=False)
        _run(["docker", "network", "rm", LAB_NET], check=False)
        _run(
            [
                "docker", "network", "create",
                "--internal",
                "--subnet", LAB_SUBNET,
                LAB_NET,
            ]
        )

        # Start real OWASP Juice Shop (runs as distroless nonroot uid 65532).
        # Upstream v17.1.1 writes data/chatbot/botDefaultTrainingData.json, ftp/legal.md,
        # and SQLite under /juice-shop/data at startup, so read-only rootfs fails with EROFS.
        # Strict isolation is preserved: internal network, zero host ports, cap-drop=ALL,
        # no-new-privileges, pids/cpu/memory limits.
        _run(
            [
                "docker", "run", "-d",
                "--name", JUICE_NAME,
                "--network", LAB_NET,
                "--ip", JUICE_IP,
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "--pids-limit=256",
                "--cpus=1.0",
                "--memory=512m",
                "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m",
                JUICE_IMAGE,
            ]
        )

        # Start real DVWA with minimal capabilities required by Apache + MariaDB setup.
        cls.dvwa_cap_mode = "minimal_caps_no_new_privs"
        cls._start_dvwa(drop_all=False)
        if not cls._wait_http(DVWA_IP, 80, "/login.php", timeout_s=60.0):
            dvwa_logs = _run(["docker", "logs", DVWA_NAME], check=False)
            raise AssertionError(
                "Real DVWA failed to start on isolated internal network.\n"
                f"LOGS:\n{dvwa_logs.stdout}\n{dvwa_logs.stderr}"
            )

        # Wait for Juice Shop's SQLite datacreator to finish (takes ~60s on Docker Desktop
        # overlayfs, longer under parallel disk load) by checking logs before HTTP probing
        # so we don't churn extra probe containers during SQLite initialization.
        cls._wait_log(JUICE_NAME, "server listening on port 3000", timeout_s=180.0)
        if not cls._wait_http(JUICE_IP, 3000, "/", timeout_s=30.0):
            j_logs = _run(["docker", "logs", JUICE_NAME], check=False)
            raise AssertionError(
                "Real Juice Shop failed to respond to HTTP on isolated internal network.\n"
                f"STDOUT:\n{j_logs.stdout}\nSTDERR:\n{j_logs.stderr}"
            )

        print(
            f"[real-lab] ready: juice={JUICE_IMAGE}@{JUICE_IP}:3000 "
            f"dvwa={cls.dvwa_image}@{DVWA_IP}:80 (dvwa_caps={cls.dvwa_cap_mode})",
            flush=True,
        )

    @classmethod
    def _start_dvwa(cls, *, drop_all: bool) -> None:
        cmd = [
            "docker", "run", "-d",
            "--name", DVWA_NAME,
            "--network", LAB_NET,
            "--ip", DVWA_IP,
            "--security-opt=no-new-privileges:true",
            "--pids-limit=256",
            "--cpus=1.0",
            "--memory=512m",
        ]
        if drop_all:
            cmd.append("--cap-drop=ALL")
        else:
            # Upstream vulnerables/web-dvwa runs Apache + MariaDB setup as root
            # and chowns/switches UIDs during startup; keep only minimal caps
            # rather than full default set.
            cmd.extend(
                [
                    "--cap-drop=ALL",
                    "--cap-add=CHOWN",
                    "--cap-add=DAC_OVERRIDE",
                    "--cap-add=FOWNER",
                    "--cap-add=SETGID",
                    "--cap-add=SETUID",
                    "--cap-add=NET_BIND_SERVICE",
                ]
            )
            cls.dvwa_cap_mode = "minimal_caps_no_new_privs"
        cmd.append(cls.dvwa_image)
        _run(cmd)

    @classmethod
    def _wait_log(cls, container: str, needle: str, *, timeout_s: float) -> None:
        deadline = time.monotonic() + timeout_s
        needle_l = needle.lower()
        while time.monotonic() < deadline:
            res = _run(["docker", "logs", container], check=False, timeout=20.0)
            combined = (res.stdout + "\n" + res.stderr).lower()
            if needle_l in combined:
                return
            state = _run(
                ["docker", "inspect", "-f", "{{.State.Running}}", container],
                check=False,
                timeout=10.0,
            ).stdout.strip()
            if state != "true":
                raise AssertionError(
                    f"{container} exited before logging {needle!r}.\n"
                    f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
                )
            time.sleep(2.0)
        res = _run(["docker", "logs", container], check=False, timeout=20.0)
        raise AssertionError(
            f"Timed out after {timeout_s:.0f}s waiting for {container} to log {needle!r}.\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )

    @classmethod
    def _wait_http(cls, ip: str, port: int, path: str, *, timeout_s: float) -> bool:
        deadline = time.monotonic() + timeout_s
        probe = (
            "import socket; "
            f"s=socket.create_connection(({ip!r}, {port}), timeout=2.0); "
            f"s.sendall(b'GET {path} HTTP/1.1\\r\\nHost: {ip}\\r\\nConnection: close\\r\\n\\r\\n'); "
            "d=s.recv(512); s.close(); "
            "assert d.startswith(b'HTTP/1.') and b' 200 ' in d, repr(d[:80])"
        )
        while time.monotonic() < deadline:
            res = _run(
                [
                    "docker", "run", "--rm", "--network", LAB_NET,
                    "--read-only", "--cap-drop=ALL",
                    CLIENT_IMAGE, "python", "-c", probe,
                ],
                check=False,
                timeout=30.0,
            )
            if res.returncode == 0:
                return True
            time.sleep(1.5)
        return False

    @classmethod
    def tearDownClass(cls) -> None:
        _run(["docker", "rm", "-f", JUICE_NAME, DVWA_NAME], check=False)
        _run(["docker", "network", "rm", LAB_NET], check=False)

    def _run_client(self, code: str) -> str:
        proc = _run(
            [
                "docker", "run", "--rm",
                "--network", LAB_NET,
                "--read-only",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "-e", "PYTHONPATH=/egress_guard/src",
                "-v", f"{ROOT / 'packages' / 'egress_guard'}:/egress_guard:ro",
                CLIENT_IMAGE, "python", "-c", code,
            ],
            timeout=60.0,
        )
        return proc.stdout

    def _preamble(self) -> str:
        return textwrap.dedent(
            f"""
            import ipaddress, json
            from datetime import datetime, timedelta, timezone
            from egress_guard import (
                AuthorizationSnapshot,
                BlockedAddressError,
                BudgetReservation,
                DnsQueryResponse,
                EgressGuardClient,
                FailClosedStateGuard,
                LabTargetEntry,
                PassthroughRule,
                ProjectPolicySnapshot,
                ScopeRule,
                ScopeViolationError,
                ValidatedDnsResolver,
                compute_scope_hash,
                evaluate_passthrough,
                validate_lab_target_entry,
            )

            JUICE_IP = '{JUICE_IP}'
            DVWA_IP = '{DVWA_IP}'
            NOW = datetime.now(timezone.utc)

            class MapState:
                def __init__(self, rules, lab_targets=(), project_id='p-lab'):
                    self.project_id = project_id
                    self.rules = tuple(rules)
                    self.lab_targets = tuple(lab_targets)
                    self.scope_hash = compute_scope_hash(self.rules, self.lab_targets)
                def is_stopped(self, project_id):
                    return False
                def get_policy_snapshot(self, project_id):
                    return ProjectPolicySnapshot(
                        project_id=project_id,
                        project_stopped=False,
                        global_stopped=False,
                        current_scope_version=1,
                        current_scope_hash=self.scope_hash,
                        scope_rules=self.rules,
                        lab_targets=self.lab_targets,
                        authorizations=(
                            AuthorizationSnapshot(
                                authorization_id='az-real-lab',
                                project_id=project_id,
                                status='active',
                                approved_scope_hash=self.scope_hash,
                                effective_scope_hash=self.scope_hash,
                                start_at=NOW - timedelta(minutes=5),
                                expires_at=NOW + timedelta(hours=1),
                                allowed_modes=frozenset({{'proxy', 'repeater_manual'}}),
                            ),
                        ),
                    )
                def reserve_budget(self, project_id, user_id, host, port, byte_count):
                    return BudgetReservation(allowed=True)

            class MapDns:
                def __init__(self, mapping):
                    self.mapping = dict(mapping)
                def query(self, name, qtype):
                    if qtype == 'AAAA':
                        return DnsQueryResponse(ttl_seconds=60)
                    vals = self.mapping.get(name, ())
                    return DnsQueryResponse(addresses=vals, ttl_seconds=60)
            """
        )

    def test_01_lab_containers_have_zero_host_ports_and_backend_cannot_reach(self) -> None:
        for cname in (JUICE_NAME, DVWA_NAME):
            ports_raw = _run(
                ["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cname]
            ).stdout.strip()
            ports = json.loads(ports_raw)
            for container_port, bindings in (ports or {}).items():
                self.assertFalse(
                    bindings,
                    f"{cname} must not publish host ports (found {container_port} -> {bindings})",
                )

        # Ensure the live BreachLab backend container cannot reach either real lab app.
        for ip, port in ((JUICE_IP, 3000), (DVWA_IP, 80)):
            with self.subTest(target=f"{ip}:{port}"):
                probe = (
                    f"import socket; s=socket.socket(); s.settimeout(1.5); "
                    f"s.connect(({ip!r}, {port}))"
                )
                res = _run(
                    ["docker", "compose", "exec", "-T", "backend", "python", "-c", probe],
                    check=False,
                    timeout=20.0,
                )
                self.assertNotEqual(
                    res.returncode,
                    0,
                    f"backend MUST NOT be able to reach isolated lab target {ip}:{port}",
                )

    def test_02_no_lab_allowlist_denies_both_juice_shop_and_dvwa(self) -> None:
        code = self._preamble() + textwrap.dedent(
            """
            rules = (
                ScopeRule('r-juice', 'include', 'juice.lab.internal', ports=(3000,)),
                ScopeRule('r-dvwa', 'include', 'dvwa.lab.internal', ports=(80,)),
            )
            dns = ValidatedDnsResolver(MapDns({
                'juice.lab.internal': (JUICE_IP,),
                'dvwa.lab.internal': (DVWA_IP,),
            }))
            client = EgressGuardClient(state_guard=FailClosedStateGuard(MapState(rules)), dns_resolver=dns)
            for url in ('http://juice.lab.internal:3000/', 'http://dvwa.lab.internal:80/login.php'):
                try:
                    client.request(project_id='p-lab', user_id='u1', method='GET', url=url)
                    raise AssertionError(f'Expected BlockedAddressError for {url}')
                except BlockedAddressError:
                    pass
            client.close()
            print('DENIED_WITHOUT_ALLOWLIST_OK')
            """
        )
        out = self._run_client(code)
        self.assertIn("DENIED_WITHOUT_ALLOWLIST_OK", out)

    def test_03_juice_shop_allowlisted_project_and_cross_app_blocked(self) -> None:
        code = self._preamble() + textwrap.dedent(
            """
            juice_entry = LabTargetEntry(
                entry_id='lt-juice',
                project_id='p-juice',
                cidr=ipaddress.ip_network(f'{JUICE_IP}/32'),
                ports=frozenset({3000}),
                label='OWASP Juice Shop',
                expires_at=NOW + timedelta(days=1),
            )
            rules = (
                ScopeRule('r-juice', 'include', 'juice.lab.internal', ports=(3000, 3001)),
                ScopeRule('r-dvwa', 'include', 'dvwa.lab.internal', ports=(80,)),
            )
            dns = ValidatedDnsResolver(MapDns({
                'juice.lab.internal': (JUICE_IP,),
                'dvwa.lab.internal': (DVWA_IP,),
            }))
            client = EgressGuardClient(
                state_guard=FailClosedStateGuard(MapState(rules, lab_targets=(juice_entry,), project_id='p-juice')),
                dns_resolver=dns,
            )

            r_home = client.request(
                project_id='p-juice', user_id='u1', method='GET',
                url='http://juice.lab.internal:3000/',
            )
            assert r_home.status_code == 200, r_home.status_code
            assert r_home.pinned_ip == JUICE_IP, r_home.pinned_ip
            assert r_home.lab_override is True, r_home.lab_override
            assert 'owasp juice shop' in r_home.body.decode('utf-8', errors='replace').lower()

            r_api = client.request(
                project_id='p-juice', user_id='u1', method='GET',
                url='http://juice.lab.internal:3000/rest/products/search?q=apple',
            )
            assert r_api.status_code == 200, r_api.status_code
            assert r_api.lab_override is True, r_api.lab_override
            payload = json.loads(r_api.body.decode('utf-8'))
            assert isinstance(payload.get('data'), list) and len(payload['data']) >= 1, payload

            # Wrong port on Juice Shop must be blocked by LabTargetEntry ports.
            try:
                client.request(
                    project_id='p-juice', user_id='u1', method='GET',
                    url='http://juice.lab.internal:3001/',
                )
                raise AssertionError('Expected BlockedAddressError for non-allowlisted port 3001')
            except BlockedAddressError:
                pass

            # DVWA must remain blocked inside the Juice Shop project.
            try:
                client.request(
                    project_id='p-juice', user_id='u1', method='GET',
                    url='http://dvwa.lab.internal:80/login.php',
                )
                raise AssertionError('Expected BlockedAddressError for DVWA from Juice Shop project')
            except BlockedAddressError:
                pass

            client.close()
            print(json.dumps({'ok': True, 'products': len(payload['data'])}))
            """
        )
        out = self._run_client(code)
        data = json.loads(out.strip().splitlines()[-1])
        self.assertTrue(data["ok"])
        self.assertGreaterEqual(data["products"], 1)

    def test_04_dvwa_allowlisted_project_and_cross_app_blocked(self) -> None:
        code = self._preamble() + textwrap.dedent(
            """
            dvwa_entry = LabTargetEntry(
                entry_id='lt-dvwa',
                project_id='p-dvwa',
                cidr=ipaddress.ip_network(f'{DVWA_IP}/32'),
                ports=frozenset({80}),
                label='DVWA',
                expires_at=NOW + timedelta(days=1),
            )
            rules = (
                ScopeRule('r-dvwa', 'include', 'dvwa.lab.internal', ports=(80, 81)),
                ScopeRule('r-juice', 'include', 'juice.lab.internal', ports=(3000,)),
            )
            dns = ValidatedDnsResolver(MapDns({
                'dvwa.lab.internal': (DVWA_IP,),
                'juice.lab.internal': (JUICE_IP,),
            }))
            client = EgressGuardClient(
                state_guard=FailClosedStateGuard(MapState(rules, lab_targets=(dvwa_entry,), project_id='p-dvwa')),
                dns_resolver=dns,
            )

            r_login = client.request(
                project_id='p-dvwa', user_id='u1', method='GET',
                url='http://dvwa.lab.internal:80/login.php',
            )
            assert r_login.status_code == 200, r_login.status_code
            assert r_login.pinned_ip == DVWA_IP, r_login.pinned_ip
            assert r_login.lab_override is True, r_login.lab_override
            body_l = r_login.body.decode('utf-8', errors='replace').lower()
            assert 'damn vulnerable web application' in body_l or 'dvwa' in body_l
            set_cookie = r_login.get_header('set-cookie') or ''
            assert 'phpsessid' in set_cookie.lower(), set_cookie

            # Wrong port on DVWA must be blocked by LabTargetEntry ports.
            try:
                client.request(
                    project_id='p-dvwa', user_id='u1', method='GET',
                    url='http://dvwa.lab.internal:81/login.php',
                )
                raise AssertionError('Expected BlockedAddressError for non-allowlisted port 81')
            except BlockedAddressError:
                pass

            # Juice Shop must remain blocked inside the DVWA project.
            try:
                client.request(
                    project_id='p-dvwa', user_id='u1', method='GET',
                    url='http://juice.lab.internal:3000/',
                )
                raise AssertionError('Expected BlockedAddressError for Juice Shop from DVWA project')
            except BlockedAddressError:
                pass

            client.close()
            print('DVWA_ALLOWLIST_OK')
            """
        )
        out = self._run_client(code)
        self.assertIn("DVWA_ALLOWLIST_OK", out)

    def test_05_metadata_never_overridable_and_passthrough_blocks_lab_private_ips(self) -> None:
        code = self._preamble() + textwrap.dedent(
            """
            # Cloud metadata NEVER range must fail LabTargetEntry validation even with expires_at.
            try:
                validate_lab_target_entry('169.254.169.254/32', [80], expires_at=NOW + timedelta(days=1), now=NOW)
                raise AssertionError('Expected BlockedAddressError for 169.254.169.254/32')
            except BlockedAddressError:
                pass

            # Pass-through MUST still refuse private lab IPs even when configured.
            dns = ValidatedDnsResolver(MapDns({
                'juice.lab.internal': (JUICE_IP,),
                'dvwa.lab.internal': (DVWA_IP,),
            }))
            for idx, (host, port) in enumerate((('juice.lab.internal', 3000), ('dvwa.lab.internal', 80)), start=1):
                state = FailClosedStateGuard(MapState((), project_id='p-lab'))
                try:
                    evaluate_passthrough(
                        host,
                        port,
                        project_id='p-lab',
                        rules=(PassthroughRule(rule_id=f'pt-{idx}', host_pattern=host, ports=(port,)),),
                        state_guard=state,
                        dns_resolver=dns,
                    )
                    raise AssertionError(f'Expected BlockedAddressError for passthrough {host}:{port}')
                except BlockedAddressError:
                    pass
            print('NEVER_AND_PASSTHROUGH_OK')
            """
        )
        out = self._run_client(code)
        self.assertIn("NEVER_AND_PASSTHROUGH_OK", out)


if __name__ == "__main__":
    unittest.main()
