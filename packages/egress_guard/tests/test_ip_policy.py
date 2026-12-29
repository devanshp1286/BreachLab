"""Table-driven and fuzz tests for egress_guard.ip_policy."""

from __future__ import annotations

import ipaddress
import random
import unittest
from datetime import datetime, timedelta, timezone

from egress_guard import (
    BlockedAddressError,
    LabTargetEntry,
    PlatformAddressConfig,
    evaluate_hostname_blocklist,
    evaluate_ip,
    validate_lab_target_entry,
)


class IpPolicyTests(unittest.TestCase):
    def test_public_ips_allowed(self) -> None:
        for ip_str, port in (
            ("93.184.216.34", 443),
            ("1.1.1.1", 443),
            ("2606:2800:220:1:248:1893:25c8:1946", 443),
        ):
            with self.subTest(ip=ip_str):
                res = evaluate_ip(ip_str, port, project_id="p1")
                self.assertTrue(res.allowed)
                self.assertFalse(res.lab_override)

    def test_blocked_ipv4_ipv6_and_embedded_addresses(self) -> None:
        cases = [
            # Loopback
            ("127.0.0.1", 3000),
            ("::1", 3000),
            ("::ffff:127.0.0.1", 3000),
            ("::ffff:7f00:1", 3000),
            ("::127.0.0.1", 3000),
            ("2002:7f00:0001::", 3000),
            # Metadata / orchestrator
            ("169.254.169.254", 80),
            ("169.254.170.2", 80),
            ("169.254.169.253", 80),
            ("169.254.169.123", 80),
            ("fd00:ec2::254", 80),
            ("100.100.100.200", 80),
            ("168.63.129.16", 80),
            ("192.0.0.192", 80),
            # IPv6-embedded metadata
            ("::ffff:169.254.169.254", 80),
            ("0:0:0:0:0:ffff:169.254.169.254", 80),
            ("64:ff9b::169.254.169.254", 80),
            ("64:ff9b::127.0.0.1", 80),
            ("64:ff9b:1::1", 80),
            ("2002:a9fe:a9fe::", 80),
            ("2001:0000:4136:e378:8000:63bf:3fff:fdd2", 80),
            # Unspecified, link-local, CGNAT, private, ULA, special, multicast, broadcast, platform
            ("0.0.0.0", 80),
            ("::", 80),
            ("169.254.1.1", 80),
            ("fe80::1", 80),
            ("fe80::1%eth0", 80),
            ("100.64.0.1", 80),
            ("10.0.0.1", 80),
            ("172.16.0.1", 80),
            ("192.168.1.1", 80),
            ("fc00::1", 80),
            ("::ffff:10.0.0.1", 80),
            ("192.0.2.1", 80),
            ("198.51.100.1", 80),
            ("203.0.113.1", 80),
            ("2001:db8::1", 80),
            ("224.0.0.1", 80),
            ("240.0.0.1", 80),
            ("255.255.255.255", 80),
            ("ff02::1", 80),
            ("172.30.10.5", 8000),
            ("172.30.12.2", 5432),
            ("::ffff:172.30.12.2", 5432),
            # Obfuscated passed directly
            ("127.1", 80),
            ("0177.0.0.1", 80),
            ("0x7f000001", 80),
            ("2130706433", 80),
        ]
        for raw_ip, port in cases:
            with self.subTest(ip=raw_ip, port=port):
                with self.assertRaises(BlockedAddressError):
                    evaluate_ip(raw_ip, port, project_id="p1")

    def test_metadata_and_platform_hostnames_blocked(self) -> None:
        cfg = PlatformAddressConfig(self_hosts=frozenset({"localhost", "breachlab.local"}))
        for host in (
            "metadata.google.internal",
            "metadata.google.internal.",
            "metadata.goog",
            "metadata",
            "instance-data",
            "metadata.azure.com",
            "kubernetes.default.svc.cluster.local",
            "host.docker.internal",
            "gateway.docker.internal",
            "localhost",
            "breachlab.local",
        ):
            with self.subTest(host=host):
                with self.assertRaises(BlockedAddressError):
                    evaluate_hostname_blocklist(host, platform_config=cfg)

    def test_lab_target_allowlist_and_never_rejections(self) -> None:
        now = datetime.now(timezone.utc)
        exp = now + timedelta(days=30)

        # NEVER ranges & partial overlaps hard-rejected.
        for bad_cidr, ports in (
            ("169.254.169.254/32", [80]),
            ("169.254.0.0/24", [80]),
            ("100.100.100.200/32", [80]),
            ("100.64.0.0/24", [80]),
            ("fe80::/112", [80]),
            ("fd00:ec2::254/128", [80]),
            ("172.30.10.0/24", [8000]),
            ("172.30.12.5/32", [5432]),
            ("127.0.0.1/32", [5432]),  # reserved loopback port
            ("10.0.0.0/8", [3000]),  # broader than /24
            ("0.0.0.0/0", [80]),
            ("fc00::/64", [3000]),  # broader than /112
            ("::ffff:169.254.169.254/128", [80]),
            ("64:ff9b::169.254.169.254/128", [80]),
            ("192.168.10.10/32", []),
            ("192.168.10.10/32", list(range(1, 18))),
        ):
            with self.subTest(cidr=bad_cidr, ports=ports):
                with self.assertRaises(BlockedAddressError):
                    validate_lab_target_entry(bad_cidr, ports, expires_at=exp, now=now)

        # Expiry bounds (> 90 d or past rejected).
        with self.assertRaises(BlockedAddressError):
            validate_lab_target_entry("172.31.99.10/32", [3000], expires_at=now - timedelta(seconds=1), now=now)
        with self.assertRaises(BlockedAddressError):
            validate_lab_target_entry("172.31.99.10/32", [3000], expires_at=now + timedelta(days=91), now=now)

        # Valid Juice Shop lab target entry allows ONLY that project, IP, and port with lab_override=True.
        net, pset = validate_lab_target_entry("172.31.99.10/32", [3000], expires_at=exp, now=now)
        entry = LabTargetEntry(
            entry_id="lt-1",
            project_id="proj-a",
            cidr=net,
            ports=pset,
            label="Local Juice Shop",
            expires_at=exp,
        )
        ok = evaluate_ip("172.31.99.10", 3000, project_id="proj-a", lab_targets=[entry], now=now)
        self.assertTrue(ok.allowed and ok.lab_override and ok.reason_code == "LAB_OVERRIDE")

        # Wrong port, wrong project, or expired entry -> denied!
        with self.assertRaises(BlockedAddressError):
            evaluate_ip("172.31.99.10", 3001, project_id="proj-a", lab_targets=[entry], now=now)
        with self.assertRaises(BlockedAddressError):
            evaluate_ip("172.31.99.10", 3000, project_id="proj-b", lab_targets=[entry], now=now)
        with self.assertRaises(BlockedAddressError):
            evaluate_ip("172.31.99.10", 3000, project_id="proj-a", lab_targets=[entry], now=exp)

    def test_fuzz_random_ips_fail_closed_and_never_allow_metadata(self) -> None:
        rng = random.Random(20261229)
        for _ in range(300):
            ip_val = ipaddress.IPv4Address(rng.randint(0, 0xFFFFFFFF))
            try:
                res = evaluate_ip(str(ip_val), 80, project_id="p1")
            except BlockedAddressError:
                continue
            self.assertTrue(res.allowed)
            self.assertFalse(ip_val.is_private)
            self.assertFalse(ip_val.is_loopback)
            self.assertFalse(ip_val.is_link_local)
            self.assertFalse(ip_val.is_multicast)
            self.assertFalse(ip_val.is_reserved)
            self.assertFalse(ip_val.is_unspecified)


if __name__ == "__main__":
    unittest.main()
