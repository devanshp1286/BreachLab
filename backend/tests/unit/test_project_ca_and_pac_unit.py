"""Unit tests for Phase 2 Task 4: CA certificate properties, leaf signing, and PAC JS safety/routing."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from app.schemas.errors import AppError  # noqa: E402
from app.services.pac import render_pac_script  # noqa: E402
from app.services.project_ca import (  # noqa: E402
    CA_LEAF_VALIDITY_DAYS,
    CA_ROOT_KEY_BITS,
    CA_ROOT_VALIDITY_DAYS,
    _generate_root_ca_material,
    issue_leaf_certificate,
)


def _eval_pac(script: str, url: str) -> str:
    """Execute generated PAC script in an isolated Node vm context (no fs/net/globals)."""
    js = (
        "const vm = require('node:vm');\n"
        f"const script = {json.dumps(script)};\n"
        f"const url = {json.dumps(url)};\n"
        "const ctx = vm.createContext(Object.create(null));\n"
        "vm.runInContext(script, ctx, { timeout: 1000 });\n"
        "const res = vm.runInContext('FindProxyForURL(' + JSON.stringify(url) + ', \"ignored\")', ctx, { timeout: 1000 });\n"
        "process.stdout.write(String(res));\n"
    )
    proc = subprocess.run(["node", "-e", js], capture_output=True, text=True, check=True)
    return proc.stdout


class ProjectCaUnitTests(unittest.TestCase):
    def test_root_ca_and_leaf_certificate_properties(self) -> None:
        pid = uuid.uuid4()
        now = datetime(2026, 12, 29, 12, 0, 0, tzinfo=timezone.utc)
        cn, cert_pem, priv_pem, fp, nb, na = _generate_root_ca_material(
            project_id=pid, project_slug="acme-web", now=now
        )
        root_cert = x509.load_pem_x509_certificate(cert_pem.encode("ascii"))
        root_key = serialization.load_pem_private_key(priv_pem, password=None)

        self.assertIsInstance(root_key, rsa.RSAPrivateKey)
        self.assertEqual(root_key.key_size, CA_ROOT_KEY_BITS)
        self.assertEqual(na - nb, timedelta(days=CA_ROOT_VALIDITY_DAYS))
        self.assertEqual(len(fp), 64)
        self.assertIn("acme-web", cn)
        self.assertEqual(root_cert.subject, root_cert.issuer)
        bc = root_cert.extensions.get_extension_for_class(x509.BasicConstraints)
        self.assertTrue(bc.critical)
        self.assertTrue(bc.value.ca)
        self.assertEqual(bc.value.path_length, 0)
        ku = root_cert.extensions.get_extension_for_class(x509.KeyUsage)
        self.assertTrue(ku.critical)
        self.assertTrue(ku.value.key_cert_sign)
        self.assertTrue(ku.value.crl_sign)
        self.assertFalse(ku.value.digital_signature)

        # Leaf cert: ECDSA P-256, 90 d max, distinct keypair, CA=false, SERVER_AUTH, DNS/IP SAN.
        leaf_pem, leaf_priv_pem = issue_leaf_certificate(
            ca_cert_pem=cert_pem,
            ca_private_key_pem=priv_pem,
            hostname="app.example.com",
            now=now,
        )
        leaf_cert = x509.load_pem_x509_certificate(leaf_pem)
        leaf_key = serialization.load_pem_private_key(leaf_priv_pem, password=None)
        self.assertIsInstance(leaf_key, ec.EllipticCurvePrivateKey)
        self.assertIsInstance(leaf_key.curve, ec.SECP256R1)
        self.assertNotEqual(leaf_priv_pem, priv_pem)
        self.assertEqual(leaf_cert.issuer, root_cert.subject)
        self.assertEqual(leaf_cert.not_valid_after_utc - leaf_cert.not_valid_before_utc, timedelta(days=CA_LEAF_VALIDITY_DAYS))
        lbc = leaf_cert.extensions.get_extension_for_class(x509.BasicConstraints)
        self.assertFalse(lbc.value.ca)
        eku = leaf_cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        self.assertIn(ExtendedKeyUsageOID.SERVER_AUTH, list(eku.value))
        san = leaf_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        self.assertEqual(san.value.get_values_for_type(x509.DNSName), ["app.example.com"])

        # Leaf capped at root CA expiry when root has < 90 d left.
        near_exp = na - timedelta(days=12)
        leaf2_pem, _ = issue_leaf_certificate(
            ca_cert_pem=cert_pem,
            ca_private_key_pem=priv_pem,
            hostname="172.30.14.10",
            now=near_exp,
        )
        leaf2_cert = x509.load_pem_x509_certificate(leaf2_pem)
        self.assertEqual(leaf2_cert.not_valid_after_utc, na)
        san2 = leaf2_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        self.assertEqual([str(x) for x in san2.value.get_values_for_type(x509.IPAddress)], ["172.30.14.10"])

        # Expired CA refuses to issue leaf certs.
        with self.assertRaises(ValueError):
            issue_leaf_certificate(
                ca_cert_pem=cert_pem,
                ca_private_key_pem=priv_pem,
                hostname="app.example.com",
                now=na + timedelta(seconds=1),
            )


class PacGeneratorUnitTests(unittest.TestCase):
    def test_pac_rejects_js_injection_in_hosts_paths_and_proxy(self) -> None:
        evil_hosts = (
            'a.example");return "PROXY evil:1";//',
            "a.example';alert(1);//",
            "*.example.com\nreturn 'DIRECT';",
            "a.example\\x22",
            "a.example</script><script>alert(1)</script>",
            "evil host.example",
            "a.example;drop",
        )
        for bad in evil_hosts:
            row = SimpleNamespace(rule_type="include", scheme="https", host_pattern=bad, cidr=None, ports=[443], path_prefix="/")
            with self.assertRaises(AppError, msg=f"Expected rejection for host={bad!r}"):
                render_pac_script(proxy_host="127.0.0.1", proxy_port=8888, scope_rows=[row], passthrough_rows=[])
            pt_row = SimpleNamespace(host_pattern=bad, ports=[443])
            with self.assertRaises(AppError, msg=f"Expected rejection for passthrough={bad!r}"):
                render_pac_script(proxy_host="127.0.0.1", proxy_port=8888, scope_rows=[], passthrough_rows=[pt_row])

        # Injection in path prefix or proxy host also rejected.
        bad_path = SimpleNamespace(rule_type="include", scheme="https", host_pattern="app.example", cidr=None, ports=[443], path_prefix='/a";alert(1);//')
        with self.assertRaises(AppError):
            render_pac_script(proxy_host="127.0.0.1", proxy_port=8888, scope_rows=[bad_path], passthrough_rows=[])
        with self.assertRaises(AppError):
            render_pac_script(proxy_host='127.0.0.1";alert(1);//', proxy_port=8888, scope_rows=[], passthrough_rows=[])

    def test_pac_routing_matches_scope_excludes_passthrough_ports_and_cidrs_with_no_creds(self) -> None:
        scope_rows = [
            SimpleNamespace(rule_type="include", scheme="https", host_pattern="app.example", cidr=None, ports=[443, 8443], path_prefix="/api"),
            SimpleNamespace(rule_type="include", scheme="https", host_pattern="*.sub.example", cidr=None, ports=[443], path_prefix="/"),
            SimpleNamespace(rule_type="include", scheme="http", host_pattern="172.30.14.0/24", cidr="172.30.14.0/24", ports=[3000], path_prefix="/"),
            SimpleNamespace(rule_type="include", scheme="https", host_pattern="fc00::/112", cidr="fc00::/112", ports=[8443], path_prefix="/"),
            SimpleNamespace(rule_type="exclude", scheme="https", host_pattern="app.example", cidr=None, ports=[443], path_prefix="/api/admin"),
            SimpleNamespace(rule_type="exclude", scheme="https", host_pattern="blocked.sub.example", cidr=None, ports=[], path_prefix="/"),
        ]
        pt_rows = [
            SimpleNamespace(host_pattern="cdn.vendor.example", ports=[443]),
            SimpleNamespace(host_pattern="*.static.example", ports=[443, 8443]),
        ]
        script = render_pac_script(
            proxy_host="127.0.0.1",
            proxy_port=8888,
            scope_rows=scope_rows,
            passthrough_rows=pt_rows,
        )
        # No credentials, passwords, cookies, or DNS leakage helpers.
        low = script.lower()
        for forbidden in ("password", "authorization", "proxy-authorization", "cookie", "session", "token", "csrf", "dnsresolve", "myipaddress"):
            self.assertNotIn(forbidden, low)
        self.assertNotIn("@", script.split("function blParseUrl")[0])

        cases = [
            # In-scope include (matching port vs wrong port vs wrong scheme).
            ("https://app.example/", "PROXY 127.0.0.1:8888"),  # CONNECT root reaches proxy
            ("https://app.example:443/api/items", "PROXY 127.0.0.1:8888"),
            ("https://app.example:8443/api/items", "PROXY 127.0.0.1:8888"),
            ("https://app.example:9443/api/items", "DIRECT"),
            ("http://app.example/api/items", "DIRECT"),
            # Exclude narrow subpath vs sibling vs host-wide exclude (empty ports = all ports).
            ("https://app.example/api/admin", "DIRECT"),
            ("https://app.example/api/admin/users", "DIRECT"),
            ("https://app.example/api/administrator", "PROXY 127.0.0.1:8888"),
            ("https://a.sub.example/", "PROXY 127.0.0.1:8888"),
            ("https://sub.example/", "DIRECT"),
            ("https://blocked.sub.example/", "DIRECT"),
            ("https://blocked.sub.example:8443/", "DIRECT"),
            # IPv4 & IPv6 CIDR + exact ports.
            ("http://172.30.14.10:3000/rest/products", "PROXY 127.0.0.1:8888"),
            ("http://172.30.14.10:80/login", "DIRECT"),
            ("http://172.30.15.10:3000/", "DIRECT"),
            ("https://[fc00::42]:8443/x", "PROXY 127.0.0.1:8888"),
            ("https://[fc00::42]:443/x", "DIRECT"),
            # Pass-through routes matching host+port through proxy; wrong port goes DIRECT.
            ("https://cdn.vendor.example/app.js", "PROXY 127.0.0.1:8888"),
            ("https://cdn.vendor.example:8443/app.js", "DIRECT"),
            ("https://img.static.example:8443/logo.png", "PROXY 127.0.0.1:8888"),
            ("https://img.static.example:9000/logo.png", "DIRECT"),
            # Unscoped hosts & non-HTTP/WS schemes & userinfo URLs go DIRECT.
            ("https://evil.example/", "DIRECT"),
            ("ftp://app.example/file", "DIRECT"),
            ("https://app.example@evil.example/", "DIRECT"),
        ]
        # Skip node call inside docker --network none container if node is absent.
        import shutil

        if shutil.which("node") is None:
            self.assertIn("FindProxyForURL", script)
            return
        for url, expected in cases:
            with self.subTest(url=url):
                self.assertEqual(_eval_pac(script, url), expected)


if __name__ == "__main__":
    unittest.main()
