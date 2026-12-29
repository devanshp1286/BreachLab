"""Table-driven and deterministic fuzz tests for egress_guard.canonicalize."""

from __future__ import annotations

import random
import unittest

from egress_guard import (
    EgressGuardError,
    HeaderIntegrityError,
    InvalidUrlError,
    canonicalize_url,
    validate_request_headers,
)


class CanonicalizeTableTests(unittest.TestCase):
    def test_valid_urls_canonicalized(self) -> None:
        cases = [
            ("https://allowed.example.com/", "https", "allowed.example.com", 443, "/", False),
            ("HTTPS://ALLOWED.EXAMPLE.COM", "https", "allowed.example.com", 443, "/", False),
            ("https://allowed.example.com./api/v1/users?a=1&b=2", "https", "allowed.example.com", 443, "/api/v1/users", True),
            ("http://example.com:8080/hello%20world", "http", "example.com", 8080, "/hello%20world", False),
            ("ws://api.example.com/socket", "ws", "api.example.com", 80, "/socket", False),
            ("wss://api.example.com:8443/.well-known/security.txt", "wss", "api.example.com", 8443, "/.well-known/security.txt", False),
            ("https://93.184.216.34/test/", "https", "93.184.216.34", 443, "/test/", False),
            ("https://[2606:2800:220:1:248:1893:25c8:1946]/", "https", "2606:2800:220:1:248:1893:25c8:1946", 443, "/", False),
            ("https://example.com/path#frag", "https", "example.com", 443, "/path", False),
        ]
        for raw, scheme, host, port, path, had_dot in cases:
            with self.subTest(raw=raw):
                u = canonicalize_url(raw)
                self.assertEqual(u.scheme, scheme)
                self.assertEqual(u.host, host)
                self.assertEqual(u.port, port)
                self.assertEqual(u.path, path)
                self.assertEqual(u.had_trailing_dot, had_dot)

    def test_userinfo_tricks_denied(self) -> None:
        cases = [
            "https://allowed.example.com@evil.example/",
            "https://allowed.example.com:443@169.254.169.254/",
            "https://allowed.example.com%40evil.example/",
            "https://allowed.example.com%2540evil.example/",
            "ws://allowed.example.com@127.0.0.1/",
            "wss://user:pass@allowed.example.com/",
            "https://user@allowed.example.com/api",
            "https://allowed.example.com\uff20evil.example/",
            "https://@allowed.example.com/",
            "https://allowed.example.com@@evil.example/",
        ]
        for raw in cases:
            with self.subTest(raw=raw):
                with self.assertRaises(InvalidUrlError):
                    canonicalize_url(raw)

    def test_encoded_and_obfuscated_ips_denied(self) -> None:
        cases = [
            "http://127.1/",
            "http://127.0.1/",
            "http://2130706433/",
            "http://0177.0.0.1/",
            "http://0177.0000.0000.0001/",
            "http://0x7f000001/",
            "http://0x7f.0.0.1/",
            "http://0x7f.0x0.0x0.0x1/",
            "http://0xa9fea9fe/",
            "http://169.254.43518/",
            "http://2852039166/",
            "http://0/",
            "http://0x0/",
            "http://00/",
            "http://127.000.000.001/",
            "http://1.2.3.4.5/",
            "http://127.0.0.999/",
            "http://127.0.0.1./",
            "http://foo.1234/",
            "http://foo.0x7f/",
            "http://::1/",
            "http://[fe80::1%eth0]/",
            "http://[fe80::1%25eth0]/",
        ]
        for raw in cases:
            with self.subTest(raw=raw):
                with self.assertRaises(InvalidUrlError):
                    canonicalize_url(raw)

    def test_trailing_dots_and_malformed_hosts_denied(self) -> None:
        cases = [
            "https://allowed.example.com../",
            "https://allowed.example.com.../",
            "https://.allowed.example.com/",
            "https://allowed..example.com/",
            "https://-allowed.example.com/",
            "https://allowed-.example.com/",
            "https://allow_ed.example.com/",
            "https:///",
            "https://:443/",
            "https://allowed.example.com:/",
            "https://allowed.example.com:0/",
            "https://allowed.example.com:65536/",
            "https://allowed.example.com:0443/",
            "https://allowed.example.com:80:443/",
            "https:////allowed.example.com/",
        ]
        for raw in cases:
            with self.subTest(raw=raw):
                with self.assertRaises(InvalidUrlError):
                    canonicalize_url(raw)

    def test_unicode_lookalike_hosts_denied(self) -> None:
        cases = [
            "https://\u0430llowed.example.com/",  # Cyrillic 'а'
            "https://\u03b1llowed.example.com/",  # Greek 'α'
            "https://\uff41llowed.example.com/",  # Fullwidth 'ａ'
            "https://allowed.example\u3002com/",  # Ideographic full stop '。'
            "https://allowed.example\uff0ecom/",  # Fullwidth dot '．'
            "https://allowed\u200b.example.com/",  # Zero-width space
            "https://allowed\u202e.example.com/",  # Bidi override
            "https://\u212a.example.com/",  # Kelvin sign
            "https://xn--pple-43d.com/",  # Punycode Cyrillic/Latin mix
            "https://xn--80ak6aa92e.com/",  # Punycode pure Cyrillic lookalike
            "https://xn--invalid_label.com/",  # Malformed punycode
            "https://allowed.example.com\uff0fadmin",  # Fullwidth slash
        ]
        for raw in cases:
            with self.subTest(raw=raw):
                with self.assertRaises(InvalidUrlError):
                    canonicalize_url(raw)

    def test_encoded_path_traversal_and_schemes_denied(self) -> None:
        cases = [
            "https://allowed.example.com/../secret",
            "https://allowed.example.com/api/../../admin",
            "https://allowed.example.com/api/./secret",
            "https://allowed.example.com/api/..",
            "https://allowed.example.com/api/.",
            "https://allowed.example.com/api/%2e%2e/admin",
            "https://allowed.example.com/api/%2E%2E/admin",
            "https://allowed.example.com/api/.%2e/admin",
            "https://allowed.example.com/api/%2e./admin",
            "https://allowed.example.com/api/%252e%252e/admin",
            "https://allowed.example.com/api/%2f../admin",
            "https://allowed.example.com/api/..%2fadmin",
            "https://allowed.example.com/api/..%5cadmin",
            "https://allowed.example.com/api/..;/admin",
            "https://allowed.example.com/api/.;/admin",
            "https://allowed.example.com/api//admin",
            "https://allowed.example.com/api/%00/admin",
            "https://allowed.example.com/api/%0d%0aSet-Cookie:a=b",
            "https://allowed.example.com/api/%ZZ/bad",
            "https://allowed.example.com/api/%2",
            "https://allowed.example.com/api/\\admin",
            "https://allowed.example.com\\evil.example/",
            "https://allowed.example.com/?a=%00",
            "https://allowed.example.com/?a=%0d%0a",
            "https://allowed.example.com/?a=%252e",
            "https://allowed.example.com/api\r\nX-Injected: 1",
            "file:///etc/passwd",
            "gopher://127.0.0.1:6379/_INFO",
            "ftp://example.com/a",
            "dict://127.0.0.1:6379/info",
            "data:text/html,<script>alert(1)</script>",
            "javascript:alert(1)",
            "ldap://127.0.0.1/",
            "//evil.example.com/path",
            "https:evil.example.com/path",
            " https://allowed.example.com/",
            "https://allowed.example.com/ ",
        ]
        for raw in cases:
            with self.subTest(raw=raw):
                with self.assertRaises(InvalidUrlError):
                    canonicalize_url(raw)

    def test_header_and_authority_integrity(self) -> None:
        url = canonicalize_url("https://allowed.example.com/api")
        validate_request_headers(
            url,
            [("Host", "allowed.example.com"), ("Content-Length", "10")],
            h2_authority="allowed.example.com:443",
            tls_sni="allowed.example.com",
            connect_host_port=("allowed.example.com", 443),
        )
        bad_cases = [
            ([("Host", "allowed.example.com"), ("Host", "evil.example")], None, None, None),
            ([("Host", "evil.example")], None, None, None),
            ([("Host", "allowed.example.com:8443")], None, None, None),
            ([("Host", "allowed.example.com")], "evil.example:443", None, None),
            ([("Host", "allowed.example.com")], None, "evil.example", None),
            ([("Host", "allowed.example.com")], None, None, ("evil.example", 443)),
            ([("Host", "allowed.example.com")], None, None, ("allowed.example.com", 8443)),
            ([("Content-Length", "5"), ("Transfer-Encoding", "chunked")], None, None, None),
            ([("Content-Length", "5"), ("Content-Length", "6")], None, None, None),
            ([("Content-Length", "abc")], None, None, None),
            ([("X-Test", "ok\r\nInjected: 1")], None, None, None),
        ]
        for headers, h2_auth, sni, conn_hp in bad_cases:
            with self.subTest(headers=headers, h2_auth=h2_auth, sni=sni, conn_hp=conn_hp):
                with self.assertRaises(HeaderIntegrityError):
                    validate_request_headers(url, headers, h2_authority=h2_auth, tls_sni=sni, connect_host_port=conn_hp)


class CanonicalizeFuzzTests(unittest.TestCase):
    def test_deterministic_fuzz_malicious_mutations_never_bypass(self) -> None:
        rng = random.Random(20261228)
        tokens = [
            "@", "%40", "%2540", "\\", "%5c", "%2f", "%2e", "%252e", "..", "../",
            "..;/", "//", "\r", "\n", "\x00", "\t", "\u0430", "\u03b1", "\uff20",
            "\uff0e", "\u3002", "\u200b", "\u202e", "0x7f", "0177", "2130706433",
            "%ZZ", "%2", ":99999", ":0", "..", "allowed.example.com", "evil.example",
        ]
        for _ in range(600):
            scheme = rng.choice(["http", "https", "ws", "wss", "ftp", "gopher", "file"])
            picked = [rng.choice(tokens) for _ in range(rng.randint(1, 5))]
            raw = f"{scheme}://{''.join(picked)}"
            try:
                u = canonicalize_url(raw)
            except EgressGuardError:
                continue
            # Any URL that DOES pass MUST satisfy every strict invariant!
            self.assertIn(u.scheme, {"http", "https", "ws", "wss"})
            self.assertTrue(u.host.isascii())
            self.assertNotIn("@", u.host)
            self.assertNotIn("\\", u.host)
            self.assertNotIn("%", u.host)
            self.assertFalse(u.host.endswith("."))
            self.assertNotIn("..", u.host)
            self.assertTrue(1 <= u.port <= 65535)
            self.assertTrue(u.path.startswith("/"))
            self.assertNotIn("\\", u.path)
            self.assertNotIn("//", u.path)
            for seg in u.path.split("/"):
                self.assertNotIn(seg, {".", ".."})
            self.assertNotIn("%2e", u.path.lower())
            self.assertNotIn("%2f", u.path.lower())
            self.assertNotIn("%5c", u.path.lower())
            self.assertNotIn("%25", u.path.lower())


if __name__ == "__main__":
    unittest.main()
