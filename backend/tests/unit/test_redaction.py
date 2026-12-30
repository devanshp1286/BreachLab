"""Unit tests for the shared Phase 2 credential redaction engine (SPEC.md §7.2)."""

from __future__ import annotations

import base64
import gzip
import json
import sys
import time
import unittest
import uuid
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.services import audit_scrubber, redaction  # noqa: E402
from app.services.redaction import (  # noqa: E402
    MAX_COLLECTION_ITEMS,
    MAX_REDACTION_BODY_BYTES,
    MAX_WS_MESSAGE_BYTES,
    derive_project_redaction_salt,
    redact_body,
    redact_headers,
    redact_http_exchange,
    redact_query_string,
    redact_url,
    redact_ws_message,
)

_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
_AWS = "AKIAIOSFODNN7EXAMPLE"
_PAT = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
_PEM = (
    "-----" + "BEGIN PRIVATE KEY" + "-----\n"
    "MIIEvgIBADANBgkqhkiG9w0BAQ==\n"
    "-----" + "END PRIVATE KEY" + "-----"
)


class RedactionRegistryReuseTests(unittest.TestCase):
    def test_audit_scrubber_reuses_core_registry(self) -> None:
        self.assertIs(audit_scrubber._SENSITIVE_EXACT_KEYS, redaction.SENSITIVE_EXACT_KEYS)
        self.assertIs(audit_scrubber._SENSITIVE_SUBSTRINGS, redaction.SENSITIVE_KEY_SUBSTRINGS)
        self.assertIs(audit_scrubber._VALUE_PATTERNS, redaction.VALUE_PATTERNS)
        self.assertIs(audit_scrubber._normalize_key, redaction.normalize_key)
        self.assertIs(audit_scrubber._is_sensitive_key, redaction.is_sensitive_key)
        self.assertIs(audit_scrubber._placeholder, redaction.format_redacted_placeholder)

    def test_project_salted_hmac8_deterministic_and_isolated_per_project(self) -> None:
        master = b"m" * 32
        p1 = uuid.uuid4()
        p2 = uuid.uuid4()
        s1 = derive_project_redaction_salt(master, p1)
        s2 = derive_project_redaction_salt(master, p2)

        r1a = redact_headers([("Authorization", "Bearer tok-same-9999")], salt=s1)[0][0][1]
        r1b = redact_headers([("Authorization", "Bearer tok-same-9999")], salt=s1)[0][0][1]
        r2 = redact_headers([("Authorization", "Bearer tok-same-9999")], salt=s2)[0][0][1]

        self.assertTrue(r1a.startswith("[REDACTED:header:"))
        self.assertEqual(len(r1a.rsplit(":", 1)[1].rstrip("]")), 8)
        self.assertEqual(r1a, r1b)
        self.assertNotEqual(r1a, r2)


class HeaderAndQueryRedactionTests(unittest.TestCase):
    def test_default_and_custom_headers_plus_secrets_in_benign_headers(self) -> None:
        salt = derive_project_redaction_salt(b"k" * 32, uuid.uuid4())
        headers = [
            ("Authorization", "Bearer topsecret-bearer-token-123"),
            ("proxy-authorization", "Basic dXNlcjpzZWNyZXQ="),
            ("Cookie", "sid=cookie-secret-val; theme=dark"),
            ("Set-Cookie", "sessionid=set-cookie-secret; HttpOnly; Secure"),
            ("X-API-Key", "api-key-val-1"),
            ("X-Auth-Token", "auth-tok-val-2"),
            ("X-CSRF-Token", "csrf-val-3"),
            ("X-XSRF-Token", "xsrf-val-4"),
            ("X-Access-Token", "access-val-5"),
            ("Private-Token", "priv-val-6"),
            ("X-Corp-Custom-Auth", "corp-custom-secret-7"),
            ("X-Safe-Debug", f"saw {_JWT} and {_AWS}"),
            ("Referer", "https://alice:hunter2@target.example/login?access_token=ref-tok-8&page=2"),
            ("Accept", "application/json"),
        ]
        red, count = redact_headers(
            headers,
            salt=salt,
            custom_redacted_headers=["x-corp-custom-auth"],
        )
        self.assertGreaterEqual(count, 13)
        joined = "\n".join(f"{k}: {v}" for k, v in red)
        for secret in (
            "topsecret-bearer-token-123",
            "dXNlcjpzZWNyZXQ=",
            "cookie-secret-val",
            "set-cookie-secret",
            "api-key-val-1",
            "auth-tok-val-2",
            "csrf-val-3",
            "xsrf-val-4",
            "access-val-5",
            "priv-val-6",
            "corp-custom-secret-7",
            _JWT,
            _AWS,
            "hunter2",
            "ref-tok-8",
        ):
            self.assertNotIn(secret, joined)
        self.assertIn("Accept: application/json", joined)
        self.assertIn("page=2", joined)

    def test_query_redaction_encodings_nesting_and_malformed(self) -> None:
        salt = derive_project_redaction_salt(b"k" * 32, uuid.uuid4())
        # Single/double percent-encoded key, bracket/dot nested key, unicode NFKC key, + and double-encoded value.
        raw_q = (
            "page=3&pass%77ord=enc-pw-1&user%5Bsecret%5D=nest-sec-2&auth.api_key=dot-key-3"
            "&pass%2577ord=dbl-pw-4&%ef%bd%90%ef%bd%81%ef%bd%93%ef%bd%93%ef%bd%97%ef%bd%8f%ef%bd%92%ef%bd%84=fw-pw-5"
            "&note=Bearer+plus-secret-token-6&tok=%2565%2579%254a"
            f"&x={_AWS.replace('A', '%41', 1)}&x-corp-tok=corp-q-7"
        )
        red_q, safe, count = redact_query_string(raw_q, salt=salt, custom_redacted_headers=["X-Corp-Tok"])
        self.assertTrue(safe)
        self.assertGreaterEqual(count, 8)
        self.assertIn("page=3", red_q)
        for secret in (
            "enc-pw-1",
            "nest-sec-2",
            "dot-key-3",
            "dbl-pw-4",
            "fw-pw-5",
            "plus-secret-token-6",
            "corp-q-7",
            "IOSFODNN7EXAMPLE",
        ):
            self.assertNotIn(secret, red_q)

        # Malformed percent encoding or invalid UTF-8 fails closed.
        for bad_q in ("a=%ZZ&password=rawsecret", "a=%ff%fe&token=rawtok"):
            rq, qsafe, _ = redact_query_string(bad_q, salt=salt)
            self.assertFalse(qsafe)
            self.assertNotIn("rawsecret", rq)
            self.assertNotIn("rawtok", rq)

        # Full URL userinfo redaction + unsafe query excluded from exchange search_text.
        ex = redact_http_exchange(
            raw_url="https://bob:urlpass9@app.example/path?a=%ZZ&password=leakme",
            headers=[("Content-Type", "text/plain")],
            raw_body=b"ok-body",
            salt=salt,
        )
        self.assertFalse(ex.query_safe_to_index)
        self.assertNotIn("urlpass9", ex.url_redacted)
        self.assertNotIn("leakme", ex.url_redacted)
        self.assertNotIn("leakme", ex.search_text_redacted)
        self.assertIn("ok-body", ex.search_text_redacted)

        # Excessive query fields fail closed.
        too_many = "&".join(f"k{i}=v{i}" for i in range(MAX_COLLECTION_ITEMS + 5))
        _, many_safe, _ = redact_query_string(too_many, salt=salt)
        self.assertFalse(many_safe)

        # Benign URL with double-encoded JWT inside value.
        from urllib.parse import quote

        dbl_jwt = quote(quote(_JWT, safe=""), safe="")
        ru, usafe, _ = redact_url(f"https://app.example/cb?next={dbl_jwt}&ok=1", salt=salt)
        self.assertTrue(usafe)
        self.assertNotIn("dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U", ru)
        self.assertIn("ok=1", ru)


class BodyRedactionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.salt = derive_project_redaction_salt(b"z" * 32, uuid.uuid4())

    def test_json_nested_unicode_duplicate_kv_stringified_base64_hex_and_errors(self) -> None:
        nested_json_str = json.dumps({"inner": {"accessToken": "nested-access-tok-99"}})
        nested_form_str = "user=alice&client_secret=nested-form-sec-88"
        b64_json = base64.b64encode(b'{"password":"b64-hidden-pw-77"}').decode("ascii")
        hex_secret = b"Bearer hex-hidden-tok-66".hex()
        raw = (
            '{"ok":"visible-marker","empty":{},"arr":[],'
            '"password":"dup-one","password":"dup-two",'
            '"pass\\u0077ord":"uni-key-pw",'
            '"apiKey":"camel-api-key",'
            '"note":"\\u0041KIAIOSFODNN7EXAMPLE",'
            '"kv":{"name":"X-Corp-Key","value":"kv-secret-55"},'
            f'"payload":{json.dumps(nested_json_str)},'
            f'"form_blob":{json.dumps(nested_form_str)},'
            f'"b64":"{b64_json}",'
            f'"hex":"{hex_secret}"'
            "}"
        ).encode("utf-8")
        res = redact_body(
            raw,
            content_type="application/json; charset=utf-8",
            salt=self.salt,
            custom_redacted_headers=["X-Corp-Key"],
        )
        self.assertTrue(res.safe_to_index)
        self.assertEqual(res.parse_status, "parsed")
        out = res.redacted_text or ""
        parsed = json.loads(out)
        self.assertEqual(parsed["empty"], {})
        self.assertEqual(parsed["arr"], [])
        self.assertEqual(parsed["ok"], "visible-marker")
        for secret in (
            "dup-one",
            "dup-two",
            "uni-key-pw",
            "camel-api-key",
            _AWS,
            "kv-secret-55",
            "nested-access-tok-99",
            "nested-form-sec-88",
            b64_json,
            hex_secret,
        ):
            self.assertNotIn(secret, out)

        # Malformed JSON, NaN, depth > 32, and huge array fail closed (no preview/index).
        deep = b'{"a":' * 35 + b"1" + b"}" * 35
        big_arr = json.dumps(list(range(MAX_COLLECTION_ITEMS + 10))).encode("utf-8")
        for bad_json, expected_status in (
            (b'{"password":"secret-unclosed', "malformed"),
            (b'{"x": NaN, "password":"s"}', "malformed"),
            (deep, "malformed"),
            (big_arr, "oversized"),
        ):
            bres = redact_body(bad_json, content_type="application/json", salt=self.salt)
            self.assertFalse(bres.safe_to_index)
            self.assertEqual(bres.parse_status, expected_status)
            self.assertIsNone(bres.redacted_text)
            self.assertIsNone(bres.preview_redacted)
            self.assertEqual(bres.search_text_redacted, "")

    def test_form_urlencoded_and_malformed(self) -> None:
        raw = b"user=alice&password=form-pw-1&password=form-pw-2&user%5Bapi_key%5D=form-key-3&name=token&value=form-kv-4&msg=ok"
        res = redact_body(raw, content_type="application/x-www-form-urlencoded", salt=self.salt)
        self.assertTrue(res.safe_to_index)
        out = res.redacted_text or ""
        self.assertIn("user=alice", out)
        self.assertIn("msg=ok", out)
        for s in ("form-pw-1", "form-pw-2", "form-key-3", "form-kv-4"):
            self.assertNotIn(s, out)

        bad = redact_body(b"user=alice&bad=%ZZ&password=leak-me", content_type="application/x-www-form-urlencoded", salt=self.salt)
        self.assertFalse(bad.safe_to_index)
        self.assertIsNone(bad.preview_redacted)
        self.assertEqual(bad.search_text_redacted, "")

    def test_multipart_nested_binary_compressed_and_malformed(self) -> None:
        b = "----BLTestBoundary"
        raw = (
            f"--{b}\r\n"
            'Content-Disposition: form-data; name="pass%77ord"\r\n\r\n'
            "mp-pw-secret-1\r\n"
            f"--{b}\r\n"
            'Content-Disposition: form-data; name="meta"\r\n'
            "Content-Type: application/json\r\n\r\n"
            '{"apiKey":"mp-json-key-2","ok":"keep-me"}\r\n'
            f"--{b}\r\n"
            f'Content-Disposition: form-data; name="upload"; filename="{_AWS}.png"\r\n'
            "Content-Type: image/png\r\n\r\n"
            "\x89PNG\r\nBINARYSECRET\x00XYZ\r\n"
            f"--{b}\r\n"
            'Content-Disposition: form-data; name="xmlpart"\r\n'
            "Content-Type: application/xml\r\n\r\n"
            "<root><token>mp-xml-tok-3</token></root>\r\n"
            f"--{b}--\r\n"
        ).encode("latin-1")
        res = redact_body(raw, content_type=f'multipart/form-data; boundary="{b}"', salt=self.salt)
        self.assertTrue(res.safe_to_index, res.reason_code)
        out = res.redacted_text or ""
        self.assertIn("keep-me", out)
        self.assertIn("[BINARY_PART:image/png:", out)
        for s in ("mp-pw-secret-1", "mp-json-key-2", _AWS, "BINARYSECRET", "mp-xml-tok-3"):
            self.assertNotIn(s, out)

        # Malformed multipart cases: missing boundary, missing closing, duplicate boundary, compressed part.
        comp_part = (
            f"--{b}\r\n"
            'Content-Disposition: form-data; name="gz"\r\n'
            "Content-Encoding: gzip\r\n\r\n"
            "fake\r\n"
            f"--{b}--\r\n"
        ).encode("utf-8")
        for bad_body, ct, exp in (
            (raw, "multipart/form-data", "malformed"),
            (raw[: raw.rfind(b"--")], f"multipart/form-data; boundary={b}", "malformed"),
            (raw, f"multipart/form-data; boundary={b}; boundary=other", "malformed"),
            (comp_part, f"multipart/form-data; boundary={b}", "compressed"),
        ):
            r = redact_body(bad_body, content_type=ct, salt=self.salt)
            self.assertFalse(r.safe_to_index)
            self.assertEqual(r.parse_status, exp)
            self.assertIsNone(r.preview_redacted)
            self.assertEqual(r.search_text_redacted, "")

    def test_xml_redaction_split_secrets_and_entity_attacks_blocked(self) -> None:
        xml_ok = (
            '<?xml version="1.0" encoding="utf-8"?>'
            "<root>"
            "<wsse:Password>xml-ns-pw-1</wsse:Password>"
            '<user apiKey="xml-attr-key-2" note="&#x41;KIAIOSFODNN7EXAMPLE">safe-user</user>'
            '<param name="X-Corp-Token">xml-param-tok-3</param>'
            "<kv><name>secret</name><value>xml-sib-sec-4</value></kv>"
            "<cdata>AK<![CDATA[IAIOSF]]>ODNN7EXAMPLE</cdata>"
            "<commented>Be<!--split-->arer xml-comment-split-5</commented>"
            "<!-- password=xml-hidden-comment-6 -->"
            f"<pem>{_PEM}</pem>"
            "</root>"
        ).encode("utf-8")
        res = redact_body(
            xml_ok,
            content_type="application/xml",
            salt=self.salt,
            custom_redacted_headers=["X-Corp-Token"],
        )
        self.assertTrue(res.safe_to_index, res.reason_code)
        out = res.redacted_text or ""
        self.assertIn("safe-user", out)
        for s in (
            "xml-ns-pw-1",
            "xml-attr-key-2",
            _AWS,
            "xml-param-tok-3",
            "xml-sib-sec-4",
            "xml-comment-split-5",
            "xml-hidden-comment-6",
            "MIIEvgIBADANBgkqhkiG9w0BAQ==",
        ):
            self.assertNotIn(s, out)

        # XXE, parameter entity, billion laughs, stylesheet PI, UTF-16 BOM, malformed XML, deep nesting.
        attacks = [
            (
                b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
                "xml_blocked",
            ),
            (
                b'<!DOCTYPE r [<!ENTITY % pe SYSTEM "http://169.254.169.254/latest/meta-data/"> %pe;]><r/>',
                "xml_blocked",
            ),
            (
                b'<!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]><lolz>&lol2;</lolz>',
                "xml_blocked",
            ),
            (
                b'<?xml-stylesheet type="text/xsl" href="http://evil.example/x.xsl"?><root><password>s</password></root>',
                "xml_blocked",
            ),
            (
                "<?xml version='1.0'?><root><password>u16</password></root>".encode("utf-16"),
                "xml_blocked",
            ),
            (b"<root><password>broken", "malformed"),
            (b"<a>" * 35 + b"x" + b"</a>" * 35, "malformed"),
        ]
        for payload, exp in attacks:
            r = redact_body(payload, content_type="application/xml", salt=self.salt)
            self.assertFalse(r.safe_to_index, f"Expected block for {payload[:40]!r}")
            self.assertEqual(r.parse_status, exp)
            self.assertIsNone(r.redacted_text)
            self.assertIsNone(r.preview_redacted)
            self.assertEqual(r.search_text_redacted, "")

    def test_compressed_binary_truncated_oversized_html_and_ws(self) -> None:
        gz = gzip.compress(b'{"password":"gz-secret-value"}')
        zl = zlib.compress(b'{"password":"zl-secret-value"}')
        for raw, ct, ce, exp in (
            (b'{"password":"h"}', "application/json", "gzip", "compressed"),
            (b'{"password":"h"}', "application/json", "br", "compressed"),
            (b'{"password":"h"}', "application/json", "deflate", "compressed"),
            (gz, "application/json", None, "compressed"),  # lying Content-Type
            (zl, "text/plain", None, "compressed"),
            (b"PK\x03\x04secret", "application/json", None, "compressed"),
            (b"\x89PNG\r\nsecret", "image/png", None, "binary"),
            (b"abc\x00def", "text/plain", None, "binary"),
            (b"\xff\xfe\x80", "text/plain", None, "binary"),
            (b"a" * (MAX_REDACTION_BODY_BYTES + 1), "text/plain", None, "oversized"),
        ):
            r = redact_body(raw, content_type=ct, content_encoding=ce, salt=self.salt)
            self.assertFalse(r.safe_to_index)
            self.assertEqual(r.parse_status, exp)
            self.assertIsNone(r.redacted_text)
            self.assertIsNone(r.preview_redacted)
            self.assertEqual(r.search_text_redacted, "")

        # Truncated body must not be previewed or indexed.
        tr = redact_body(b'{"ok":true,"password":"half', content_type="application/json", truncated=True, salt=self.salt)
        self.assertFalse(tr.safe_to_index)
        self.assertEqual(tr.parse_status, "truncated")
        self.assertIsNone(tr.preview_redacted)
        self.assertEqual(tr.search_text_redacted, "")

        # HTML password inputs (both attribute orders) & comment-split Bearer.
        html_raw = (
            b'<!DOCTYPE html><html><body>'
            b'<input type="password" name="pw" value="html-pw-1">'
            b'<input value="html-pw-2" type="password">'
            b'<!-- password=html-comment-3 -->'
            b'<span>Be<!--x-->arer html-bearer-4</span>'
            b'</body></html>'
        )
        hres = redact_body(html_raw, content_type="text/html", salt=self.salt)
        self.assertTrue(hres.safe_to_index)
        hout = hres.redacted_text or ""
        for s in ("html-pw-1", "html-pw-2", "html-comment-3", "html-bearer-4"):
            self.assertNotIn(s, hout)

        # HTML with <!ENTITY declaration is blocked.
        hblk = redact_body(b'<!DOCTYPE html [<!ENTITY a "b">]><html>&a;</html>', content_type="text/html", salt=self.salt)
        self.assertFalse(hblk.safe_to_index)
        self.assertEqual(hblk.parse_status, "xml_blocked")

        # WebSocket message redaction.
        ws_ok = redact_ws_message(
            json.dumps({"event": "chat", "token": "ws-tok-1", "text": f"hi {_PAT}"}).encode("utf-8"),
            opcode="text",
            salt=self.salt,
        )
        self.assertTrue(ws_ok.safe_to_index)
        self.assertNotIn("ws-tok-1", ws_ok.redacted_text or "")
        self.assertNotIn(_PAT, ws_ok.redacted_text or "")
        self.assertIn("chat", ws_ok.redacted_text or "")

        for raw_ws, opcode, comp, exp in (
            (b"\x01\x02\x03", "binary", False, "binary"),
            (b"hello", "text", True, "compressed"),
            (b"x" * (MAX_WS_MESSAGE_BYTES + 1), "text", False, "oversized"),
            (b'{"broken":"ws-secret', "text", False, "malformed"),
        ):
            wr = redact_ws_message(raw_ws, opcode=opcode, compressed=comp, salt=self.salt)
            self.assertFalse(wr.safe_to_index)
            self.assertEqual(wr.parse_status, exp)
            self.assertIsNone(wr.preview_redacted)
            self.assertEqual(wr.search_text_redacted, "")

    def test_plain_text_2mb_linear_time_sanity(self) -> None:
        buf = b"GET /api/v1/items/123 status=200 ok=true\n" * 52_000  # ~2.0 MB
        t0 = time.monotonic()
        res = redact_body(buf, content_type="text/plain", salt=self.salt)
        elapsed = time.monotonic() - t0
        self.assertTrue(res.safe_to_index)
        self.assertLess(elapsed, 2.0, f"2 MB plain-text scan too slow: {elapsed:.3f}s")


if __name__ == "__main__":
    unittest.main()
