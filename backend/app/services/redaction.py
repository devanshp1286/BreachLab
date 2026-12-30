"""Shared fail-closed credential redaction engine for traffic and audit logs (SPEC.md §7.2).

Single source of truth for sensitive header names, key names, value detectors,
and deterministic project-salted HMAC-8 placeholders. Reused by `audit_scrubber.py`
and Phase 2 proxy history / intercept / export pipelines.

Fail-closed contract: if a body is compressed, binary, truncated, oversized,
malformed, deeply nested, or triggers XML DTD/entity protections, the engine
returns `safe_to_index=False`, `redacted_text=None`, `preview_redacted=None`,
and `search_text_redacted=""` so unparseable data is never previewed or indexed.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import html
import json
import re
import unicodedata
import uuid
from dataclasses import dataclass
from typing import Any, Mapping, Sequence
from urllib.parse import parse_qsl, quote, unquote, unquote_plus, urlsplit, urlunsplit
from xml.parsers import expat
from xml.sax.saxutils import escape as xml_escape
from xml.sax.saxutils import quoteattr as xml_quoteattr

MAX_REDACTION_BODY_BYTES = 10 * 1024 * 1024  # 10 MB (SPEC.md §10.7)
MAX_WS_MESSAGE_BYTES = 1 * 1024 * 1024  # 1 MB (SPEC.md §10.7)
MAX_PREVIEW_CHARS = 4096
MAX_SEARCH_TEXT_CHARS = 262_144
MAX_NESTING_DEPTH = 32  # SPEC.md §10.15
MAX_COLLECTION_ITEMS = 2000
MAX_JSON_NODES = 10_000
MAX_MULTIPART_PARTS = 100
MAX_MULTIPART_DEPTH = 4
MAX_XML_ELEMENTS = 5000
MAX_DECODE_PASSES = 3
MAX_NESTED_STRING_DEPTH = 6
MAX_BASE64_CANDIDATES = 32
MAX_BASE64_CANDIDATE_LEN = 8192
MAX_HEX_CANDIDATES = 32
MAX_HEX_CANDIDATE_LEN = 4096

SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-access-token",
        "private-token",
        "x-amz-security-token",
        "x-amz-signature",
    }
)

_COOKIE_HEADER_NAMES = frozenset({"cookie", "set-cookie"})
_URL_HEADER_NAMES = frozenset({"location", "referer", "content-location"})

# Normalized keys (lowercased, camelCase split, hyphens/spaces -> underscores).
SENSITIVE_EXACT_KEYS = frozenset(
    {
        "authorization",
        "proxy_authorization",
        "cookie",
        "set_cookie",
        "x_api_key",
        "x_auth_token",
        "x_csrf_token",
        "x_xsrf_token",
        "x_access_token",
        "x_amz_security_token",
        "x_amz_signature",
        "private_token",
        "password",
        "passwd",
        "pass",
        "password_hash",
        "secret",
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "csrf_token",
        "xsrf_token",
        "api_key",
        "apikey",
        "client_secret",
        "session",
        "sessionid",
        "session_id",
        "sid",
        "jwt",
        "bearer",
        "otp",
        "totp",
        "code",
        "otp_code",
        "totp_code",
        "mfa_code",
        "auth_code",
        "verification_code",
        "recovery_code",
        "recovery_codes",
        "credit_card",
        "card_number",
        "cvv",
        "cvc",
        "ssn",
        "private_key",
        "totp_secret",
        "totp_seed",
        "encrypted_totp_secret",
        "kek",
        "dek",
        "wrapped_dek",
        "proxy_credential",
        "hmac_key",
        "audit_hmac_key",
        "session_hash_salt",
        "pg_password",
        "redis_password",
    }
)

SENSITIVE_KEY_SUBSTRINGS = (
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "private_key",
    "access_token",
    "refresh_token",
    "id_token",
    "csrf_token",
    "xsrf_token",
    "auth_token",
    "recovery_code",
    "totp",
    "credit_card",
    "card_number",
    "bearer",
    "client_secret",
    "session_id",
    "sessionid",
    "private_token",
)

# Value-level detectors paired with optional fast lowercase substring guards to avoid unnecessary regex scans.
VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)"
        ),
    ),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b")),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("aws4_sig", re.compile(r"(?i)\bAWS4-HMAC-SHA256\b[^\r\n]{0,512}")),
    ("pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("pat", re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b")),
    ("pat", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("pat", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("pat", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("auth_header", re.compile(r"(?i)\b(Bearer|Basic|Digest)\s+[A-Za-z0-9._~+/=-]{8,}")),
    ("otpauth", re.compile(r"(?i)\botpauth://[^\s\"'<>]+")),
    ("url_userinfo", re.compile(r"(?i)(https?|wss?)://[^/\s:@]+:[^/\s@]+@")),
)

_FAST_GUARD_SUBSTRINGS: dict[str, tuple[str, ...]] = {
    "private_key": ("private key",),
    "jwt": ("eyj",),
    "aws_key": ("akia", "asia"),
    "aws4_sig": ("aws4-hmac-sha256",),
    "pat": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "glpat-", "xox", "sk-", "aiza"),
    "auth_header": ("bearer", "basic", "digest"),
    "otpauth": ("otpauth://",),
    "url_userinfo": ("://",),
}

_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_KEY_SEGMENTS_RE = re.compile(r"[\[\]\.\:\/]+")
_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_HEX_ESCAPE_RE = re.compile(r"\\x([0-9a-fA-F]{2})")
_BAD_PERCENT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/_-])")
_HEX_TOKEN_RE = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{2}){12,}(?![0-9a-fA-F])")
_XML_DANGEROUS_DECL_RE = re.compile(r"<!\s*(?:doctype|entity)\b", re.IGNORECASE)
_XML_ENTITY_ONLY_RE = re.compile(r"<!\s*entity\b", re.IGNORECASE)
_HTML_INPUT_TAG_RE = re.compile(r"(?is)<input\b[^>]*>")
_HTML_ATTR_RE = re.compile(r"""(?is)([a-zA-Z_:][a-zA-Z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""")
_PLAIN_KV_SECRET_RE = re.compile(
    r"""(?i)\b([A-Za-z0-9_.\[\]-]{2,64})\s*([:=])\s*("([^"\r\n]{1,512})"|'([^'\r\n]{1,512})'|([^\s&;,)\]}"']{1,512}))"""
)
_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_WS_NAME_ATTR_KEYS = frozenset({"name", "key", "param", "header", "field"})
_WS_VALUE_ATTR_KEYS = frozenset({"value", "val", "content", "secret", "data"})
_KV_NAME_KEYS = frozenset({"name", "key", "header", "param", "field"})
_KV_VALUE_KEYS = frozenset({"value", "val", "secret", "data", "content"})
_JSON_PRIMITIVE_SENTINELS = (float("inf"), float("-inf"))
_BOUNDARY_RE = re.compile(r"^[0-9A-Za-z'()+_,\-./:=? ]{1,70}\Z")

_COMPRESSED_ENCODINGS = frozenset({"gzip", "x-gzip", "deflate", "br", "zstd", "compress", "x-compress"})
_COMPRESSED_MIME_TYPES = frozenset(
    {
        "application/gzip",
        "application/x-gzip",
        "application/zip",
        "application/x-zip-compressed",
        "application/x-bzip2",
        "application/x-xz",
        "application/zstd",
        "application/x-7z-compressed",
        "application/x-compress",
        "application/x-tar",
        "application/x-rar-compressed",
    }
)
_BINARY_MIME_PREFIXES = ("image/", "audio/", "video/", "font/")
_BINARY_MIME_TYPES = frozenset(
    {
        "application/octet-stream",
        "application/pdf",
        "application/protobuf",
        "application/x-protobuf",
        "application/grpc",
        "application/wasm",
        "application/msgpack",
        "application/cbor",
    }
)
_COMPRESSED_MAGIC_PREFIXES = (
    b"\x1f\x8b",  # gzip
    b"\x78\x01",  # zlib
    b"\x78\x9c",  # zlib
    b"\x78\xda",  # zlib
    b"\x28\xb5\x2f\xfd",  # zstd
    b"PK\x03\x04",  # zip
    b"PK\x05\x06",  # empty zip
    b"BZh",  # bzip2
    b"\xfd7zXZ\x00",  # xz
)
_UTF16_32_BOMS = (
    b"\xff\xfe\x00\x00",
    b"\x00\x00\xfe\xff",
    b"\xff\xfe",
    b"\xfe\xff",
)


class _ParseFailure(Exception):
    def __init__(self, parse_status: str, reason_code: str) -> None:
        super().__init__(reason_code)
        self.parse_status = parse_status
        self.reason_code = reason_code


@dataclass(frozen=True, slots=True)
class RedactionResult:
    safe_to_index: bool
    parse_status: str
    redacted_text: str | None
    preview_redacted: str | None
    search_text_redacted: str
    redacted_count: int
    reason_code: str | None = None


@dataclass(frozen=True, slots=True)
class ExchangeRedactionResult:
    url_redacted: str
    headers_redacted: list[tuple[str, str]]
    body: RedactionResult
    search_text_redacted: str
    query_safe_to_index: bool
    redacted_count: int


def derive_project_redaction_salt(master_secret: bytes, project_id: uuid.UUID) -> bytes:
    """Derive a domain-separated per-project HMAC salt for deterministic `[REDACTED:<type>:<hmac8>]` tags."""
    if not master_secret:
        raise ValueError("master_secret must not be empty")
    return hmac.new(master_secret, f"bl-redact-v1|{project_id}".encode("utf-8"), hashlib.sha256).digest()


def format_redacted_placeholder(kind: str, raw_value: str, salt: bytes | None) -> str:
    """Format `[REDACTED:<kind>:<hmac8>]` (or `[REDACTED:<kind>]` when no salt is supplied)."""
    if salt:
        digest = hmac.new(salt, raw_value.encode("utf-8", errors="replace"), hashlib.sha256).hexdigest()[:8]
        return f"[REDACTED:{kind}:{digest}]"
    return f"[REDACTED:{kind}]"


def _normalize_header_name(name: str) -> str:
    return name.strip().lower()


def _build_custom_key_set(custom_headers: Sequence[str] | None) -> frozenset[str]:
    if not custom_headers:
        return frozenset()
    out: set[str] = set()
    for raw in custom_headers:
        if not isinstance(raw, str):
            continue
        cleaned = raw.strip().lower()
        if not cleaned:
            continue
        out.add(cleaned)
        out.add(normalize_key(cleaned))
    return frozenset(out)


def _decode_percent_layers(text: str, *, plus_as_space: bool = False, max_passes: int = MAX_DECODE_PASSES) -> str:
    cur = text
    for _ in range(max_passes):
        nxt = unquote_plus(cur) if plus_as_space else unquote(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _decode_escapes_for_check(text: str) -> str:
    cur = _decode_percent_layers(text, plus_as_space=True)
    for _ in range(2):
        nxt = html.unescape(cur)
        if nxt == cur:
            break
        cur = nxt
    if "\\u" in cur:
        def _repl_u(m: re.Match[str]) -> str:
            cp = int(m.group(1), 16)
            if 0xD800 <= cp <= 0xDFFF:
                return m.group(0)
            return chr(cp)

        cur = _UNICODE_ESCAPE_RE.sub(_repl_u, cur)
    if "\\x" in cur:
        cur = _HEX_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 16)), cur)
    return unicodedata.normalize("NFKC", cur)


def normalize_key(key: str) -> str:
    """Normalize a key name across Unicode NFKC, camelCase, hyphens, and spaces."""
    norm = unicodedata.normalize("NFKC", key.strip())
    norm = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", norm)
    return re.sub(r"[-\s]+", "_", norm.lower())


def _is_single_key_sensitive(key: str, custom_keys: frozenset[str] = frozenset()) -> bool:
    raw_low = unicodedata.normalize("NFKC", key.strip()).lower()
    if raw_low in custom_keys or raw_low in SENSITIVE_HEADER_NAMES:
        return True
    norm = normalize_key(key)
    if norm in SENSITIVE_EXACT_KEYS or norm in custom_keys:
        return True
    if any(fragment in norm for fragment in SENSITIVE_KEY_SUBSTRINGS):
        return True
    return False


def is_sensitive_key(key: str, custom_keys: frozenset[str] = frozenset()) -> bool:
    """Check raw, percent-decoded, NFKC-normalized, and bracket/dot-segmented key names."""
    if _is_single_key_sensitive(key, custom_keys):
        return True
    decoded = _decode_escapes_for_check(key)
    if decoded != key and _is_single_key_sensitive(decoded, custom_keys):
        return True
    for seg in _KEY_SEGMENTS_RE.split(decoded):
        if seg and _is_single_key_sensitive(seg, custom_keys):
            return True
    return False


def _is_sensitive_header(name: str, custom_keys: frozenset[str]) -> bool:
    low = _normalize_header_name(name)
    if low in SENSITIVE_HEADER_NAMES or low in custom_keys:
        return True
    return normalize_key(low) in custom_keys


def scrub_string_patterns(value: str, salt: bytes | None) -> tuple[str, int]:
    """Apply linear-time value pattern detectors with fast substring guards."""
    result = value
    lower = value.lower()
    count = 0
    for kind, pattern in VALUE_PATTERNS:
        guards = _FAST_GUARD_SUBSTRINGS.get(kind)
        if guards and not any(g in lower for g in guards):
            continue
        matched_in_pattern = 0

        def _replace(m: re.Match[str], _kind: str = kind) -> str:
            nonlocal matched_in_pattern
            matched_in_pattern += 1
            if _kind == "auth_header":
                return f"{m.group(1)} {format_redacted_placeholder(_kind, m.group(0), salt)}"
            if _kind == "url_userinfo":
                return f"{m.group(1)}://{format_redacted_placeholder(_kind, m.group(0), salt)}@"
            return format_redacted_placeholder(_kind, m.group(0), salt)

        new_result = pattern.sub(_replace, result)
        if matched_in_pattern:
            result = new_result
            lower = result.lower()
            count += matched_in_pattern
    return result, count


def _first_pattern_kind(value: str) -> str | None:
    lower = value.lower()
    for kind, pattern in VALUE_PATTERNS:
        guards = _FAST_GUARD_SUBSTRINGS.get(kind)
        if guards and not any(g in lower for g in guards):
            continue
        if pattern.search(value):
            return kind
    return None


def _is_printable_utf8(raw: bytes) -> str | None:
    if not raw or b"\x00" in raw:
        return None
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None
    bad = sum(1 for ch in text if ord(ch) < 0x20 and ch not in ("\r", "\n", "\t"))
    if bad > 0:
        return None
    return text


def _contains_sensitive_structured_secret(
    text: str,
    custom_keys: frozenset[str],
    *,
    depth: int,
) -> bool:
    if depth >= MAX_NESTED_STRING_DEPTH:
        return False
    stripped = text.strip()
    if not stripped:
        return False
    if _first_pattern_kind(stripped) is not None:
        return True
    if _XML_DANGEROUS_DECL_RE.search(stripped):
        return True
    if stripped[0] in ("{", "["):
        try:
            parsed = json.loads(stripped, object_pairs_hook=_EmptyJsonObjectHook(), parse_constant=_reject_json_constant)
        except Exception:
            return False
        return _json_contains_sensitive(parsed, custom_keys, depth=depth + 1)
    if "=" in stripped and ("&" in stripped or re.match(r"^[A-Za-z0-9_.\-\[\]%]{1,64}=", stripped)):
        if _BAD_PERCENT_RE.search(stripped) is None:
            try:
                pairs = parse_qsl(stripped, keep_blank_values=True, max_num_fields=128)
            except Exception:
                pairs = []
            for k, v in pairs:
                if is_sensitive_key(k, custom_keys):
                    return True
                if _first_pattern_kind(_decode_escapes_for_check(v)) is not None:
                    return True
    if stripped[0] == "<" and ">" in stripped:
        try:
            res = _redact_xml_str(stripped, salt=None, custom_keys=custom_keys, max_bytes=len(stripped.encode("utf-8")) + 64)
        except _ParseFailure:
            return False
        return res.redacted_count > 0
    return False


def _json_contains_sensitive(obj: Any, custom_keys: frozenset[str], *, depth: int) -> bool:
    if depth >= MAX_NESTED_STRING_DEPTH:
        return False
    if isinstance(obj, list):
        if obj and all(isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], str) for item in obj):
            for k, v in obj:
                if is_sensitive_key(k, custom_keys):
                    return True
                if _json_contains_sensitive(v, custom_keys, depth=depth + 1):
                    return True
            return False
        return any(_json_contains_sensitive(item, custom_keys, depth=depth + 1) for item in obj[:200])
    if isinstance(obj, str):
        return _first_pattern_kind(_decode_escapes_for_check(obj)) is not None
    return False


def _scrub_encoded_tokens(value: str, salt: bytes | None, custom_keys: frozenset[str], *, depth: int) -> tuple[str, int]:
    """Catch secrets split/hidden via URL-encoding, HTML entities, unicode escapes, NFKC, Base64, or hex."""
    result, count = scrub_string_patterns(value, salt)

    decoded = _decode_escapes_for_check(result)
    if decoded != result:
        kind = _first_pattern_kind(decoded)
        if kind is not None:
            return format_redacted_placeholder(kind, value, salt), count + 1
        if depth < MAX_NESTED_STRING_DEPTH and _contains_sensitive_structured_secret(decoded, custom_keys, depth=depth + 1):
            return format_redacted_placeholder("encoded_secret", value, salt), count + 1

    # Inspect embedded Base64 / Base64URL tokens (bounded count & length).
    b64_repls: list[tuple[str, str]] = []
    for idx, m in enumerate(_BASE64_TOKEN_RE.finditer(result)):
        if idx >= MAX_BASE64_CANDIDATES:
            break
        tok = m.group(0)
        if len(tok) > MAX_BASE64_CANDIDATE_LEN or tok.startswith("[REDACTED:"):
            continue
        padded = tok.replace("-", "+").replace("_", "/")
        rem = len(padded) % 4
        if rem == 1:
            continue
        if rem:
            padded += "=" * (4 - rem)
        try:
            raw_dec = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            continue
        dec_text = _is_printable_utf8(raw_dec)
        if dec_text is None:
            continue
        if _contains_sensitive_structured_secret(dec_text, custom_keys, depth=depth + 1):
            b64_repls.append((tok, format_redacted_placeholder("encoded_secret", tok, salt)))
    for tok, repl in b64_repls:
        result = result.replace(tok, repl)
        count += 1

    # Inspect embedded hex tokens only when decoded bytes are printable UTF-8 holding a secret.
    hex_repls: list[tuple[str, str]] = []
    for idx, m in enumerate(_HEX_TOKEN_RE.finditer(result)):
        if idx >= MAX_HEX_CANDIDATES:
            break
        tok = m.group(0)
        if len(tok) > MAX_HEX_CANDIDATE_LEN:
            continue
        try:
            raw_dec = bytes.fromhex(tok)
        except ValueError:
            continue
        dec_text = _is_printable_utf8(raw_dec)
        if dec_text is None:
            continue
        if _contains_sensitive_structured_secret(dec_text, custom_keys, depth=depth + 1):
            hex_repls.append((tok, format_redacted_placeholder("encoded_secret", tok, salt)))
    for tok, repl in hex_repls:
        result = result.replace(tok, repl)
        count += 1

    return result, count


def _scrub_string_with_nested(
    value: str,
    *,
    salt: bytes | None,
    custom_keys: frozenset[str],
    depth: int,
) -> tuple[str, int]:
    """Scrub a string value, recursing into nested JSON/query/XML strings and encoded tokens."""
    stripped = value.strip()
    if depth < MAX_NESTED_STRING_DEPTH and stripped:
        if _XML_DANGEROUS_DECL_RE.search(stripped):
            raise _ParseFailure("xml_blocked", "XML_DTD_OR_ENTITY_BLOCKED")
        if stripped[0] in ("{", "["):
            try:
                parsed = json.loads(stripped, object_pairs_hook=_EmptyJsonObjectHook(), parse_constant=_reject_json_constant)
            except Exception:
                parsed = None
            if parsed is not None:
                try:
                    red_obj, c = _redact_json_value(parsed, salt=salt, custom_keys=custom_keys, depth=depth + 1, node_budget=[MAX_JSON_NODES])
                except _ParseFailure:
                    return format_redacted_placeholder("nested_unparseable", value, salt), 1
                if c > 0:
                    return json.dumps(red_obj, ensure_ascii=False), c
                return value, 0
        if stripped.startswith("<?xml"):
            xml_res = _redact_xml_str(stripped, salt=salt, custom_keys=custom_keys, max_bytes=MAX_REDACTION_BODY_BYTES)
            if not xml_res.safe_to_index:
                raise _ParseFailure(xml_res.parse_status, xml_res.reason_code or "XML_BLOCKED")
            if xml_res.redacted_count > 0 and xml_res.redacted_text is not None:
                return xml_res.redacted_text, xml_res.redacted_count
        if "&" in stripped and "=" in stripped and " " not in stripped and _BAD_PERCENT_RE.search(stripped) is None:
            if re.match(r"^[A-Za-z0-9_.\-\[\]%]+=", stripped):
                try:
                    form_text, form_c = _redact_form_pairs(stripped, salt=salt, custom_keys=custom_keys, depth=depth + 1)
                    if form_c > 0:
                        return form_text, form_c
                except _ParseFailure:
                    pass
    return _scrub_encoded_tokens(value, salt, custom_keys, depth=depth)


def _reject_json_constant(token: str) -> Any:
    raise _ParseFailure("malformed", f"JSON_NONSTANDARD_CONSTANT:{token}")


def _is_object_pairs_list(node: Any) -> bool:
    return isinstance(node, list) and len(node) > 0 and all(
        isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], str) for item in node
    )


def _redact_json_value(
    value: Any,
    *,
    salt: bytes | None,
    custom_keys: frozenset[str],
    depth: int,
    node_budget: list[int],
) -> tuple[Any, int]:
    if depth > MAX_NESTING_DEPTH:
        raise _ParseFailure("malformed", "JSON_MAX_DEPTH_EXCEEDED")
    node_budget[0] -= 1
    if node_budget[0] < 0:
        raise _ParseFailure("oversized", "JSON_MAX_NODES_EXCEEDED")
    if value is None or isinstance(value, (bool, int)):
        return value, 0
    if isinstance(value, float):
        if value in _JSON_PRIMITIVE_SENTINELS or value != value:
            raise _ParseFailure("malformed", "JSON_NONSTANDARD_FLOAT")
        return value, 0
    if isinstance(value, str):
        return _scrub_string_with_nested(value, salt=salt, custom_keys=custom_keys, depth=depth)
    if isinstance(value, dict):
        # Empty objects decode as {} when object_pairs_hook=list returns [].
        return _redact_json_pairs(list(value.items()), salt=salt, custom_keys=custom_keys, depth=depth, node_budget=node_budget)
    if _is_object_pairs_list(value):
        return _redact_json_pairs(value, salt=salt, custom_keys=custom_keys, depth=depth, node_budget=node_budget)
    if isinstance(value, list):
        if len(value) > MAX_COLLECTION_ITEMS:
            raise _ParseFailure("oversized", "JSON_ARRAY_TOO_LARGE")
        out_list: list[Any] = []
        total = 0
        for item in value:
            r_item, c = _redact_json_value(item, salt=salt, custom_keys=custom_keys, depth=depth + 1, node_budget=node_budget)
            out_list.append(r_item)
            total += c
        return out_list, total
    return _scrub_encoded_tokens(str(value), salt, custom_keys, depth=depth)


def _redact_json_pairs(
    pairs: list[tuple[str, Any]],
    *,
    salt: bytes | None,
    custom_keys: frozenset[str],
    depth: int,
    node_budget: list[int],
) -> tuple[dict[str, Any], int]:
    if len(pairs) > MAX_COLLECTION_ITEMS:
        raise _ParseFailure("oversized", "JSON_OBJECT_TOO_LARGE")

    # Detect sibling {"name": "password", "value": "hunter2"} pattern.
    kv_has_sensitive_name = False
    for k, v in pairs:
        if normalize_key(k) in _KV_NAME_KEYS and isinstance(v, str) and is_sensitive_key(v, custom_keys):
            kv_has_sensitive_name = True
            break

    # Preserve duplicate keys cleanly instead of silently dropping earlier values.
    seen_counts: dict[str, int] = {}
    out: dict[str, Any] = {}
    total = 0
    for k, v in pairs:
        norm_k = normalize_key(k)
        out_key = k
        if k in seen_counts:
            seen_counts[k] += 1
            out_key = f"{k}__dup_{seen_counts[k]}"
        else:
            seen_counts[k] = 0

        if is_sensitive_key(k, custom_keys) or (kv_has_sensitive_name and norm_k in _KV_VALUE_KEYS):
            raw_repr = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
            out[out_key] = format_redacted_placeholder("secret", raw_repr, salt)
            total += 1
        else:
            # Scrub keys too in case a secret was placed in a JSON key name.
            scrubbed_k, kc = _scrub_encoded_tokens(out_key, salt, custom_keys, depth=depth + 1)
            r_val, vc = _redact_json_value(v, salt=salt, custom_keys=custom_keys, depth=depth + 1, node_budget=node_budget)
            out[scrubbed_k] = r_val
            total += kc + vc
    return out, total


class _EmptyJsonObjectHook:
    """Wrap object_pairs_hook so empty JSON objects `{}` stay distinct from empty lists `[]`."""

    def __call__(self, pairs: list[tuple[str, Any]]) -> Any:
        if not pairs:
            return {}
        return pairs


def _redact_json_str(text: str, *, salt: bytes | None, custom_keys: frozenset[str]) -> RedactionResult:
    try:
        parsed = json.loads(text, object_pairs_hook=_EmptyJsonObjectHook(), parse_constant=_reject_json_constant)
    except _ParseFailure:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError):
        raise _ParseFailure("malformed", "JSON_PARSE_ERROR")
    node_budget = [MAX_JSON_NODES]
    redacted, count = _redact_json_value(parsed, salt=salt, custom_keys=custom_keys, depth=0, node_budget=node_budget)
    rendered = json.dumps(redacted, ensure_ascii=False)
    return _ok_result(rendered, count)


def _validate_percent_encoded_utf8(raw: str) -> None:
    if _BAD_PERCENT_RE.search(raw):
        raise _ParseFailure("malformed", "INVALID_PERCENT_ENCODING")
    # Strict UTF-8 check on percent-decoded bytes of each token.
    try:
        unquote_plus(raw, errors="strict")
    except (UnicodeDecodeError, ValueError):
        raise _ParseFailure("malformed", "INVALID_PERCENT_UTF8")
    # Also ensure raw %XX byte sequences represent valid UTF-8 even inside urllib.
    if "%" in raw:
        raw_bytes = bytearray()
        i = 0
        n = len(raw)
        while i < n:
            ch = raw[i]
            if ch == "%":
                raw_bytes.append(int(raw[i + 1 : i + 3], 16))
                i += 3
            elif ch == "+":
                raw_bytes.append(0x20)
                i += 1
            else:
                raw_bytes.extend(ch.encode("utf-8"))
                i += 1
        try:
            raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise _ParseFailure("malformed", "INVALID_PERCENT_UTF8")


def _redact_form_pairs(
    raw_query_or_form: str,
    *,
    salt: bytes | None,
    custom_keys: frozenset[str],
    depth: int = 0,
) -> tuple[str, int]:
    if not raw_query_or_form:
        return "", 0
    _validate_percent_encoded_utf8(raw_query_or_form)
    try:
        pairs = parse_qsl(
            raw_query_or_form,
            keep_blank_values=True,
            strict_parsing=False,
            max_num_fields=MAX_COLLECTION_ITEMS,
        )
    except ValueError:
        raise _ParseFailure("oversized", "FORM_TOO_MANY_FIELDS")
    if len(pairs) > MAX_COLLECTION_ITEMS:
        raise _ParseFailure("oversized", "FORM_TOO_MANY_FIELDS")

    # Reject dangling/empty-key anomalies like `==`? No, empty value `a=` is fine; empty key `=secret` must still be scanned.
    redacted_pairs: list[str] = []
    total = 0
    prev_sensitive_name = False
    for idx, (k, v) in enumerate(pairs):
        norm_k = normalize_key(k)
        is_kv_value_after_name = prev_sensitive_name and norm_k in _KV_VALUE_KEYS
        if is_sensitive_key(k, custom_keys) or is_kv_value_after_name:
            ph = format_redacted_placeholder("secret", v, salt)
            redacted_pairs.append(f"{quote(k, safe='[]_.-')}={ph}")
            total += 1
            prev_sensitive_name = False
        else:
            r_k, kc = _scrub_encoded_tokens(k, salt, custom_keys, depth=depth + 1)
            r_v, vc = _scrub_string_with_nested(v, salt=salt, custom_keys=custom_keys, depth=depth + 1)
            total += kc + vc
            if vc > 0:
                redacted_pairs.append(f"{quote(r_k, safe='[]_.-')}={r_v}")
            else:
                redacted_pairs.append(f"{quote(r_k, safe='[]_.-')}={quote(r_v, safe='_.-~')}")
            prev_sensitive_name = norm_k in _KV_NAME_KEYS and is_sensitive_key(v, custom_keys)
    return "&".join(redacted_pairs), total


def redact_query_string(
    raw_query: str,
    *,
    salt: bytes | None = None,
    custom_redacted_headers: Sequence[str] | None = None,
) -> tuple[str, bool, int]:
    """Redact a raw URL query string. Returns `(redacted_query, safe_to_index, redacted_count)`."""
    if not raw_query:
        return "", True, 0
    custom_keys = _build_custom_key_set(custom_redacted_headers)
    try:
        rendered, count = _redact_form_pairs(raw_query, salt=salt, custom_keys=custom_keys)
        return rendered, True, count
    except _ParseFailure:
        return format_redacted_placeholder("malformed_query", raw_query, salt), False, 1


def redact_url(
    raw_url: str,
    *,
    salt: bytes | None = None,
    custom_redacted_headers: Sequence[str] | None = None,
) -> tuple[str, bool, int]:
    """Redact URL userinfo, encoded path tokens, and query parameters safely."""
    if not raw_url:
        return "", True, 0
    custom_keys = _build_custom_key_set(custom_redacted_headers)
    total = 0
    working = raw_url
    try:
        parsed = urlsplit(working)
    except ValueError:
        return format_redacted_placeholder("malformed_url", raw_url, salt), False, 1

    netloc = parsed.netloc
    if "@" in netloc:
        _, host_part = netloc.rsplit("@", 1)
        ph = format_redacted_placeholder("url_userinfo", netloc, salt)
        netloc = f"{ph}@{host_part}"
        total += 1

    red_path, pc = _scrub_encoded_tokens(parsed.path, salt, custom_keys, depth=0)
    total += pc
    red_query, query_safe, qc = redact_query_string(
        parsed.query,
        salt=salt,
        custom_redacted_headers=custom_redacted_headers,
    )
    total += qc
    red_frag, fc = _scrub_encoded_tokens(parsed.fragment, salt, custom_keys, depth=0)
    total += fc
    return urlunsplit((parsed.scheme, netloc, red_path, red_query, red_frag)), query_safe, total


def redact_headers(
    headers: Sequence[tuple[str, str]] | Mapping[str, str],
    *,
    salt: bytes | None = None,
    custom_redacted_headers: Sequence[str] | None = None,
) -> tuple[list[tuple[str, str]], int]:
    """Redact sensitive headers, custom project headers, Cookie/Set-Cookie, and secrets inside benign headers."""
    custom_keys = _build_custom_key_set(custom_redacted_headers)
    items = list(headers.items()) if isinstance(headers, Mapping) else list(headers)
    out: list[tuple[str, str]] = []
    total = 0
    for name, value in items:
        low = _normalize_header_name(name)
        if low in _COOKIE_HEADER_NAMES:
            out.append((name, format_redacted_placeholder("cookie", value, salt)))
            total += 1
        elif _is_sensitive_header(name, custom_keys):
            out.append((name, format_redacted_placeholder("header", value, salt)))
            total += 1
        elif low in _URL_HEADER_NAMES:
            red_url, _safe, c = redact_url(value, salt=salt, custom_redacted_headers=custom_redacted_headers)
            out.append((name, red_url))
            total += c
        else:
            red_val, c = _scrub_encoded_tokens(value, salt, custom_keys, depth=0)
            out.append((name, red_val))
            total += c
    return out, total


def _parse_content_type(content_type: str | None) -> tuple[str, dict[str, str]]:
    if not content_type:
        return "", {}
    parts = content_type.split(";")
    media = parts[0].strip().lower()
    params: dict[str, str] = {}
    for seg in parts[1:]:
        seg = seg.strip()
        if not seg:
            continue
        if "=" not in seg:
            continue
        k, v = seg.split("=", 1)
        k_low = k.strip().lower()
        v_clean = v.strip()
        if len(v_clean) >= 2 and v_clean[0] == '"' and v_clean[-1] == '"':
            v_clean = v_clean[1:-1]
        if k_low in params:
            # Duplicate parameter (e.g. two boundaries) is ambiguous.
            raise _ParseFailure("malformed", f"DUPLICATE_CONTENT_TYPE_PARAM:{k_low}")
        params[k_low] = v_clean
    return media, params


def _parse_content_disposition(value: str) -> dict[str, str]:
    parts = value.split(";")
    disp = parts[0].strip().lower()
    if disp not in ("form-data", "attachment", "inline"):
        raise _ParseFailure("malformed", "MULTIPART_BAD_DISPOSITION")
    params: dict[str, str] = {"_type": disp}
    for seg in parts[1:]:
        seg = seg.strip()
        if not seg:
            continue
        if "=" not in seg:
            raise _ParseFailure("malformed", "MULTIPART_BAD_DISPOSITION_PARAM")
        k, v = seg.split("=", 1)
        k_low = k.strip().lower()
        v_clean = v.strip()
        if len(v_clean) >= 2 and v_clean[0] == '"' and v_clean[-1] == '"':
            v_clean = v_clean[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        if k_low in params:
            raise _ParseFailure("malformed", f"MULTIPART_DUPLICATE_PARAM:{k_low}")
        params[k_low] = v_clean
    return params


def _has_compressed_encoding(content_encoding: str | None) -> bool:
    if not content_encoding:
        return False
    for token in content_encoding.split(","):
        enc = token.strip().lower()
        if not enc or enc == "identity":
            continue
        return True
    return False


def _has_compressed_magic(raw: bytes) -> bool:
    return any(raw.startswith(sig) for sig in _COMPRESSED_MAGIC_PREFIXES)


def _redact_multipart_bytes(
    raw: bytes,
    *,
    boundary: str,
    salt: bytes | None,
    custom_keys: frozenset[str],
    depth: int,
    max_bytes: int,
) -> RedactionResult:
    if depth >= MAX_MULTIPART_DEPTH:
        raise _ParseFailure("malformed", "MULTIPART_MAX_DEPTH_EXCEEDED")
    if not boundary or not _BOUNDARY_RE.fullmatch(boundary):
        raise _ParseFailure("malformed", "MULTIPART_INVALID_BOUNDARY")

    delim = b"--" + boundary.encode("ascii")
    if not raw.startswith(delim + b"\r\n"):
        raise _ParseFailure("malformed", "MULTIPART_MISSING_OPENING_BOUNDARY")
    closing = b"\r\n" + delim + b"--"
    close_idx = raw.find(closing)
    if close_idx == -1:
        raise _ParseFailure("malformed", "MULTIPART_MISSING_CLOSING_BOUNDARY")
    # Allow only optional trailing CRLF after closing boundary.
    tail = raw[close_idx + len(closing) :]
    if tail not in (b"", b"\r\n"):
        raise _ParseFailure("malformed", "MULTIPART_TRAILING_BYTES")

    body_slice = raw[len(delim) + 2 : close_idx]
    segments = body_slice.split(b"\r\n" + delim + b"\r\n")
    if len(segments) > MAX_MULTIPART_PARTS:
        raise _ParseFailure("oversized", "MULTIPART_TOO_MANY_PARTS")

    rendered_parts: list[str] = []
    total_redacted = 0
    for seg in segments:
        sep_idx = seg.find(b"\r\n\r\n")
        if sep_idx == -1:
            raise _ParseFailure("malformed", "MULTIPART_MISSING_HEADER_SEPARATOR")
        header_bytes = seg[:sep_idx]
        part_body = seg[sep_idx + 4 :]
        if b"\r\n--" + boundary.encode("ascii") in part_body:
            # Nested/unbalanced boundary ambiguity.
            raise _ParseFailure("malformed", "MULTIPART_AMBIGUOUS_BOUNDARY")
        try:
            header_text = header_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            raise _ParseFailure("malformed", "MULTIPART_NON_UTF8_HEADERS")

        part_headers: list[tuple[str, str]] = []
        disp_val: str | None = None
        part_ct: str | None = None
        part_ce: str | None = None
        for line in header_text.split("\r\n"):
            if ":" not in line or "\r" in line or "\n" in line:
                raise _ParseFailure("malformed", "MULTIPART_MALFORMED_HEADER")
            hk, hv = line.split(":", 1)
            hk = hk.strip()
            hv = hv.strip()
            if not hk:
                raise _ParseFailure("malformed", "MULTIPART_EMPTY_HEADER_NAME")
            low = hk.lower()
            if low == "content-disposition":
                if disp_val is not None:
                    raise _ParseFailure("malformed", "MULTIPART_DUPLICATE_DISPOSITION")
                disp_val = hv
            elif low == "content-type":
                if part_ct is not None:
                    raise _ParseFailure("malformed", "MULTIPART_DUPLICATE_CONTENT_TYPE")
                part_ct = hv
            elif low == "content-encoding":
                part_ce = f"{part_ce}, {hv}" if part_ce else hv
            part_headers.append((hk, hv))

        if _has_compressed_encoding(part_ce):
            raise _ParseFailure("compressed", "MULTIPART_COMPRESSED_PART")
        if disp_val is None:
            raise _ParseFailure("malformed", "MULTIPART_MISSING_DISPOSITION")
        disp_params = _parse_content_disposition(disp_val)
        field_name = disp_params.get("name")
        if not field_name:
            raise _ParseFailure("malformed", "MULTIPART_MISSING_FIELD_NAME")
        filename = disp_params.get("filename")

        part_media, part_ct_params = _parse_content_type(part_ct)
        name_sensitive = is_sensitive_key(field_name, custom_keys)
        header_disp_red = f'form-data; name="{field_name}"'
        if filename is not None:
            red_fn, fnc = _scrub_encoded_tokens(filename, salt, custom_keys, depth=depth + 1)
            total_redacted += fnc
            header_disp_red += f'; filename="{red_fn}"'

        extra_hdrs, ehc = redact_headers(
            [(hk, hv) for hk, hv in part_headers if hk.lower() != "content-disposition"],
            salt=salt,
            custom_redacted_headers=list(custom_keys),
        )
        total_redacted += ehc

        is_binary_part = (
            part_media.startswith(_BINARY_MIME_PREFIXES)
            or part_media in _BINARY_MIME_TYPES
            or b"\x00" in part_body
        )
        if _has_compressed_magic(part_body) or part_media in _COMPRESSED_MIME_TYPES:
            raise _ParseFailure("compressed", "MULTIPART_COMPRESSED_PART_BODY")

        if name_sensitive:
            part_rendered = format_redacted_placeholder("secret", part_body.decode("utf-8", errors="replace"), salt)
            total_redacted += 1
        elif is_binary_part:
            part_rendered = f"[BINARY_PART:{part_media or 'application/octet-stream'}:{len(part_body)}B]"
        elif part_media.startswith("multipart/"):
            nested_res = _redact_multipart_bytes(
                part_body,
                boundary=part_ct_params.get("boundary", ""),
                salt=salt,
                custom_keys=custom_keys,
                depth=depth + 1,
                max_bytes=max_bytes,
            )
            if not nested_res.safe_to_index:
                raise _ParseFailure(nested_res.parse_status, nested_res.reason_code or "MULTIPART_NESTED_UNSAFE")
            part_rendered = nested_res.redacted_text or ""
            total_redacted += nested_res.redacted_count
        else:
            sub_res = redact_body(
                part_body,
                content_type=part_ct or "text/plain",
                content_encoding=part_ce,
                salt=salt,
                custom_redacted_headers=list(custom_keys),
                max_bytes=max_bytes,
            )
            if not sub_res.safe_to_index:
                raise _ParseFailure(sub_res.parse_status, sub_res.reason_code or "MULTIPART_PART_UNSAFE")
            part_rendered = sub_res.redacted_text or ""
            total_redacted += sub_res.redacted_count

        hdr_lines = [f"Content-Disposition: {header_disp_red}"] + [f"{hk}: {hv}" for hk, hv in extra_hdrs]
        rendered_parts.append("\n".join(hdr_lines) + "\n\n" + part_rendered)

    return _ok_result(f"\n--{boundary}\n" + f"\n--{boundary}\n".join(rendered_parts) + f"\n--{boundary}--", total_redacted)


def _redact_xml_str(
    text: str,
    *,
    salt: bytes | None,
    custom_keys: frozenset[str],
    max_bytes: int,
) -> RedactionResult:
    # Hard pre-check rejecting any DTD or entity declaration before parser runs.
    if _XML_DANGEROUS_DECL_RE.search(text):
        raise _ParseFailure("xml_blocked", "XML_DTD_OR_ENTITY_BLOCKED")

    parser = expat.ParserCreate(encoding="utf-8")
    parser.buffer_text = True
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)

    def _block_dtd(*_args: Any) -> None:
        raise _ParseFailure("xml_blocked", "XML_DTD_OR_ENTITY_BLOCKED")

    def _block_entity(*_args: Any) -> None:
        raise _ParseFailure("xml_blocked", "XML_ENTITY_DECL_BLOCKED")

    def _block_external(*_args: Any) -> int:
        raise _ParseFailure("xml_blocked", "XML_EXTERNAL_ENTITY_BLOCKED")

    parser.StartDoctypeDeclHandler = _block_dtd
    parser.EntityDeclHandler = _block_entity
    parser.ElementDeclHandler = _block_dtd
    parser.AttlistDeclHandler = _block_dtd
    parser.NotationDeclHandler = _block_dtd
    parser.UnparsedEntityDeclHandler = _block_dtd
    parser.ExternalEntityRefHandler = _block_external

    # Build a small safe DOM tree so coalesced text (across CDATA, comments, char refs) and sibling KV pairs are redacted.
    stack: list[dict[str, Any]] = []
    roots: list[dict[str, Any]] = []
    element_count = 0
    expanded_chars = 0
    total_redacted = 0

    def _on_pi(target: str, data: str) -> None:
        nonlocal total_redacted
        if target.strip().lower() == "xml-stylesheet":
            raise _ParseFailure("xml_blocked", "XML_STYLESHEET_PI_BLOCKED")
        if data:
            _scrub, c = _scrub_encoded_tokens(data, salt, custom_keys, depth=0)
            total_redacted += c

    def _on_start(name: str, attrs: dict[str, str]) -> None:
        nonlocal element_count
        element_count += 1
        if element_count > MAX_XML_ELEMENTS:
            raise _ParseFailure("oversized", "XML_TOO_MANY_ELEMENTS")
        if len(stack) >= MAX_NESTING_DEPTH:
            raise _ParseFailure("malformed", "XML_MAX_DEPTH_EXCEEDED")
        node = {"tag": name, "attrs": attrs, "text_parts": [], "children": []}
        if stack:
            stack[-1]["children"].append(node)
        else:
            roots.append(node)
        stack.append(node)

    def _on_data(chunk: str) -> None:
        nonlocal expanded_chars
        expanded_chars += len(chunk)
        if expanded_chars > max_bytes:
            raise _ParseFailure("oversized", "XML_EXPANDED_TOO_LARGE")
        if stack:
            stack[-1]["text_parts"].append(chunk)

    def _on_end(_name: str) -> None:
        if stack:
            stack.pop()

    parser.ProcessingInstructionHandler = _on_pi
    parser.StartElementHandler = _on_start
    parser.CharacterDataHandler = _on_data
    parser.EndElementHandler = _on_end

    try:
        parser.Parse(text.encode("utf-8"), True)
    except _ParseFailure:
        raise
    except expat.ExpatError:
        raise _ParseFailure("malformed", "XML_PARSE_ERROR")

    if not roots or stack:
        raise _ParseFailure("malformed", "XML_INCOMPLETE")

    def _local_name(tag: str) -> str:
        return tag.rsplit(":", 1)[-1]

    def _render_node(node: dict[str, Any], force_redact_value: bool) -> str:
        nonlocal total_redacted
        tag = node["tag"]
        local_tag = _local_name(tag)
        attrs: dict[str, str] = node["attrs"]

        # Check attribute-based <param name="password">secret</param> or <param name="token" value="abc"/>.
        attr_indicates_sensitive = False
        for ak, av in attrs.items():
            if _local_name(ak).lower() in _WS_NAME_ATTR_KEYS and is_sensitive_key(av, custom_keys):
                attr_indicates_sensitive = True
                break

        tag_sensitive = force_redact_value or is_sensitive_key(local_tag, custom_keys) or attr_indicates_sensitive

        rendered_attrs: list[str] = []
        for ak, av in attrs.items():
            local_ak = _local_name(ak)
            if is_sensitive_key(local_ak, custom_keys) or (
                attr_indicates_sensitive and local_ak.lower() in _WS_VALUE_ATTR_KEYS
            ):
                ph = format_redacted_placeholder("secret", av, salt)
                rendered_attrs.append(f" {ak}={xml_quoteattr(ph)}")
                total_redacted += 1
            else:
                r_av, ac = _scrub_encoded_tokens(av, salt, custom_keys, depth=1)
                total_redacted += ac
                rendered_attrs.append(f" {ak}={xml_quoteattr(r_av)}")

        # Check sibling <name>password</name><value>hunter2</value>.
        sibling_has_sensitive_name = False
        for child in node["children"]:
            c_local = _local_name(child["tag"]).lower()
            if c_local in _KV_NAME_KEYS:
                c_text = "".join(child["text_parts"]).strip()
                if c_text and is_sensitive_key(c_text, custom_keys):
                    sibling_has_sensitive_name = True
                    break

        joined_text = "".join(node["text_parts"])
        if joined_text and tag_sensitive:
            text_out = xml_escape(format_redacted_placeholder("secret", joined_text, salt))
            total_redacted += 1
        elif joined_text:
            r_text, tc = _scrub_string_with_nested(joined_text, salt=salt, custom_keys=custom_keys, depth=1)
            total_redacted += tc
            text_out = xml_escape(r_text)
        else:
            text_out = ""

        children_out = "".join(
            _render_node(
                ch,
                force_redact_value=sibling_has_sensitive_name and _local_name(ch["tag"]).lower() in _KV_VALUE_KEYS,
            )
            for ch in node["children"]
        )
        attr_str = "".join(rendered_attrs)
        return f"<{tag}{attr_str}>{text_out}{children_out}</{tag}>"

    rendered = "".join(_render_node(r, False) for r in roots)
    return _ok_result(rendered, total_redacted)


def _ok_result(rendered: str, redacted_count: int) -> RedactionResult:
    preview = rendered[:MAX_PREVIEW_CHARS]
    search_text = rendered[:MAX_SEARCH_TEXT_CHARS]
    return RedactionResult(
        safe_to_index=True,
        parse_status="parsed",
        redacted_text=rendered,
        preview_redacted=preview,
        search_text_redacted=search_text,
        redacted_count=redacted_count,
        reason_code=None,
    )


def _blocked_result(parse_status: str, reason_code: str) -> RedactionResult:
    return RedactionResult(
        safe_to_index=False,
        parse_status=parse_status,
        redacted_text=None,
        preview_redacted=None,
        search_text_redacted="",
        redacted_count=0,
        reason_code=reason_code,
    )


def redact_body(
    raw_body: bytes,
    *,
    content_type: str | None = None,
    content_encoding: str | None = None,
    salt: bytes | None = None,
    custom_redacted_headers: Sequence[str] | None = None,
    truncated: bool = False,
    max_bytes: int = MAX_REDACTION_BODY_BYTES,
) -> RedactionResult:
    """Safely parse and redact an HTTP body.

    Never previews or indexes compressed, binary, truncated, oversized, malformed,
    or DTD/entity-bearing XML bodies.
    """
    try:
        if truncated:
            return _blocked_result("truncated", "BODY_TRUNCATED")
        if len(raw_body) > max_bytes:
            return _blocked_result("oversized", "BODY_OVERSIZED")
        if _has_compressed_encoding(content_encoding) or _has_compressed_magic(raw_body):
            return _blocked_result("compressed", "BODY_COMPRESSED")
        if not raw_body:
            return _ok_result("", 0)

        custom_keys = _build_custom_key_set(custom_redacted_headers)
        media, ct_params = _parse_content_type(content_type)

        if media in _COMPRESSED_MIME_TYPES:
            return _blocked_result("compressed", "BODY_COMPRESSED_MIME")
        if media.startswith(_BINARY_MIME_PREFIXES) or media in _BINARY_MIME_TYPES:
            return _blocked_result("binary", "BODY_BINARY_MIME")

        if media.startswith("multipart/"):
            return _redact_multipart_bytes(
                raw_body,
                boundary=ct_params.get("boundary", ""),
                salt=salt,
                custom_keys=custom_keys,
                depth=0,
                max_bytes=max_bytes,
            )

        # Reject UTF-16/UTF-32 BOMs and NUL bytes (avoids XML/JSON smuggling & binary leakage).
        if any(raw_body.startswith(bom) for bom in _UTF16_32_BOMS) or b"\x00" in raw_body:
            is_xml = media in ("text/xml", "application/xml") or media.endswith("+xml")
            return _blocked_result("xml_blocked" if is_xml else "binary", "BODY_UNSUPPORTED_ENCODING_OR_BINARY")

        try:
            text = raw_body.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return _blocked_result("binary", "BODY_NON_UTF8")

        if media == "application/json" or media.endswith("+json"):
            return _redact_json_str(text, salt=salt, custom_keys=custom_keys)
        if media == "application/x-www-form-urlencoded":
            rendered, count = _redact_form_pairs(text, salt=salt, custom_keys=custom_keys)
            return _ok_result(rendered, count)
        if media in ("text/xml", "application/xml") or media.endswith("+xml"):
            return _redact_xml_str(text, salt=salt, custom_keys=custom_keys, max_bytes=max_bytes)
        if media == "text/html":
            if _XML_ENTITY_ONLY_RE.search(text):
                return _blocked_result("xml_blocked", "HTML_ENTITY_DECL_BLOCKED")
            red_html = _HTML_COMMENT_RE.sub("", text)
            html_count = 0

            def _repl_input(tag_match: re.Match[str]) -> str:
                nonlocal html_count
                tag = tag_match.group(0)
                attrs = {
                    am.group(1).lower(): (am.group(2) if am.group(2) is not None else (am.group(3) if am.group(3) is not None else am.group(4)))
                    for am in _HTML_ATTR_RE.finditer(tag)
                }
                is_pw = attrs.get("type", "").lower() == "password"
                is_sens_name = is_sensitive_key(attrs.get("name", ""), custom_keys) or is_sensitive_key(attrs.get("id", ""), custom_keys)
                if not (is_pw or is_sens_name) or "value" not in attrs:
                    return tag

                def _repl_val(am: re.Match[str]) -> str:
                    nonlocal html_count
                    if am.group(1).lower() != "value":
                        return am.group(0)
                    raw_v = am.group(2) if am.group(2) is not None else (am.group(3) if am.group(3) is not None else am.group(4))
                    html_count += 1
                    ph = format_redacted_placeholder("secret", raw_v, salt)
                    if am.group(2) is not None:
                        return f'{am.group(1)}="{ph}"'
                    if am.group(3) is not None:
                        return f"{am.group(1)}='{ph}'"
                    return f"{am.group(1)}={ph}"

                return _HTML_ATTR_RE.sub(_repl_val, tag)

            red_html = _HTML_INPUT_TAG_RE.sub(_repl_input, red_html)
            red_html, pat_count = _scrub_encoded_tokens(red_html, salt, custom_keys, depth=0)
            return _ok_result(red_html, html_count + pat_count)

        # Sniff structured bodies sent with text/plain or omitted Content-Type.
        stripped = text.lstrip()
        if _XML_DANGEROUS_DECL_RE.search(stripped):
            return _blocked_result("xml_blocked", "XML_DTD_OR_ENTITY_BLOCKED")
        if stripped.startswith("<?xml"):
            return _redact_xml_str(text, salt=salt, custom_keys=custom_keys, max_bytes=max_bytes)
        if stripped.startswith("{"):
            return _redact_json_str(text, salt=salt, custom_keys=custom_keys)
        if stripped.startswith("["):
            try:
                return _redact_json_str(text, salt=salt, custom_keys=custom_keys)
            except _ParseFailure:
                pass
        red_plain, count = _scrub_encoded_tokens(text, salt, custom_keys, depth=0)
        if "=" in red_plain or ":" in red_plain:
            def _repl_plain_kv(m: re.Match[str]) -> str:
                nonlocal count
                k = m.group(1)
                sep = m.group(2)
                if not is_sensitive_key(k, custom_keys):
                    return m.group(0)
                if m.group(4) is not None:
                    raw_v = m.group(4)
                    if raw_v.startswith("[REDACTED:"):
                        return m.group(0)
                    count += 1
                    return f'{k}{sep}"{format_redacted_placeholder("secret", raw_v, salt)}"'
                if m.group(5) is not None:
                    raw_v = m.group(5)
                    if raw_v.startswith("[REDACTED:"):
                        return m.group(0)
                    count += 1
                    return f"{k}{sep}'{format_redacted_placeholder('secret', raw_v, salt)}'"
                raw_v = m.group(6)
                if raw_v.startswith("[REDACTED:"):
                    return m.group(0)
                count += 1
                return f"{k}{sep}{format_redacted_placeholder('secret', raw_v, salt)}"

            red_plain = _PLAIN_KV_SECRET_RE.sub(_repl_plain_kv, red_plain)
        return _ok_result(red_plain, count)
    except _ParseFailure as exc:
        return _blocked_result(exc.parse_status, exc.reason_code)
    except Exception:
        return _blocked_result("malformed", "REDACTION_INTERNAL_ERROR")


def redact_ws_message(
    raw_payload: bytes,
    *,
    opcode: str,
    compressed: bool = False,
    salt: bytes | None = None,
    custom_redacted_headers: Sequence[str] | None = None,
    max_bytes: int = MAX_WS_MESSAGE_BYTES,
) -> RedactionResult:
    """Safely redact a WebSocket message frame; never previews/indexes binary or compressed frames."""
    if compressed:
        return _blocked_result("compressed", "WS_COMPRESSED")
    if opcode != "text":
        return _blocked_result("binary", "WS_NON_TEXT_OPCODE")
    if len(raw_payload) > max_bytes:
        return _blocked_result("oversized", "WS_FRAME_OVERSIZED")
    return redact_body(
        raw_payload,
        content_type="text/plain",
        salt=salt,
        custom_redacted_headers=custom_redacted_headers,
        max_bytes=max_bytes,
    )


def redact_http_exchange(
    *,
    raw_url: str,
    headers: Sequence[tuple[str, str]] | Mapping[str, str],
    raw_body: bytes,
    salt: bytes | None = None,
    custom_redacted_headers: Sequence[str] | None = None,
    truncated: bool = False,
    max_bytes: int = MAX_REDACTION_BODY_BYTES,
) -> ExchangeRedactionResult:
    """Redact URL, headers, and body of an HTTP request or response using project-salted HMAC-8."""
    items = list(headers.items()) if isinstance(headers, Mapping) else list(headers)
    ct: str | None = None
    ce_parts: list[str] = []
    for k, v in items:
        low = _normalize_header_name(k)
        if low == "content-type" and ct is None:
            ct = v
        elif low == "content-encoding":
            ce_parts.append(v)
    ce = ", ".join(ce_parts) if ce_parts else None

    url_red, query_safe, uc = redact_url(raw_url, salt=salt, custom_redacted_headers=custom_redacted_headers)
    hdrs_red, hc = redact_headers(items, salt=salt, custom_redacted_headers=custom_redacted_headers)
    body_res = redact_body(
        raw_body,
        content_type=ct,
        content_encoding=ce,
        salt=salt,
        custom_redacted_headers=custom_redacted_headers,
        truncated=truncated,
        max_bytes=max_bytes,
    )

    search_chunks: list[str] = []
    if query_safe:
        search_chunks.append(url_red)
    for k, v in hdrs_red:
        search_chunks.append(f"{k}: {v}")
    if body_res.safe_to_index and body_res.search_text_redacted:
        search_chunks.append(body_res.search_text_redacted)
    search_text = "\n".join(search_chunks)[:MAX_SEARCH_TEXT_CHARS]
    return ExchangeRedactionResult(
        url_redacted=url_red,
        headers_redacted=hdrs_red,
        body=body_res,
        search_text_redacted=search_text,
        query_safe_to_index=query_safe,
        redacted_count=uc + hc + body_res.redacted_count,
    )
