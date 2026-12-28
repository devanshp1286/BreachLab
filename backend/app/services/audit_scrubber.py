"""Metadata secret scrubber for append-only audit logs (SPEC.md Section 7.2)."""

from __future__ import annotations

import hmac
import hashlib
import re
from typing import Any

MAX_METADATA_DEPTH = 16
MAX_DICT_KEYS = 100
MAX_LIST_ITEMS = 100
MAX_STRING_LEN = 4096

# Exact normalized keys (lowercased, hyphens/spaces replaced with underscores).
_SENSITIVE_EXACT_KEYS = frozenset(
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

# Substring fragments that denote sensitive key names when combined (e.g. db_password, user_api_key).
_SENSITIVE_SUBSTRINGS = (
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
    "recovery_code",
    "totp",
    "credit_card",
    "card_number",
    "bearer",
    "client_secret",
)

# Pattern detectors applied to string values regardless of key name.
_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b")),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("pat", re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b")),
    ("pat", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("pat", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("pat", re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b")),
    ("auth_header", re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}")),
    ("otpauth", re.compile(r"(?i)\botpauth://[^\s\"'<>]+")),
    ("url_userinfo", re.compile(r"(?i)(https?|wss?)://[^/\s:@]+:[^/\s@]+@")),
)


def _normalize_key(key: str) -> str:
    return re.sub(r"[-\s]+", "_", key.strip().lower())


def _is_sensitive_key(key: str) -> bool:
    norm = _normalize_key(key)
    if norm in _SENSITIVE_EXACT_KEYS:
        return True
    return any(fragment in norm for fragment in _SENSITIVE_SUBSTRINGS)


def _placeholder(kind: str, raw_value: str, salt: bytes | None) -> str:
    if salt:
        digest = hmac.new(salt, raw_value.encode("utf-8", errors="replace"), hashlib.sha256).hexdigest()[:8]
        return f"[REDACTED:{kind}:{digest}]"
    return f"[REDACTED:{kind}]"


def _scrub_string(value: str, salt: bytes | None) -> str:
    if len(value) > MAX_STRING_LEN:
        value = value[:MAX_STRING_LEN]
    result = value
    for kind, pattern in _VALUE_PATTERNS:
        if kind == "auth_header":
            result = pattern.sub(lambda m: f"{m.group(1)} {_placeholder(kind, m.group(0), salt)}", result)
        elif kind == "url_userinfo":
            result = pattern.sub(lambda m: f"{m.group(1)}://{_placeholder(kind, m.group(0), salt)}@", result)
        else:
            result = pattern.sub(lambda m: _placeholder(kind, m.group(0), salt), result)
    return result


def _scrub_value(value: Any, *, salt: bytes | None, depth: int) -> Any:
    if depth >= MAX_METADATA_DEPTH:
        return "[TRUNCATED:max_depth]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, bytes):
        return _placeholder("bytes", f"len={len(value)}", salt)
    if isinstance(value, str):
        return _scrub_string(value, salt)
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        items = list(value.items())
        for idx, (k, v) in enumerate(items):
            if idx >= MAX_DICT_KEYS:
                cleaned["_truncated_keys"] = len(items) - MAX_DICT_KEYS
                break
            key_str = str(k)
            if _is_sensitive_key(key_str):
                cleaned[key_str] = _placeholder("secret", repr(v), salt)
            else:
                cleaned[key_str] = _scrub_value(v, salt=salt, depth=depth + 1)
        return cleaned
    if isinstance(value, (list, tuple, set, frozenset)):
        seq = list(value)
        out = [_scrub_value(item, salt=salt, depth=depth + 1) for item in seq[:MAX_LIST_ITEMS]]
        if len(seq) > MAX_LIST_ITEMS:
            out.append(f"[TRUNCATED:{len(seq) - MAX_LIST_ITEMS}_items]")
        return out
    return _scrub_string(str(value), salt)


def scrub_audit_metadata(metadata: dict[str, Any] | None, *, salt: bytes | None = None) -> dict[str, Any]:
    """Return a deep-copied, size-bounded, secret-redacted metadata dict safe for audit storage."""
    if metadata is None:
        return {}
    if not isinstance(metadata, dict):
        return {"value": _scrub_value(metadata, salt=salt, depth=0)}
    result = _scrub_value(metadata, salt=salt, depth=0)
    assert isinstance(result, dict)
    return result
