"""Metadata secret scrubber for append-only audit logs (SPEC.md Section 7.2).

Reuses the shared key/header/pattern registry and placeholder formatter from
`app.services.redaction` so audit logging and proxy traffic redaction share
one single source of truth.
"""

from __future__ import annotations

from typing import Any

from app.services.redaction import (
    SENSITIVE_EXACT_KEYS as _SENSITIVE_EXACT_KEYS,
    SENSITIVE_KEY_SUBSTRINGS as _SENSITIVE_SUBSTRINGS,
    VALUE_PATTERNS as _VALUE_PATTERNS,
    format_redacted_placeholder as _placeholder,
    is_sensitive_key as _is_sensitive_key,
    normalize_key as _normalize_key,
    scrub_string_patterns,
)

MAX_METADATA_DEPTH = 16
MAX_DICT_KEYS = 100
MAX_LIST_ITEMS = 100
MAX_STRING_LEN = 4096

__all__ = [
    "MAX_DICT_KEYS",
    "MAX_LIST_ITEMS",
    "MAX_METADATA_DEPTH",
    "MAX_STRING_LEN",
    "_SENSITIVE_EXACT_KEYS",
    "_SENSITIVE_SUBSTRINGS",
    "_VALUE_PATTERNS",
    "_is_sensitive_key",
    "_normalize_key",
    "_placeholder",
    "scrub_audit_metadata",
]


def _scrub_string(value: str, salt: bytes | None) -> str:
    if len(value) > MAX_STRING_LEN:
        value = value[:MAX_STRING_LEN]
    scrubbed, _count = scrub_string_patterns(value, salt)
    return scrubbed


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
