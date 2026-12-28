"""Opaque token generation, keyed hashing, SHA-256 digests, and HMAC helpers."""

from __future__ import annotations

import hashlib
import hmac
import secrets


def generate_opaque_token(num_bytes: int = 32) -> str:
    """Generate a URL-safe cryptographically random token (>= 256 bits)."""
    if num_bytes < 32:
        raise ValueError("Token entropy must be at least 32 bytes (256 bits).")
    return secrets.token_urlsafe(num_bytes)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_token(token: str, salt: bytes) -> str:
    """Compute salted SHA-256 hex digest for server-side opaque token storage."""
    if not token or not salt:
        raise ValueError("token and salt must be non-empty.")
    h = hashlib.sha256()
    h.update(salt)
    h.update(b":")
    h.update(token.encode("utf-8"))
    return h.hexdigest()


def hmac_sha256_hex(key: bytes, message: bytes) -> str:
    if len(key) < 32:
        raise ValueError("HMAC key must be at least 32 bytes.")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def verify_hmac_sha256(key: bytes, message: bytes, signature_hex: str) -> bool:
    if not signature_hex:
        return False
    expected = hmac_sha256_hex(key, message)
    return hmac.compare_digest(expected, signature_hex.lower())
