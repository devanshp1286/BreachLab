"""Envelope encryption using AES-256-GCM with per-record AAD binding."""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_KEY_BYTES = 32
_NONCE_BYTES = 12
_TAG_BYTES = 16
_FORMAT_PREFIX = b"BL1"


class CryptoError(ValueError):
    """Raised when encryption/decryption validation fails."""


def _require_key(key: bytes, label: str) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) != _KEY_BYTES:
        raise CryptoError(f"{label} must be exactly {_KEY_BYTES} bytes (256 bits).")


def generate_dek() -> bytes:
    """Generate a fresh 256-bit Data Encryption Key."""
    return os.urandom(_KEY_BYTES)


def _dek_aad(*, key_id: str, scope: str, project_id: str | None) -> bytes:
    if not key_id or not scope:
        raise CryptoError("key_id and scope must be non-empty.")
    proj = project_id or "global"
    return f"bl-dek-wrap|v1|{key_id}|{scope}|{proj}".encode("utf-8")


def encrypt_field(dek: bytes, plaintext: bytes, *, aad: bytes) -> bytes:
    """Encrypt bytes with AES-256-GCM, returning BL1 || nonce(12) || ciphertext+tag."""
    _require_key(dek, "DEK")
    if not isinstance(plaintext, (bytes, bytearray)):
        raise CryptoError("plaintext must be bytes.")
    if not isinstance(aad, (bytes, bytearray)) or len(aad) == 0:
        raise CryptoError("aad must be non-empty bytes.")
    nonce = os.urandom(_NONCE_BYTES)
    ct = AESGCM(bytes(dek)).encrypt(nonce, bytes(plaintext), bytes(aad))
    return _FORMAT_PREFIX + nonce + ct


def decrypt_field(dek: bytes, blob: bytes, *, aad: bytes) -> bytes:
    """Decrypt bytes produced by encrypt_field; fails closed on any tamper or AAD mismatch."""
    _require_key(dek, "DEK")
    if not isinstance(aad, (bytes, bytearray)) or len(aad) == 0:
        raise CryptoError("aad must be non-empty bytes.")
    min_len = len(_FORMAT_PREFIX) + _NONCE_BYTES + _TAG_BYTES
    if not isinstance(blob, (bytes, bytearray)) or len(blob) < min_len:
        raise CryptoError("Encrypted payload is truncated or malformed.")
    data = bytes(blob)
    if not data.startswith(_FORMAT_PREFIX):
        raise CryptoError("Unsupported ciphertext format prefix.")
    offset = len(_FORMAT_PREFIX)
    nonce = data[offset : offset + _NONCE_BYTES]
    ct = data[offset + _NONCE_BYTES :]
    try:
        return AESGCM(bytes(dek)).decrypt(nonce, ct, bytes(aad))
    except InvalidTag as exc:
        raise CryptoError("Decryption failed: authentication tag mismatch.") from exc


def wrap_dek(
    kek: bytes,
    dek: bytes,
    *,
    key_id: str,
    scope: str,
    project_id: str | None = None,
) -> bytes:
    """Wrap a 256-bit DEK with the 256-bit KEK using AES-256-GCM and scope-bound AAD."""
    _require_key(kek, "KEK")
    _require_key(dek, "DEK")
    aad = _dek_aad(key_id=key_id, scope=scope, project_id=project_id)
    return encrypt_field(kek, dek, aad=aad)


def unwrap_dek(
    kek: bytes,
    wrapped_dek: bytes,
    *,
    key_id: str,
    scope: str,
    project_id: str | None = None,
) -> bytes:
    """Unwrap a DEK previously wrapped by wrap_dek; fails closed if metadata differs."""
    _require_key(kek, "KEK")
    aad = _dek_aad(key_id=key_id, scope=scope, project_id=project_id)
    dek = decrypt_field(kek, wrapped_dek, aad=aad)
    _require_key(dek, "Unwrapped DEK")
    return dek
