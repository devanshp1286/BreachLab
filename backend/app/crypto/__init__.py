"""Cryptographic primitives for BreachLab (envelope AES-256-GCM, Argon2id, HMAC/tokens)."""

from app.crypto.envelope import (
    CryptoError,
    decrypt_field,
    encrypt_field,
    generate_dek,
    unwrap_dek,
    wrap_dek,
)
from app.crypto.passwords import (
    PASSWORD_MAX_LEN,
    PASSWORD_MIN_LEN,
    PasswordPolicyError,
    dummy_verify,
    hash_password,
    needs_rehash,
    validate_password_policy,
    verify_password,
)
from app.crypto.tokens import (
    generate_opaque_token,
    hash_token,
    hmac_sha256_hex,
    sha256_hex,
    verify_hmac_sha256,
)

__all__ = [
    "CryptoError",
    "PASSWORD_MAX_LEN",
    "PASSWORD_MIN_LEN",
    "PasswordPolicyError",
    "decrypt_field",
    "dummy_verify",
    "encrypt_field",
    "generate_dek",
    "generate_opaque_token",
    "hash_password",
    "hash_token",
    "hmac_sha256_hex",
    "needs_rehash",
    "sha256_hex",
    "unwrap_dek",
    "validate_password_policy",
    "verify_hmac_sha256",
    "verify_password",
    "wrap_dek",
]
