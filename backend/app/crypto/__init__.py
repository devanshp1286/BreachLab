"""Cryptographic primitives for BreachLab (envelope AES-256-GCM, Argon2id, TOTP, HMAC/tokens)."""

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
from app.crypto.totp import (
    RECOVERY_CODE_COUNT,
    TOTP_PERIOD_SECONDS,
    build_otpauth_uri,
    current_totp_step,
    generate_recovery_codes,
    generate_totp_secret,
    match_totp_step,
    normalize_recovery_code,
    totp_code_for_step,
)

__all__ = [
    "CryptoError",
    "PASSWORD_MAX_LEN",
    "PASSWORD_MIN_LEN",
    "PasswordPolicyError",
    "RECOVERY_CODE_COUNT",
    "TOTP_PERIOD_SECONDS",
    "build_otpauth_uri",
    "current_totp_step",
    "decrypt_field",
    "dummy_verify",
    "encrypt_field",
    "generate_dek",
    "generate_opaque_token",
    "generate_recovery_codes",
    "generate_totp_secret",
    "hash_password",
    "hash_token",
    "hmac_sha256_hex",
    "match_totp_step",
    "needs_rehash",
    "normalize_recovery_code",
    "sha256_hex",
    "totp_code_for_step",
    "unwrap_dek",
    "validate_password_policy",
    "verify_hmac_sha256",
    "verify_password",
    "wrap_dek",
]
