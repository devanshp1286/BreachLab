"""Argon2id password hashing matching SPEC.md (m=64 MiB, t=3, p=1)."""

from __future__ import annotations

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

PASSWORD_MIN_LEN = 12
PASSWORD_MAX_LEN = 128

_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MiB
    parallelism=1,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

# Precomputed valid Argon2id hash (m=64 MiB, t=3, p=1) of random bytes for timing equalization.
_DUMMY_HASH = _HASHER.hash("breachlab-dummy-timing-equalization-placeholder-value-not-a-real-user-pw")


class PasswordPolicyError(ValueError):
    """Raised when a password violates length policy."""


def validate_password_policy(password: str) -> None:
    if not isinstance(password, str):
        raise PasswordPolicyError("Password must be a string.")
    if len(password) < PASSWORD_MIN_LEN:
        raise PasswordPolicyError(f"Password must be at least {PASSWORD_MIN_LEN} characters.")
    if len(password) > PASSWORD_MAX_LEN:
        raise PasswordPolicyError(f"Password must not exceed {PASSWORD_MAX_LEN} characters.")


def hash_password(password: str) -> str:
    validate_password_policy(password)
    return _HASHER.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    if not password_hash or not isinstance(password, str) or len(password) > PASSWORD_MAX_LEN:
        return False
    try:
        return bool(_HASHER.verify(password_hash, password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    try:
        return _HASHER.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


def dummy_verify(password: str) -> None:
    """Run Argon2id verification against a dummy hash to equalize unknown-user latency."""
    verify_password(_DUMMY_HASH, password if isinstance(password, str) else "")
