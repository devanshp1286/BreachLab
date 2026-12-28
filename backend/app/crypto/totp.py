"""RFC 6238 TOTP and single-use recovery code helpers (stdlib only)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

TOTP_PERIOD_SECONDS = 30
TOTP_DIGITS = 6
TOTP_DEFAULT_SKEW = 1
RECOVERY_CODE_COUNT = 10
RECOVERY_CODE_ENTROPY_BYTES = 10  # 80 bits


def generate_totp_secret(num_bytes: int = 20) -> str:
    """Generate a Base32-encoded TOTP secret (>= 160 bits)."""
    if num_bytes < 20:
        raise ValueError("TOTP secret must be at least 20 bytes (160 bits).")
    return base64.b32encode(secrets.token_bytes(num_bytes)).decode("ascii").rstrip("=")


def _decode_b32(secret_b32: str) -> bytes:
    cleaned = secret_b32.strip().replace(" ", "").upper()
    pad_len = (-len(cleaned)) % 8
    return base64.b32decode(cleaned + ("=" * pad_len), casefold=True)


def totp_code_for_step(secret_b32: str, step: int, *, digits: int = TOTP_DIGITS) -> str:
    key = _decode_b32(secret_b32)
    counter = struct.pack(">Q", int(step))
    digest = hmac.new(key, counter, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    otp = binary % (10**digits)
    return str(otp).zfill(digits)


def current_totp_step(now_unix: float | None = None) -> int:
    ts = time.time() if now_unix is None else float(now_unix)
    return int(ts // TOTP_PERIOD_SECONDS)


def match_totp_step(
    secret_b32: str,
    code: str,
    *,
    now_unix: float | None = None,
    skew: int = TOTP_DEFAULT_SKEW,
) -> int | None:
    """Return the matched integer time step within +-skew using constant-time compare, else None."""
    if not isinstance(code, str):
        return None
    normalized = code.strip()
    if len(normalized) != TOTP_DIGITS or not normalized.isdigit():
        return None
    base_step = current_totp_step(now_unix)
    matched: int | None = None
    for delta in range(-skew, skew + 1):
        step = base_step + delta
        if step < 0:
            continue
        expected = totp_code_for_step(secret_b32, step)
        if hmac.compare_digest(expected, normalized):
            matched = step
    return matched


def build_otpauth_uri(secret_b32: str, email: str, *, issuer: str = "BreachLab") -> str:
    label = quote(f"{issuer}:{email}", safe=":")
    return (
        f"otpauth://totp/{label}"
        f"?secret={quote(secret_b32, safe='')}"
        f"&issuer={quote(issuer, safe='')}"
        f"&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD_SECONDS}"
    )


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    """Generate `count` single-use recovery codes with 80 bits of entropy each."""
    codes: list[str] = []
    for _ in range(count):
        raw = base64.b32encode(secrets.token_bytes(RECOVERY_CODE_ENTROPY_BYTES)).decode("ascii").rstrip("=")
        # 16 Base32 chars formatted as XXXX-XXXX-XXXX-XXXX.
        codes.append("-".join(raw[i : i + 4] for i in range(0, len(raw), 4)))
    return codes


def normalize_recovery_code(code: str) -> str:
    return "".join(ch for ch in code.strip().upper() if ch.isalnum())
