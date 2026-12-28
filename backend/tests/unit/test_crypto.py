"""Unit tests for BreachLab Task 2 cryptographic primitives."""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.crypto import (  # noqa: E402
    CryptoError,
    PasswordPolicyError,
    decrypt_field,
    dummy_verify,
    encrypt_field,
    generate_dek,
    generate_opaque_token,
    hash_password,
    hash_token,
    hmac_sha256_hex,
    needs_rehash,
    sha256_hex,
    unwrap_dek,
    validate_password_policy,
    verify_hmac_sha256,
    verify_password,
    wrap_dek,
)


class EnvelopeCryptoTests(unittest.TestCase):
    def test_encrypt_decrypt_roundtrip_and_aad_binding(self) -> None:
        dek = generate_dek()
        aad = b"proj-1|user_mfa|user-1|totp"
        ct1 = encrypt_field(dek, b"JBSWY3DPEHPK3PXP", aad=aad)
        ct2 = encrypt_field(dek, b"JBSWY3DPEHPK3PXP", aad=aad)
        self.assertNotEqual(ct1, ct2)  # fresh random nonce
        self.assertEqual(decrypt_field(dek, ct1, aad=aad), b"JBSWY3DPEHPK3PXP")

        with self.assertRaises(CryptoError):
            decrypt_field(dek, ct1, aad=b"proj-2|user_mfa|user-1|totp")

        with self.assertRaises(CryptoError):
            decrypt_field(generate_dek(), ct1, aad=aad)

        tampered = bytearray(ct1)
        tampered[-1] ^= 0x01
        with self.assertRaises(CryptoError):
            decrypt_field(dek, bytes(tampered), aad=aad)

        with self.assertRaises(CryptoError):
            decrypt_field(dek, ct1[:10], aad=aad)

        with self.assertRaises(CryptoError):
            encrypt_field(b"short", b"x", aad=aad)

        with self.assertRaises(CryptoError):
            encrypt_field(dek, b"x", aad=b"")

    def test_wrap_unwrap_dek_scope_binding(self) -> None:
        kek = os.urandom(32)
        dek = generate_dek()
        wrapped = wrap_dek(kek, dek, key_id="k1", scope="project", project_id="proj-a")
        self.assertNotEqual(wrapped, dek)
        self.assertEqual(unwrap_dek(kek, wrapped, key_id="k1", scope="project", project_id="proj-a"), dek)

        with self.assertRaises(CryptoError):
            unwrap_dek(kek, wrapped, key_id="k1", scope="project", project_id="proj-b")
        with self.assertRaises(CryptoError):
            unwrap_dek(kek, wrapped, key_id="k2", scope="project", project_id="proj-a")
        with self.assertRaises(CryptoError):
            unwrap_dek(os.urandom(32), wrapped, key_id="k1", scope="project", project_id="proj-a")


class PasswordAndTokenTests(unittest.TestCase):
    def test_argon2id_params_and_policy(self) -> None:
        pw = "correct horse battery staple"
        pw_hash = hash_password(pw)
        self.assertTrue(pw_hash.startswith("$argon2id$v=19$m=65536,t=3,p=1$"))
        self.assertTrue(verify_password(pw_hash, pw))
        self.assertFalse(verify_password(pw_hash, "wrong password value"))
        self.assertFalse(verify_password("not-a-hash", pw))
        self.assertFalse(needs_rehash(pw_hash))
        dummy_verify("some-attempt")

        with self.assertRaises(PasswordPolicyError):
            validate_password_policy("short12345")
        with self.assertRaises(PasswordPolicyError):
            validate_password_policy("a" * 129)

    def test_tokens_and_hmac(self) -> None:
        tok = generate_opaque_token(32)
        self.assertGreaterEqual(len(tok), 43)  # base64url of 256 bits
        salt = os.urandom(32)
        h1 = hash_token(tok, salt)
        self.assertEqual(len(h1), 64)
        self.assertNotEqual(h1, tok)
        self.assertNotEqual(h1, hash_token(tok, os.urandom(32)))
        self.assertEqual(len(sha256_hex(b"hello")), 64)

        with self.assertRaises(ValueError):
            generate_opaque_token(16)

        key = os.urandom(32)
        sig = hmac_sha256_hex(key, b"checkpoint")
        self.assertTrue(verify_hmac_sha256(key, b"checkpoint", sig))
        self.assertFalse(verify_hmac_sha256(key, b"checkpoint!", sig))
        self.assertFalse(verify_hmac_sha256(os.urandom(32), b"checkpoint", sig))


if __name__ == "__main__":
    unittest.main()
