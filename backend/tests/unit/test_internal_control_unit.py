"""Unit tests for Phase 2 Task 5 internal control-plane guards, limits, and blob storage."""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import tempfile
import unittest
import uuid
from pathlib import Path

from app.internal_main import _SecretScrubbingFilter, _body_limit_for_path
from app.schemas.errors import AppError
from app.services.internal_control import (
    PROXY_ALLOWED_ABORT_TRIGGERS,
    PROXY_ALLOWED_AUDIT_ACTIONS,
    _decode_b64_bounded,
)
from app.storage.history import (
    INLINE_BLOB_MAX_BYTES,
    MAX_HISTORY_BLOB_BYTES,
    MAX_WS_BLOB_BYTES,
    _history_aad,
    _ws_aad,
    encrypt_inline_history_blob,
    encrypt_inline_ws_blob,
    read_encrypted_history_blob,
    write_encrypted_history_blob,
    write_encrypted_ws_blob,
    write_packed_history_blobs,
)
from app.crypto.envelope import CryptoError, decrypt_field


class InternalControlUnitTests(unittest.TestCase):
    def test_body_limits_per_path_and_default(self) -> None:
        self.assertEqual(_body_limit_for_path("/internal/v1/history"), 30 * 1024 * 1024)
        self.assertEqual(_body_limit_for_path("/internal/v1/intercept/items"), 15 * 1024 * 1024)
        self.assertEqual(_body_limit_for_path("/internal/v1/ws-messages"), 2 * 1024 * 1024)
        self.assertEqual(_body_limit_for_path("/internal/v1/audit"), 64 * 1024)
        self.assertEqual(_body_limit_for_path("/internal/v1/abort-acks"), 16 * 1024)
        self.assertEqual(_body_limit_for_path("/internal/v1/auth/verify"), 4 * 1024)
        self.assertEqual(_body_limit_for_path("/internal/v1/policy"), 4 * 1024)
        self.assertEqual(_body_limit_for_path("/internal/v1/projects/00000000-0000-0000-0000-000000000001/ca-material"), 4 * 1024)
        self.assertEqual(_body_limit_for_path("/internal/v1/unknown"), 64 * 1024)

    def test_decode_b64_bounded_rejects_oversized_and_invalid(self) -> None:
        self.assertEqual(_decode_b64_bounded(None, max_bytes=16, field_name="f"), b"")
        self.assertEqual(_decode_b64_bounded(base64.b64encode(b"ok").decode(), max_bytes=16, field_name="f"), b"ok")
        with self.assertRaises(AppError) as ctx_bad:
            _decode_b64_bounded("!!!not-base64!!!", max_bytes=16, field_name="f")
        self.assertEqual(ctx_bad.exception.status_code, 422)
        with self.assertRaises(AppError) as ctx_big:
            _decode_b64_bounded(base64.b64encode(b"x" * 17).decode(), max_bytes=16, field_name="f")
        self.assertEqual(ctx_big.exception.status_code, 413)

    def test_audit_and_abort_allowlists_block_privileged_spoofing(self) -> None:
        for forbidden in (
            "auth.login_success",
            "auth.offline_mfa_reset",
            "ca.key_released",
            "ca.rotated",
            "scope.widened",
            "stop_all.engaged",
            "stop_all.resumed",
            "project.deleted",
        ):
            self.assertNotIn(forbidden, PROXY_ALLOWED_AUDIT_ACTIONS)
        self.assertIn("egress.blocked", PROXY_ALLOWED_AUDIT_ACTIONS)
        self.assertIn("stop_all_global", PROXY_ALLOWED_ABORT_TRIGGERS)

    def test_secret_scrubbing_filter_redacts_pem_private_key(self) -> None:
        flt = _SecretScrubbingFilter()
        rec = logging.LogRecord(
            name="breachlab.internal_api",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg=f"leaked {'-' * 5}BEGIN PRIVATE KEY{'-' * 5}\nMIIBVQIBADANBgkqhkiG9w0BAQ\n{'-' * 5}END PRIVATE KEY{'-' * 5}",
            args=(),
            exc_info=None,
        )
        self.assertTrue(flt.filter(rec))
        rendered = rec.getMessage()
        self.assertNotIn("MIIBVQIBADANBgkqhkiG9w0BAQ", rendered)
        self.assertIn("[REDACTED:private_key]", rendered)

    def test_encrypted_history_and_ws_blobs_aad_bound_and_capped(self) -> None:
        dek = os.urandom(32)
        pid_a = uuid.uuid4()
        pid_b = uuid.uuid4()
        hid = uuid.uuid4()
        plaintext = b"GET /secret HTTP/1.1\r\nAuthorization: Bearer topsecret\r\n\r\n"
        sha = hashlib.sha256(plaintext).hexdigest()

        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            bk, path, enc_len = write_encrypted_history_blob(
                base, project_id=pid_a, history_id=hid, part="request", dek=dek, plaintext=plaintext
            )
            self.assertTrue(path.exists())
            self.assertEqual(enc_len, path.stat().st_size)
            self.assertNotIn(b"topsecret", path.read_bytes())
            self.assertEqual(
                read_encrypted_history_blob(
                    base, project_id=pid_a, history_id=hid, part="request", blob_key=bk, sha256_hex=sha, dek=dek
                ),
                plaintext,
            )
            # Wrong part or cross-project AAD rejected.
            with self.assertRaises(AppError):
                read_encrypted_history_blob(
                    base, project_id=pid_a, history_id=hid, part="response", blob_key=bk, sha256_hex=sha, dek=dek
                )
            with self.assertRaises(AppError):
                read_encrypted_history_blob(
                    base, project_id=pid_b, history_id=hid, part="request", blob_key=bk, sha256_hex=sha, dek=dek
                )
            # Size caps enforced.
            with self.assertRaises(AppError) as ctx_h:
                write_encrypted_history_blob(
                    base, project_id=pid_a, history_id=hid, part="request", dek=dek, plaintext=b"a" * (MAX_HISTORY_BLOB_BYTES + 1)
                )
            self.assertEqual(ctx_h.exception.status_code, 413)
            with self.assertRaises(AppError) as ctx_w:
                write_encrypted_ws_blob(
                    base, project_id=pid_a, history_id=hid, msg_id=uuid.uuid4(), dek=dek, plaintext=b"a" * (MAX_WS_BLOB_BYTES + 1)
                )
            self.assertEqual(ctx_w.exception.status_code, 413)

    def test_packed_history_blobs_roundtrip_aad_and_bounds(self) -> None:
        dek = os.urandom(32)
        pid_a = uuid.uuid4()
        pid_b = uuid.uuid4()
        h1, h2 = uuid.uuid4(), uuid.uuid4()
        p1, p2 = b"req-one-secret", b"resp-two-data"
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            refs, pack_path = write_packed_history_blobs(
                base,
                project_id=pid_a,
                dek=dek,
                items=[("r1", h1, "request", p1), ("r2", h2, "response", p2)],
            )
            assert pack_path is not None and pack_path.exists()
            raw_pack = pack_path.read_bytes()
            self.assertNotIn(b"req-one-secret", raw_pack)
            self.assertNotIn(b"resp-two-data", raw_pack)
            self.assertEqual(
                read_encrypted_history_blob(
                    base, project_id=pid_a, history_id=h1, part="request", blob_key=refs["r1"][0],
                    sha256_hex=hashlib.sha256(p1).hexdigest(), dek=dek,
                ),
                p1,
            )
            self.assertEqual(
                read_encrypted_history_blob(
                    base, project_id=pid_a, history_id=h2, part="response", blob_key=refs["r2"][0],
                    sha256_hex=hashlib.sha256(p2).hexdigest(), dek=dek,
                ),
                p2,
            )
            # Cross-project, wrong history_id, and tampered slice bounds rejected.
            with self.assertRaises(AppError):
                read_encrypted_history_blob(
                    base, project_id=pid_b, history_id=h1, part="request", blob_key=refs["r1"][0],
                    sha256_hex=hashlib.sha256(p1).hexdigest(), dek=dek,
                )
            with self.assertRaises(AppError):
                read_encrypted_history_blob(
                    base, project_id=pid_a, history_id=h2, part="request", blob_key=refs["r1"][0],
                    sha256_hex=hashlib.sha256(p1).hexdigest(), dek=dek,
                )
            parts = refs["r1"][0].split(":")
            bad_ref = f"pack:{parts[1]}:{parts[2]}:{int(parts[3]) + 9999}:{parts[4]}"
            with self.assertRaises(AppError):
                read_encrypted_history_blob(
                    base, project_id=pid_a, history_id=h1, part="request", blob_key=bad_ref,
                    sha256_hex=hashlib.sha256(p1).hexdigest(), dek=dek,
                )

    def test_inline_history_and_ws_blobs_aad_and_64kb_cap(self) -> None:
        dek = os.urandom(32)
        pid_a, pid_b, hid, msg_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        h_pt = b"inline-http-secret"
        w_pt = b"inline-ws-secret"

        h_bk, h_ct = encrypt_inline_history_blob(
            project_id=pid_a, history_id=hid, part="request", dek=dek, plaintext=h_pt
        )
        self.assertTrue(h_bk.startswith("inline:"))
        h_uuid = uuid.UUID(h_bk.split(":", 1)[1])
        self.assertNotIn(h_pt, h_ct)
        self.assertEqual(
            decrypt_field(
                dek,
                h_ct,
                aad=_history_aad(
                    project_id=pid_a,
                    history_id=hid,
                    part="request",
                    blob_key=h_uuid,
                    sha256_hex=hashlib.sha256(h_pt).hexdigest(),
                ),
            ),
            h_pt,
        )
        with self.assertRaises(CryptoError):
            decrypt_field(
                dek,
                h_ct,
                aad=_history_aad(
                    project_id=pid_b,
                    history_id=hid,
                    part="request",
                    blob_key=h_uuid,
                    sha256_hex=hashlib.sha256(h_pt).hexdigest(),
                ),
            )
        with self.assertRaises(ValueError):
            encrypt_inline_history_blob(
                project_id=pid_a,
                history_id=hid,
                part="request",
                dek=dek,
                plaintext=b"x" * (INLINE_BLOB_MAX_BYTES + 1),
            )

        w_bk, w_ct = encrypt_inline_ws_blob(
            project_id=pid_a, history_id=hid, msg_id=msg_id, dek=dek, plaintext=w_pt
        )
        self.assertTrue(w_bk.startswith("inline:"))
        w_uuid = uuid.UUID(w_bk.split(":", 1)[1])
        self.assertNotIn(w_pt, w_ct)
        self.assertEqual(
            decrypt_field(
                dek,
                w_ct,
                aad=_ws_aad(
                    project_id=pid_a,
                    history_id=hid,
                    msg_id=msg_id,
                    blob_key=w_uuid,
                    sha256_hex=hashlib.sha256(w_pt).hexdigest(),
                ),
            ),
            w_pt,
        )
        with self.assertRaises(CryptoError):
            decrypt_field(
                dek,
                w_ct,
                aad=_ws_aad(
                    project_id=pid_b,
                    history_id=hid,
                    msg_id=msg_id,
                    blob_key=w_uuid,
                    sha256_hex=hashlib.sha256(w_pt).hexdigest(),
                ),
            )
        with self.assertRaises(ValueError):
            encrypt_inline_ws_blob(
                project_id=pid_a,
                history_id=hid,
                msg_id=msg_id,
                dek=dek,
                plaintext=b"x" * (INLINE_BLOB_MAX_BYTES + 1),
            )


if __name__ == "__main__":
    unittest.main()
