"""Encrypted, UUID-keyed, symlink-safe authorization evidence storage (Task 11)."""

from __future__ import annotations

import hashlib
import os
import re
import stat
import uuid
from pathlib import Path

from sqlalchemy import Connection, text

from app.crypto.envelope import CryptoError, decrypt_field, encrypt_field, generate_dek, unwrap_dek, wrap_dek
from app.schemas.errors import AppError

MAX_EVIDENCE_FILE_BYTES = 10 * 1024 * 1024  # 10 MB
MAX_EVIDENCE_FILES_PER_AUTHZ = 5
ALLOWED_EVIDENCE_MIMES = frozenset({"application/pdf", "image/png", "image/jpeg", "text/plain"})

_PROJECT_DEK_LOCK_NS = 782341005
_PDF_VERSION_RE = re.compile(rb"\A%PDF-[12]\.[0-9]")
_DRIVE_LETTER_RE = re.compile(r"\A[A-Za-z]:")
_ENCODED_TRAVERSAL_RE = re.compile(r"%(?:2f|5c|00|2e)", re.IGNORECASE)

_EXTENSION_MIME_MAP = {
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".txt": "text/plain",
}
_FORBIDDEN_TEXT_PREFIXES = (
    b"%PDF-",
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"\x7fELF",
    b"MZ",
    b"#!",
    b"RIFF",
    b"\x1f\x8b",
)


def _evidence_aad(
    *,
    project_id: uuid.UUID,
    authz_id: uuid.UUID,
    evidence_id: uuid.UUID,
    storage_key: uuid.UUID,
    sha256_hex: str,
) -> bytes:
    return f"project|{project_id}|authz|{authz_id}|evidence|{evidence_id}|{storage_key}|{sha256_hex}".encode("utf-8")


def sanitize_evidence_filename(raw_name: str | None) -> str:
    """Strictly validate an uploaded evidence filename; reject path tricks fail-closed."""
    if not isinstance(raw_name, str) or not raw_name:
        raise AppError(422, "INVALID_FILENAME", "Evidence filename is required.")
    if len(raw_name) > 255:
        raise AppError(422, "INVALID_FILENAME", "Evidence filename exceeds 255 characters.")
    if raw_name != raw_name.strip():
        raise AppError(422, "INVALID_FILENAME", "Evidence filename must not have leading or trailing whitespace.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_name):
        raise AppError(422, "INVALID_FILENAME", "Evidence filename contains control characters.")
    if "/" in raw_name or "\\" in raw_name or ".." in raw_name or _DRIVE_LETTER_RE.match(raw_name):
        raise AppError(422, "INVALID_FILENAME", "Evidence filename must not contain path separators or traversal.")
    if _ENCODED_TRAVERSAL_RE.search(raw_name):
        raise AppError(422, "INVALID_FILENAME", "Evidence filename must not contain encoded path characters.")
    if raw_name.startswith(".") or raw_name.endswith("."):
        raise AppError(422, "INVALID_FILENAME", "Evidence filename must not start or end with a dot.")
    if raw_name in {".", ".."}:
        raise AppError(422, "INVALID_FILENAME", "Invalid evidence filename.")
    return raw_name


def _is_safe_plain_text(data: bytes) -> bool:
    if b"\x00" in data:
        return False
    try:
        decoded = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    for ch in decoded:
        code = ord(ch)
        if code < 0x20 and ch not in ("\t", "\r", "\n"):
            return False
        if code == 0x7F:
            return False
    for prefix in _FORBIDDEN_TEXT_PREFIXES:
        if data.startswith(prefix):
            return False
    head_low = data.lstrip()[:64].lower()
    if head_low.startswith((b"<!doctype html", b"<html", b"<script", b"<?xml", b"<svg", b"<?php")):
        return False
    return True


def verify_evidence_magic_bytes(
    data: bytes,
    *,
    filename: str,
    declared_content_type: str | None = None,
) -> str:
    """Detect and strictly validate evidence MIME type by magic bytes (SPEC.md §5.1)."""
    if not data:
        raise AppError(422, "VALIDATION_ERROR", "Evidence file must not be empty.")
    if len(data) > MAX_EVIDENCE_FILE_BYTES:
        raise AppError(413, "PAYLOAD_TOO_LARGE", "Evidence file exceeds the 10 MB limit.")

    detected: str | None = None
    if _PDF_VERSION_RE.match(data):
        detected = "application/pdf"
    elif data.startswith(b"\x89PNG\r\n\x1a\n"):
        detected = "image/png"
    elif data.startswith(b"\xff\xd8\xff"):
        detected = "image/jpeg"
    elif _is_safe_plain_text(data):
        detected = "text/plain"

    if detected is None or detected not in ALLOWED_EVIDENCE_MIMES:
        raise AppError(
            422,
            "EVIDENCE_INVALID_TYPE",
            "Evidence file content does not match an allowed type (PDF, PNG, JPEG, or plain text).",
        )

    if declared_content_type:
        norm_ct = declared_content_type.split(";", 1)[0].strip().lower()
        if norm_ct and norm_ct != "application/octet-stream" and norm_ct != detected:
            raise AppError(
                422,
                "EVIDENCE_INVALID_TYPE",
                "Declared Content-Type does not match detected file magic bytes.",
            )

    ext = Path(filename).suffix.lower()
    if ext:
        expected_mime = _EXTENSION_MIME_MAP.get(ext)
        if expected_mime is None or expected_mime != detected:
            raise AppError(
                422,
                "EVIDENCE_INVALID_TYPE",
                "Filename extension does not match detected file magic bytes.",
            )
    return detected


def _acquire_project_dek_lock(conn: Connection, project_id: uuid.UUID) -> None:
    subkey = int.from_bytes(project_id.bytes[:4], byteorder="big", signed=True)
    conn.execute(
        text("SELECT pg_catalog.pg_advisory_xact_lock(:ns, :sk)"),
        {"ns": _PROJECT_DEK_LOCK_NS, "sk": subkey},
    )


def _select_active_project_dek(conn: Connection, kek: bytes, project_id: uuid.UUID) -> tuple[str, bytes] | None:
    row = conn.execute(
        text(
            """
            SELECT key_id, wrapped_dek
              FROM public.encryption_keys
             WHERE scope = 'project'
               AND project_id = CAST(:pid AS pg_catalog.uuid)
               AND status = 'active'
             ORDER BY created_at DESC
             LIMIT 1
            """
        ),
        {"pid": str(project_id)},
    ).one_or_none()
    if row is not None and row.wrapped_dek is not None:
        key_id = str(row.key_id)
        try:
            return key_id, unwrap_dek(
                kek,
                bytes(row.wrapped_dek),
                key_id=key_id,
                scope="project",
                project_id=str(project_id),
            )
        except CryptoError as exc:
            raise AppError(503, "SERVICE_UNAVAILABLE", "Project encryption key could not be unwrapped.", retryable=True) from exc
    return None


def get_or_create_project_dek(conn: Connection, kek: bytes, project_id: uuid.UUID) -> tuple[str, bytes]:
    """Return active per-project DEK (lock-free fast path once created; atomic advisory lock on creation)."""
    existing = _select_active_project_dek(conn, kek, project_id)
    if existing is not None:
        return existing

    _acquire_project_dek_lock(conn, project_id)
    existing = _select_active_project_dek(conn, kek, project_id)
    if existing is not None:
        return existing

    key_id = f"proj-dek-{project_id}-{uuid.uuid4().hex[:12]}"
    dek = generate_dek()
    wrapped = wrap_dek(kek, dek, key_id=key_id, scope="project", project_id=str(project_id))
    conn.execute(
        text(
            """
            INSERT INTO public.encryption_keys (key_id, scope, project_id, wrapped_dek, algorithm, status)
            VALUES (
                CAST(:kid AS pg_catalog.text),
                'project',
                CAST(:pid AS pg_catalog.uuid),
                CAST(:wrapped AS pg_catalog.bytea),
                'AES-256-GCM',
                'active'
            )
            """
        ),
        {"kid": key_id, "pid": str(project_id), "wrapped": wrapped},
    )
    return key_id, dek


def load_project_dek(conn: Connection, kek: bytes, project_id: uuid.UUID, key_id: str) -> bytes:
    """Unwrap an active or rotated project DEK belonging strictly to project_id."""
    row = conn.execute(
        text(
            """
            SELECT wrapped_dek
              FROM public.encryption_keys
             WHERE key_id = CAST(:kid AS pg_catalog.text)
               AND scope = 'project'
               AND project_id = CAST(:pid AS pg_catalog.uuid)
               AND status IN ('active', 'rotated')
            """
        ),
        {"kid": key_id, "pid": str(project_id)},
    ).one_or_none()
    if row is None or row.wrapped_dek is None:
        raise AppError(503, "SERVICE_UNAVAILABLE", "Project encryption key is unavailable.", retryable=True)
    try:
        return unwrap_dek(kek, bytes(row.wrapped_dek), key_id=key_id, scope="project", project_id=str(project_id))
    except CryptoError as exc:
        raise AppError(503, "SERVICE_UNAVAILABLE", "Project encryption key could not be unwrapped.", retryable=True) from exc


def _ensure_safe_dir(path: Path) -> None:
    if path.exists():
        st = os.lstat(path)
        if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
            raise AppError(503, "STORAGE_UNAVAILABLE", "Evidence storage directory is invalid.", retryable=True)
        return
    try:
        path.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)
    except OSError as exc:
        raise AppError(503, "STORAGE_UNAVAILABLE", "Evidence storage directory is unavailable.", retryable=True) from exc


def _fsync_dir(path: Path) -> None:
    dir_fd = -1
    try:
        dir_fd = os.open(str(path), os.O_RDONLY)
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        if dir_fd >= 0:
            os.close(dir_fd)


def _blob_path(base_dir: Path, project_id: uuid.UUID, storage_key: uuid.UUID) -> tuple[Path, Path]:
    base_real = Path(os.path.realpath(base_dir))
    proj_dir = base_real / str(project_id)
    blob_path = proj_dir / f"{storage_key}.bin"
    if not blob_path.resolve().is_relative_to(base_real):
        raise AppError(500, "INTERNAL_ERROR", "Resolved evidence storage path escaped storage root.")
    return proj_dir, blob_path


def write_encrypted_evidence_blob(
    base_dir: Path,
    *,
    project_id: uuid.UUID,
    authz_id: uuid.UUID,
    evidence_id: uuid.UUID,
    storage_key: uuid.UUID,
    sha256_hex: str,
    dek: bytes,
    plaintext: bytes,
) -> Path:
    """Encrypt evidence with AES-256-GCM and write exclusively (O_EXCL|O_NOFOLLOW) under UUID path."""
    _ensure_safe_dir(base_dir)
    proj_dir, blob_path = _blob_path(base_dir, project_id, storage_key)
    _ensure_safe_dir(proj_dir)

    aad = _evidence_aad(
        project_id=project_id,
        authz_id=authz_id,
        evidence_id=evidence_id,
        storage_key=storage_key,
        sha256_hex=sha256_hex,
    )
    ciphertext = encrypt_field(dek, plaintext, aad=aad)

    fd = -1
    try:
        fd = os.open(str(blob_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        view = memoryview(ciphertext)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("Short write to evidence blob.")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        _fsync_dir(proj_dir)
        return blob_path
    except OSError as exc:
        if fd >= 0:
            os.close(fd)
        delete_evidence_blob_if_exists(blob_path)
        raise AppError(503, "STORAGE_UNAVAILABLE", "Failed to store encrypted evidence blob.", retryable=True) from exc


def read_encrypted_evidence_blob(
    base_dir: Path,
    *,
    project_id: uuid.UUID,
    authz_id: uuid.UUID,
    evidence_id: uuid.UUID,
    storage_key: uuid.UUID,
    sha256_hex: str,
    dek: bytes,
) -> bytes:
    """Read, decrypt, and integrity-verify an immutable encrypted evidence blob."""
    _ensure_safe_dir(base_dir)
    proj_dir, blob_path = _blob_path(base_dir, project_id, storage_key)
    if proj_dir.exists() and stat.S_ISLNK(os.lstat(proj_dir).st_mode):
        raise AppError(503, "STORAGE_UNAVAILABLE", "Evidence project directory is invalid.", retryable=True)

    fd = -1
    try:
        fd = os.open(str(blob_path), os.O_RDONLY | os.O_NOFOLLOW)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AppError(503, "STORAGE_UNAVAILABLE", "Evidence blob is not a regular file.", retryable=True)
        chunks: list[bytes] = []
        total = 0
        max_ct = MAX_EVIDENCE_FILE_BYTES + 1024
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_ct:
                raise AppError(503, "STORAGE_UNAVAILABLE", "Evidence blob exceeds expected maximum size.", retryable=True)
            chunks.append(chunk)
    except AppError:
        raise
    except OSError as exc:
        raise AppError(503, "STORAGE_UNAVAILABLE", "Encrypted evidence blob could not be read.", retryable=True) from exc
    finally:
        if fd >= 0:
            os.close(fd)

    aad = _evidence_aad(
        project_id=project_id,
        authz_id=authz_id,
        evidence_id=evidence_id,
        storage_key=storage_key,
        sha256_hex=sha256_hex,
    )
    try:
        plaintext = decrypt_field(dek, b"".join(chunks), aad=aad)
    except CryptoError as exc:
        raise AppError(503, "STORAGE_UNAVAILABLE", "Evidence integrity verification failed.", retryable=True) from exc

    if hashlib.sha256(plaintext).hexdigest() != sha256_hex.strip().lower():
        raise AppError(503, "STORAGE_UNAVAILABLE", "Evidence content hash mismatch.", retryable=True)
    return plaintext


def delete_evidence_blob_if_exists(blob_path: Path | None) -> None:
    """Cleanup helper strictly for rollback of uncommitted uploads (never exposed via API)."""
    if blob_path is None:
        return
    try:
        st = os.lstat(blob_path)
        if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
            blob_path.unlink()
            _fsync_dir(blob_path.parent)
    except OSError:
        pass
