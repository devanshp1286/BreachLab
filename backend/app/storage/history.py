"""Encrypted, UUID-keyed, symlink-safe proxy history/WS blob storage (Phase 2 Task 5)."""

from __future__ import annotations

import hashlib
import os
import stat
import uuid
from pathlib import Path

from app.crypto.envelope import CryptoError, decrypt_field, encrypt_field
from app.schemas.errors import AppError

MAX_HISTORY_BLOB_BYTES = 10 * 1024 * 1024  # 10 MB per request or response payload (SPEC.md §10.7)
INLINE_BLOB_MAX_BYTES = 64 * 1024  # <= 64 KB stored encrypted in Postgres WAL-group-committed table
MAX_WS_BLOB_BYTES = 1 * 1024 * 1024  # 1 MB per WS frame (SPEC.md §10.7)
MAX_INTERCEPT_PAYLOAD_BYTES = 10 * 1024 * 1024  # 10 MB


def encrypt_inline_history_blob(
    *,
    project_id: uuid.UUID,
    history_id: uuid.UUID,
    part: str,
    dek: bytes,
    plaintext: bytes,
) -> tuple[str, bytes]:
    """Encrypt a <= 64 KB HTTP payload with per-item AES-256-GCM AAD for atomic inline storage."""
    if part not in {"request", "response"}:
        raise ValueError("part must be 'request' or 'response'.")
    if len(plaintext) > INLINE_BLOB_MAX_BYTES:
        raise ValueError("plaintext exceeds INLINE_BLOB_MAX_BYTES.")
    item_uuid = uuid.uuid4()
    sha_hex = hashlib.sha256(plaintext).hexdigest()
    ct = encrypt_field(
        dek,
        plaintext,
        aad=_history_aad(
            project_id=project_id,
            history_id=history_id,
            part=part,
            blob_key=item_uuid,
            sha256_hex=sha_hex,
        ),
    )
    return f"inline:{item_uuid}", ct


def encrypt_inline_ws_blob(
    *,
    project_id: uuid.UUID,
    history_id: uuid.UUID,
    msg_id: uuid.UUID,
    dek: bytes,
    plaintext: bytes,
) -> tuple[str, bytes]:
    """Encrypt a <= 64 KB WebSocket frame payload with per-item AES-256-GCM AAD for inline storage."""
    if len(plaintext) > INLINE_BLOB_MAX_BYTES:
        raise ValueError("plaintext exceeds INLINE_BLOB_MAX_BYTES.")
    item_uuid = uuid.uuid4()
    sha_hex = hashlib.sha256(plaintext).hexdigest()
    ct = encrypt_field(
        dek,
        plaintext,
        aad=_ws_aad(
            project_id=project_id,
            history_id=history_id,
            msg_id=msg_id,
            blob_key=item_uuid,
            sha256_hex=sha_hex,
        ),
    )
    return f"inline:{item_uuid}", ct


def _history_aad(
    *,
    project_id: uuid.UUID,
    history_id: uuid.UUID,
    part: str,
    blob_key: uuid.UUID,
    sha256_hex: str,
) -> bytes:
    return (
        f"bl-history|v1|project|{project_id}|history|{history_id}|part|{part}|blob|{blob_key}|sha256|{sha256_hex}"
    ).encode("utf-8")


def _ws_aad(
    *,
    project_id: uuid.UUID,
    history_id: uuid.UUID,
    msg_id: uuid.UUID,
    blob_key: uuid.UUID,
    sha256_hex: str,
) -> bytes:
    return (
        f"bl-ws|v1|project|{project_id}|history|{history_id}|msg|{msg_id}|blob|{blob_key}|sha256|{sha256_hex}"
    ).encode("utf-8")


def intercept_payload_aad(*, project_id: uuid.UUID, item_id: uuid.UUID, sha256_hex: str) -> bytes:
    return f"bl-intercept|v1|project|{project_id}|item|{item_id}|sha256|{sha256_hex}".encode("utf-8")


def _ensure_safe_dir(path: Path) -> None:
    if path.exists():
        st = os.lstat(path)
        if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
            raise AppError(503, "STORAGE_UNAVAILABLE", "History storage directory is invalid.", retryable=True)
        return
    try:
        path.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)
    except OSError as exc:
        raise AppError(503, "STORAGE_UNAVAILABLE", "History storage directory is unavailable.", retryable=True) from exc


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


def _blob_path(base_dir: Path, project_id: uuid.UUID, blob_key: uuid.UUID) -> tuple[Path, Path]:
    base_real = Path(os.path.realpath(base_dir))
    proj_dir = base_real / str(project_id)
    blob_path = proj_dir / f"{blob_key}.bin"
    if not blob_path.resolve().is_relative_to(base_real):
        raise AppError(500, "INTERNAL_ERROR", "Resolved history storage path escaped storage root.")
    return proj_dir, blob_path


def _pack_path(base_dir: Path, project_id: uuid.UUID, pack_id: uuid.UUID) -> tuple[Path, Path]:
    base_real = Path(os.path.realpath(base_dir))
    proj_dir = base_real / str(project_id)
    pack_file = proj_dir / f"pack-{pack_id}.bin"
    if not pack_file.resolve().is_relative_to(base_real):
        raise AppError(500, "INTERNAL_ERROR", "Resolved history pack path escaped storage root.")
    return proj_dir, pack_file


def write_packed_encrypted_blobs(
    base_dir: Path,
    *,
    project_id: uuid.UUID,
    entries: list[tuple[str, bytes, bytes]],
) -> tuple[dict[str, tuple[str, int]], Path | None]:
    """Write multiple independently AES-256-GCM encrypted blobs into one pack file with 1 fsync.

    Each entry is (entry_id, plaintext, aad) where entry_id is caller-supplied (e.g. 'req:<uuid>').
    Returns (map entry_id -> (blob_ref, enc_len), pack_path_or_None).
    """
    if not entries:
        return {}, None
    raise NotImplementedError("Use write_packed_history_blobs or write_packed_ws_blobs.")


def _write_pack_file(
    base_dir: Path,
    *,
    project_id: uuid.UUID,
    items: list[tuple[str, uuid.UUID, bytes, bytes]],
) -> tuple[dict[str, tuple[str, int]], Path]:
    """items: list of (logical_key, item_blob_uuid, dek_unused_marker->ciphertext, ...).

    Internal helper taking (logical_key, item_blob_uuid, ciphertext).
    """
    _ensure_safe_dir(base_dir)
    pack_id = uuid.uuid4()
    proj_dir, pack_file = _pack_path(base_dir, project_id, pack_id)
    _ensure_safe_dir(proj_dir)

    refs: dict[str, tuple[str, int]] = {}
    buf = bytearray()
    for logical_key, item_uuid, ciphertext, _unused in items:
        offset = len(buf)
        length = len(ciphertext)
        buf.extend(ciphertext)
        refs[logical_key] = (f"pack:{pack_id}:{offset}:{length}:{item_uuid}", length)

    fd = -1
    try:
        fd = os.open(str(pack_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        view = memoryview(buf)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("Short write to history pack.")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        _fsync_dir(proj_dir)
        return refs, pack_file
    except OSError as exc:
        if fd >= 0:
            os.close(fd)
        delete_history_blob_if_exists(pack_file)
        raise AppError(503, "STORAGE_UNAVAILABLE", "Failed to store encrypted history pack.", retryable=True) from exc


def write_packed_history_blobs(
    base_dir: Path,
    *,
    project_id: uuid.UUID,
    dek: bytes,
    items: list[tuple[str, uuid.UUID, str, bytes]],
) -> tuple[dict[str, tuple[str, int]], Path | None]:
    """Pack multiple HTTP request/response blobs into one fsynced file with per-item AES-256-GCM AAD.

    Each item is (logical_key, history_id, part, plaintext).
    """
    packed_in: list[tuple[str, uuid.UUID, bytes, bytes]] = []
    for logical_key, history_id, part, plaintext in items:
        if part not in {"request", "response"}:
            raise ValueError("part must be 'request' or 'response'.")
        if len(plaintext) > MAX_HISTORY_BLOB_BYTES:
            raise AppError(413, "PAYLOAD_TOO_LARGE", "Traffic payload exceeds the 10 MB storage limit.")
        item_uuid = uuid.uuid4()
        sha_hex = hashlib.sha256(plaintext).hexdigest()
        ct = encrypt_field(
            dek,
            plaintext,
            aad=_history_aad(
                project_id=project_id,
                history_id=history_id,
                part=part,
                blob_key=item_uuid,
                sha256_hex=sha_hex,
            ),
        )
        packed_in.append((logical_key, item_uuid, ct, b""))
    if not packed_in:
        return {}, None
    return _write_pack_file(base_dir, project_id=project_id, items=packed_in)


def write_packed_ws_blobs(
    base_dir: Path,
    *,
    project_id: uuid.UUID,
    dek: bytes,
    items: list[tuple[str, uuid.UUID, uuid.UUID, bytes]],
) -> tuple[dict[str, tuple[str, int]], Path | None]:
    """Pack multiple WS frame blobs into one fsynced file with per-item AES-256-GCM AAD.

    Each item is (logical_key, history_id, msg_id, plaintext).
    """
    packed_in: list[tuple[str, uuid.UUID, bytes, bytes]] = []
    for logical_key, history_id, msg_id, plaintext in items:
        if len(plaintext) > MAX_WS_BLOB_BYTES:
            raise AppError(413, "PAYLOAD_TOO_LARGE", "WebSocket payload exceeds the 1 MB limit.")
        item_uuid = uuid.uuid4()
        sha_hex = hashlib.sha256(plaintext).hexdigest()
        ct = encrypt_field(
            dek,
            plaintext,
            aad=_ws_aad(
                project_id=project_id,
                history_id=history_id,
                msg_id=msg_id,
                blob_key=item_uuid,
                sha256_hex=sha_hex,
            ),
        )
        packed_in.append((logical_key, item_uuid, ct, b""))
    if not packed_in:
        return {}, None
    return _write_pack_file(base_dir, project_id=project_id, items=packed_in)


def fsync_project_dir(base_dir: Path, project_id: uuid.UUID) -> None:
    """Flush directory metadata once after writing a batch of encrypted blobs."""
    base_real = Path(os.path.realpath(base_dir))
    proj_dir = base_real / str(project_id)
    if proj_dir.is_dir():
        _fsync_dir(proj_dir)


def _write_ciphertext(
    base_dir: Path,
    project_id: uuid.UUID,
    blob_key: uuid.UUID,
    ciphertext: bytes,
    *,
    sync_dir: bool = True,
) -> tuple[Path, int]:
    _ensure_safe_dir(base_dir)
    proj_dir, blob_path = _blob_path(base_dir, project_id, blob_key)
    _ensure_safe_dir(proj_dir)

    fd = -1
    try:
        fd = os.open(str(blob_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        view = memoryview(ciphertext)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("Short write to history blob.")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1
        if sync_dir:
            _fsync_dir(proj_dir)
        return blob_path, len(ciphertext)
    except OSError as exc:
        if fd >= 0:
            os.close(fd)
        delete_history_blob_if_exists(blob_path)
        raise AppError(503, "STORAGE_UNAVAILABLE", "Failed to store encrypted traffic blob.", retryable=True) from exc


def write_encrypted_history_blob(
    base_dir: Path,
    *,
    project_id: uuid.UUID,
    history_id: uuid.UUID,
    part: str,
    dek: bytes,
    plaintext: bytes,
    sync_dir: bool = True,
) -> tuple[uuid.UUID, Path, int]:
    """Encrypt raw HTTP request or response blob with AES-256-GCM under UUID path.

    Returns (blob_key, path, encrypted_byte_count).
    """
    if part not in {"request", "response"}:
        raise ValueError("part must be 'request' or 'response'.")
    if len(plaintext) > MAX_HISTORY_BLOB_BYTES:
        raise AppError(413, "PAYLOAD_TOO_LARGE", "Traffic payload exceeds the 10 MB storage limit.")
    blob_key = uuid.uuid4()
    sha_hex = hashlib.sha256(plaintext).hexdigest()
    ciphertext = encrypt_field(
        dek,
        plaintext,
        aad=_history_aad(
            project_id=project_id,
            history_id=history_id,
            part=part,
            blob_key=blob_key,
            sha256_hex=sha_hex,
        ),
    )
    path, enc_len = _write_ciphertext(base_dir, project_id, blob_key, ciphertext, sync_dir=sync_dir)
    return blob_key, path, enc_len


def read_encrypted_history_blob(
    base_dir: Path,
    *,
    project_id: uuid.UUID,
    history_id: uuid.UUID,
    part: str,
    blob_key: uuid.UUID | str,
    sha256_hex: str,
    dek: bytes,
) -> bytes:
    """Read, decrypt, and integrity-verify a stored encrypted HTTP traffic blob (single or packed)."""
    _ensure_safe_dir(base_dir)
    key_str = str(blob_key)
    offset = 0
    expected_len: int | None = None
    aad_uuid: uuid.UUID
    if key_str.startswith("pack:"):
        parts = key_str.split(":")
        if len(parts) != 5:
            raise AppError(503, "STORAGE_UNAVAILABLE", "Malformed history pack reference.", retryable=True)
        try:
            pack_id = uuid.UUID(parts[1])
            offset = int(parts[2])
            expected_len = int(parts[3])
            aad_uuid = uuid.UUID(parts[4])
        except ValueError as exc:
            raise AppError(503, "STORAGE_UNAVAILABLE", "Malformed history pack reference.", retryable=True) from exc
        if offset < 0 or expected_len < 0 or expected_len > (MAX_HISTORY_BLOB_BYTES + 1024):
            raise AppError(503, "STORAGE_UNAVAILABLE", "History pack slice out of bounds.", retryable=True)
        proj_dir, blob_path = _pack_path(base_dir, project_id, pack_id)
    else:
        aad_uuid = uuid.UUID(key_str)
        proj_dir, blob_path = _blob_path(base_dir, project_id, aad_uuid)

    if proj_dir.exists() and stat.S_ISLNK(os.lstat(proj_dir).st_mode):
        raise AppError(503, "STORAGE_UNAVAILABLE", "History project directory is invalid.", retryable=True)

    fd = -1
    try:
        fd = os.open(str(blob_path), os.O_RDONLY | os.O_NOFOLLOW)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise AppError(503, "STORAGE_UNAVAILABLE", "History blob is not a regular file.", retryable=True)
        if expected_len is not None:
            if offset + expected_len > st.st_size:
                raise AppError(503, "STORAGE_UNAVAILABLE", "History pack slice exceeds file size.", retryable=True)
            os.lseek(fd, offset, os.SEEK_SET)
            rem = expected_len
            chunks: list[bytes] = []
            while rem > 0:
                chunk = os.read(fd, min(65536, rem))
                if not chunk:
                    raise AppError(503, "STORAGE_UNAVAILABLE", "Unexpected EOF in history pack.", retryable=True)
                chunks.append(chunk)
                rem -= len(chunk)
        else:
            chunks = []
            total = 0
            max_ct = MAX_HISTORY_BLOB_BYTES + 1024
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_ct:
                    raise AppError(503, "STORAGE_UNAVAILABLE", "History blob exceeds maximum expected size.", retryable=True)
                chunks.append(chunk)
    except AppError:
        raise
    except OSError as exc:
        raise AppError(503, "STORAGE_UNAVAILABLE", "Encrypted history blob could not be read.", retryable=True) from exc
    finally:
        if fd >= 0:
            os.close(fd)

    try:
        plaintext = decrypt_field(
            dek,
            b"".join(chunks),
            aad=_history_aad(
                project_id=project_id,
                history_id=history_id,
                part=part,
                blob_key=aad_uuid,
                sha256_hex=sha256_hex,
            ),
        )
    except CryptoError as exc:
        raise AppError(503, "STORAGE_UNAVAILABLE", "History blob integrity verification failed.", retryable=True) from exc
    if hashlib.sha256(plaintext).hexdigest() != sha256_hex.strip().lower():
        raise AppError(503, "STORAGE_UNAVAILABLE", "History blob hash mismatch.", retryable=True)
    return plaintext


def write_encrypted_ws_blob(
    base_dir: Path,
    *,
    project_id: uuid.UUID,
    history_id: uuid.UUID,
    msg_id: uuid.UUID,
    dek: bytes,
    plaintext: bytes,
    sync_dir: bool = True,
) -> tuple[uuid.UUID, Path, int]:
    """Encrypt a raw WebSocket frame payload under UUID path."""
    if len(plaintext) > MAX_WS_BLOB_BYTES:
        raise AppError(413, "PAYLOAD_TOO_LARGE", "WebSocket payload exceeds the 1 MB limit.")
    blob_key = uuid.uuid4()
    sha_hex = hashlib.sha256(plaintext).hexdigest()
    ciphertext = encrypt_field(
        dek,
        plaintext,
        aad=_ws_aad(
            project_id=project_id,
            history_id=history_id,
            msg_id=msg_id,
            blob_key=blob_key,
            sha256_hex=sha_hex,
        ),
    )
    path, enc_len = _write_ciphertext(base_dir, project_id, blob_key, ciphertext, sync_dir=sync_dir)
    return blob_key, path, enc_len


def delete_history_blob_if_exists(blob_path: Path | None) -> None:
    """Cleanup helper strictly for rollback of uncommitted writes."""
    if blob_path is None:
        return
    try:
        st = os.lstat(blob_path)
        if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
            blob_path.unlink()
            _fsync_dir(blob_path.parent)
    except OSError:
        pass
