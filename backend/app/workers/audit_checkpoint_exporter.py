"""Scheduled exporter for HMAC-signed audit checkpoints stored outside PostgreSQL.

Closes the tail-truncation / snapshot-rollback gap for all audit events at or before
the latest exported checkpoint (SPEC.md §6.5 & PLAN.md later hardening item).
"""

from __future__ import annotations

import json
import logging
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol

from sqlalchemy import Engine

from app.services.audit import (
    AuditEventInput,
    AuditWriteError,
    SignedCheckpoint,
    append_audit_event,
    record_exported_checkpoint,
    sign_current_checkpoint,
)

logger = logging.getLogger("breachlab.worker.audit_checkpoint_exporter")


class CheckpointSink(Protocol):
    def write_checkpoint(self, checkpoint: SignedCheckpoint) -> str:
        """Persist a signed checkpoint outside PostgreSQL and return a non-secret reference."""


class AppendOnlyFileCheckpointSink:
    """Append-only JSONL file sink (local O_APPEND only, NOT WORM on a mutable filesystem).

    True immutability requires pointing this sink at (or replicating to) external
    write-once/Object-Lock storage outside the PostgreSQL host/container.
    """

    def __init__(self, directory: Path, *, filename: str = "audit_checkpoints.jsonl") -> None:
        if not directory.is_absolute():
            raise ValueError("Checkpoint export directory must be an absolute path.")
        if "/" in filename or "\\" in filename or filename in {"", ".", ".."}:
            raise ValueError("Invalid checkpoint export filename.")
        self._directory = directory
        self._filename = filename

    @property
    def target_path(self) -> Path:
        return self._directory / self._filename

    def write_checkpoint(self, checkpoint: SignedCheckpoint) -> str:
        self._directory.mkdir(parents=True, exist_ok=True)
        dir_st = os.lstat(self._directory)
        if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
            raise OSError("Checkpoint export directory must be a regular directory (not a symlink).")
        if stat.S_IMODE(dir_st.st_mode) & 0o077:
            os.chmod(self._directory, 0o700)

        payload = checkpoint.to_dict()
        payload["exported_at"] = datetime.now(timezone.utc).isoformat()
        line = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")

        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(self.target_path), flags, 0o600)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OSError("Checkpoint export target must be a regular file.")
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
        return self._filename


def export_signed_checkpoint(
    engine: Engine,
    *,
    hmac_key: bytes,
    sink: CheckpointSink,
    hmac_salt: bytes | None = None,
) -> SignedCheckpoint:
    """Sign the current verified audit chain head, export externally, and audit the export."""
    try:
        # 1. Verify and sign WITHOUT committing a DB checkpoint row yet.
        with engine.begin() as conn:
            checkpoint = sign_current_checkpoint(conn, hmac_key=hmac_key)
        # 2. Write externally first; if this fails, no DB checkpoint row was committed and retry works cleanly.
        sink_ref = sink.write_checkpoint(checkpoint)
        # 3. Record in audit_checkpoints and emit audit.checkpoint_exported only after external write succeeds.
        with engine.begin() as conn:
            record_exported_checkpoint(conn, checkpoint)
            append_audit_event(
                conn,
                AuditEventInput(
                    service_id="worker.audit_checkpoint_exporter",
                    actor_role="system",
                    action="audit.checkpoint_exported",
                    target_resource_type="audit_checkpoint",
                    target_resource_id=str(checkpoint.checkpoint_id),
                    outcome="success",
                    reason_code="EXPORTED",
                    metadata={
                        "seq_no": checkpoint.seq_no,
                        "event_hash": checkpoint.event_hash,
                        "sink_ref": sink_ref,
                    },
                ),
                hmac_salt=hmac_salt,
            )
        logger.info(
            "Exported signed audit checkpoint externally (seq_no=%d, sink_ref=%s).",
            checkpoint.seq_no,
            sink_ref,
        )
        return checkpoint
    except Exception as exc:
        logger.critical("AUDIT CHECKPOINT EXPORT FAILED: %s", type(exc).__name__)
        try:
            with engine.begin() as alert_conn:
                append_audit_event(
                    alert_conn,
                    AuditEventInput(
                        service_id="worker.audit_checkpoint_exporter",
                        actor_role="system",
                        action="audit.checkpoint_export_failed",
                        target_resource_type="audit_checkpoint",
                        outcome="failure",
                        reason_code="EXPORT_FAILED",
                        metadata={"error_type": type(exc).__name__},
                    ),
                    hmac_salt=hmac_salt,
                )
        except AuditWriteError:
            logger.critical("Failed to record audit.checkpoint_export_failed event.")
        raise
