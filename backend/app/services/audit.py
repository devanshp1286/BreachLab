"""Transactional append-only audit service, chain verifier, and signed checkpoints."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import Connection, text
from sqlalchemy.orm import Session

from app.crypto.tokens import hmac_sha256_hex, verify_hmac_sha256
from app.services.audit_aggregator import AuditNoiseAggregator
from app.services.audit_scrubber import scrub_audit_metadata

VALID_OUTCOMES = frozenset({"allowed", "denied", "success", "failure"})
MAX_USER_AGENT_LEN = 256
DEFAULT_PAGE_SIZE = 50
MAX_PAGE_SIZE = 200


class AuditWriteError(RuntimeError):
    """Raised when writing an audit event fails; callers MUST roll back / fail closed (503)."""


@dataclass(frozen=True, slots=True)
class AuditEventInput:
    actor_role: str
    action: str
    target_resource_type: str
    outcome: str
    actor_user_id: uuid.UUID | None = None
    service_id: str | None = None
    actor_ip: str | None = None
    user_agent: str | None = None
    session_id_hash: str | None = None
    project_id: uuid.UUID | None = None
    target_resource_id: str | None = None
    reason_code: str | None = None
    lab_override: bool = False
    suppressed_count: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class AuditAppendResult:
    event_id: uuid.UUID
    seq_no: int
    occurred_at: datetime
    prev_hash: str
    event_hash: str


@dataclass(frozen=True, slots=True)
class AuditVerifyResult:
    integrity_status: str
    checked_count: int
    head_seq_no: int
    head_event_hash: str
    first_invalid_seq_no: int | None
    failure_reason: str | None


@dataclass(frozen=True, slots=True)
class SignedCheckpoint:
    checkpoint_id: uuid.UUID
    seq_no: int
    event_hash: str
    hmac_sig: str

    def to_dict(self) -> dict[str, object]:
        return {
            "checkpoint_id": str(self.checkpoint_id),
            "seq_no": self.seq_no,
            "event_hash": self.event_hash,
            "hmac_sig": self.hmac_sig,
        }


def _checkpoint_message(seq_no: int, event_hash: str) -> bytes:
    return f"bl-audit-checkpoint|v1|{seq_no}|{event_hash.strip().lower()}".encode("utf-8")


def _insert_one(
    target: Connection | Session,
    *,
    actor_user_id: uuid.UUID | None,
    service_id: str | None,
    actor_role: str,
    actor_ip: str | None,
    user_agent: str | None,
    session_id_hash: str | None,
    project_id: uuid.UUID | None,
    action: str,
    target_resource_type: str,
    target_resource_id: str | None,
    outcome: str,
    reason_code: str | None,
    lab_override: bool,
    suppressed_count: int,
    metadata_json: str,
) -> AuditAppendResult:
    row = target.execute(
        text(
            """
            SELECT event_id, seq_no, occurred_at, prev_hash, event_hash
              FROM public.append_audit_event(
                CAST(:actor_user_id AS pg_catalog.uuid),
                CAST(:service_id AS pg_catalog.text),
                CAST(:actor_role AS pg_catalog.text),
                CAST(:actor_ip AS pg_catalog.text),
                CAST(:user_agent AS pg_catalog.text),
                CAST(:session_id_hash AS pg_catalog.text),
                CAST(:project_id AS pg_catalog.uuid),
                CAST(:action AS pg_catalog.text),
                CAST(:target_resource_type AS pg_catalog.text),
                CAST(:target_resource_id AS pg_catalog.text),
                CAST(:outcome AS pg_catalog.text),
                CAST(:reason_code AS pg_catalog.text),
                CAST(:lab_override AS pg_catalog.bool),
                CAST(:suppressed_count AS pg_catalog.int4),
                CAST(:metadata AS pg_catalog.jsonb)
              )
            """
        ),
        {
            "actor_user_id": str(actor_user_id) if actor_user_id is not None else None,
            "service_id": service_id,
            "actor_role": actor_role,
            "actor_ip": actor_ip,
            "user_agent": user_agent[:MAX_USER_AGENT_LEN] if user_agent is not None else None,
            "session_id_hash": session_id_hash,
            "project_id": str(project_id) if project_id is not None else None,
            "action": action,
            "target_resource_type": target_resource_type,
            "target_resource_id": target_resource_id,
            "outcome": outcome,
            "reason_code": reason_code,
            "lab_override": bool(lab_override),
            "suppressed_count": int(suppressed_count),
            "metadata": metadata_json,
        },
    ).one()
    return AuditAppendResult(
        event_id=row.event_id if isinstance(row.event_id, uuid.UUID) else uuid.UUID(str(row.event_id)),
        seq_no=int(row.seq_no),
        occurred_at=row.occurred_at,
        prev_hash=str(row.prev_hash).strip(),
        event_hash=str(row.event_hash).strip(),
    )


def append_audit_event(
    target: Connection | Session,
    event: AuditEventInput,
    *,
    hmac_salt: bytes | None = None,
    aggregator: AuditNoiseAggregator | None = None,
    target_host: str | None = None,
) -> AuditAppendResult | None:
    """Scrub metadata and append an audit event atomically inside the caller's transaction.

    Raises AuditWriteError on validation or database failure so privileged mutations roll back.
    """
    if not event.action or "." not in event.action:
        raise AuditWriteError("Audit action must be a non-empty dot-namespaced verb.")
    if not event.actor_role or not event.target_resource_type:
        raise AuditWriteError("actor_role and target_resource_type are required.")
    if event.outcome not in VALID_OUTCOMES:
        raise AuditWriteError(f"Invalid audit outcome: {event.outcome!r}")
    if event.suppressed_count < 0:
        raise AuditWriteError("suppressed_count must be non-negative.")

    clean_meta = scrub_audit_metadata(event.metadata, salt=hmac_salt)

    if aggregator is not None:
        emit_now, flushed = aggregator.record(
            action=event.action,
            project_id=event.project_id,
            target_host=target_host,
            reason_code=event.reason_code,
            actor_user_id=event.actor_user_id,
            service_id=event.service_id,
            actor_role=event.actor_role,
            actor_ip=event.actor_ip,
            user_agent=event.user_agent,
            session_id_hash=event.session_id_hash,
            target_resource_type=event.target_resource_type,
            target_resource_id=event.target_resource_id,
            outcome=event.outcome,
            lab_override=event.lab_override,
            metadata=clean_meta,
        )
        try:
            for summary in flushed:
                _insert_one(
                    target,
                    actor_user_id=summary.actor_user_id,
                    service_id=summary.service_id,
                    actor_role=summary.actor_role,
                    actor_ip=summary.actor_ip,
                    user_agent=summary.user_agent,
                    session_id_hash=summary.session_id_hash,
                    project_id=summary.project_id,
                    action=summary.action,
                    target_resource_type=summary.target_resource_type,
                    target_resource_id=summary.target_resource_id,
                    outcome=summary.outcome,
                    reason_code=summary.reason_code,
                    lab_override=summary.lab_override,
                    suppressed_count=summary.suppressed_count,
                    metadata_json=json.dumps(summary.metadata, sort_keys=True, separators=(",", ":")),
                )
        except Exception as exc:
            raise AuditWriteError("Failed to flush aggregated audit event.") from exc
        if not emit_now:
            return None

    try:
        return _insert_one(
            target,
            actor_user_id=event.actor_user_id,
            service_id=event.service_id,
            actor_role=event.actor_role,
            actor_ip=event.actor_ip,
            user_agent=event.user_agent,
            session_id_hash=event.session_id_hash,
            project_id=event.project_id,
            action=event.action,
            target_resource_type=event.target_resource_type,
            target_resource_id=event.target_resource_id,
            outcome=event.outcome,
            reason_code=event.reason_code,
            lab_override=event.lab_override,
            suppressed_count=event.suppressed_count,
            metadata_json=json.dumps(clean_meta, sort_keys=True, separators=(",", ":")),
        )
    except Exception as exc:
        raise AuditWriteError("Failed to append audit event.") from exc


def verify_audit_chain(target: Connection | Session) -> AuditVerifyResult:
    """Verify the entire global hash chain across RLS via SECURITY DEFINER function."""
    row = target.execute(
        text(
            """
            SELECT integrity_status, checked_count, head_seq_no, head_event_hash,
                   first_invalid_seq_no, failure_reason
              FROM public.verify_audit_chain()
            """
        )
    ).one()
    return AuditVerifyResult(
        integrity_status=str(row.integrity_status),
        checked_count=int(row.checked_count),
        head_seq_no=int(row.head_seq_no),
        head_event_hash=str(row.head_event_hash).strip(),
        first_invalid_seq_no=int(row.first_invalid_seq_no) if row.first_invalid_seq_no is not None else None,
        failure_reason=str(row.failure_reason) if row.failure_reason is not None else None,
    )


def sign_current_checkpoint(target: Connection | Session, *, hmac_key: bytes) -> SignedCheckpoint:
    """Verify the global audit chain and return an HMAC-signed checkpoint WITHOUT persisting it."""
    result = verify_audit_chain(target)
    if result.integrity_status != "OK":
        raise AuditWriteError(
            f"Cannot sign checkpoint while audit chain is invalid ({result.failure_reason} at seq {result.first_invalid_seq_no})."
        )
    sig = hmac_sha256_hex(hmac_key, _checkpoint_message(result.head_seq_no, result.head_event_hash))
    return SignedCheckpoint(
        checkpoint_id=uuid.uuid4(),
        seq_no=result.head_seq_no,
        event_hash=result.head_event_hash,
        hmac_sig=sig,
    )


def record_exported_checkpoint(target: Connection | Session, checkpoint: SignedCheckpoint) -> None:
    """Persist an already-exported checkpoint row into public.audit_checkpoints."""
    target.execute(
        text(
            """
            INSERT INTO public.audit_checkpoints (id, seq_no, event_hash, hmac_sig)
            VALUES (
                CAST(:id AS pg_catalog.uuid),
                CAST(:seq_no AS pg_catalog.int8),
                CAST(:event_hash AS pg_catalog.bpchar),
                CAST(:hmac_sig AS pg_catalog.text)
            )
            """
        ),
        {
            "id": str(checkpoint.checkpoint_id),
            "seq_no": checkpoint.seq_no,
            "event_hash": checkpoint.event_hash,
            "hmac_sig": checkpoint.hmac_sig,
        },
    )


def create_signed_checkpoint(target: Connection | Session, *, hmac_key: bytes) -> SignedCheckpoint:
    """Create and persist an HMAC-signed checkpoint of the verified global audit chain head."""
    cp = sign_current_checkpoint(target, hmac_key=hmac_key)
    record_exported_checkpoint(target, cp)
    return cp


def verify_against_external_checkpoint(
    target: Connection | Session,
    checkpoint: dict[str, Any] | SignedCheckpoint,
    *,
    hmac_key: bytes,
) -> AuditVerifyResult:
    """Verify internal chain AND anchor against an externally stored HMAC-signed checkpoint.

    Detects full tail truncation/rewinding of both audit_events and audit_chain_head
    for all events at or before checkpoint.seq_no. Caller must hold admin/auditor RLS
    context when head_seq_no > checkpoint.seq_no so the historical anchor row is readable.
    """
    if isinstance(checkpoint, SignedCheckpoint):
        cp_seq = checkpoint.seq_no
        cp_hash = checkpoint.event_hash.strip().lower()
        cp_sig = checkpoint.hmac_sig
    else:
        cp_seq = int(checkpoint["seq_no"])
        cp_hash = str(checkpoint["event_hash"]).strip().lower()
        cp_sig = str(checkpoint["hmac_sig"])

    if cp_seq < 0:
        return AuditVerifyResult(
            integrity_status="FAILED",
            checked_count=0,
            head_seq_no=0,
            head_event_hash="",
            first_invalid_seq_no=cp_seq,
            failure_reason="EXTERNAL_CHECKPOINT_INVALID_SEQ_NO",
        )

    if not verify_hmac_sha256(hmac_key, _checkpoint_message(cp_seq, cp_hash), cp_sig):
        return AuditVerifyResult(
            integrity_status="FAILED",
            checked_count=0,
            head_seq_no=0,
            head_event_hash="",
            first_invalid_seq_no=cp_seq,
            failure_reason="EXTERNAL_CHECKPOINT_SIGNATURE_INVALID",
        )

    result = verify_audit_chain(target)
    if result.integrity_status != "OK":
        return result

    # Genesis checkpoint (seq_no = 0): there is no row in audit_events (seq_no >= 1).
    # Verify the genesis hash is strictly 64 zeros; any intact chain (head_seq_no >= 0) passes.
    if cp_seq == 0:
        if cp_hash != "0" * 64:
            return AuditVerifyResult(
                integrity_status="FAILED",
                checked_count=result.checked_count,
                head_seq_no=result.head_seq_no,
                head_event_hash=result.head_event_hash,
                first_invalid_seq_no=0,
                failure_reason="EXTERNAL_CHECKPOINT_HASH_MISMATCH",
            )
        return result

    if result.head_seq_no < cp_seq:
        return AuditVerifyResult(
            integrity_status="FAILED",
            checked_count=result.checked_count,
            head_seq_no=result.head_seq_no,
            head_event_hash=result.head_event_hash,
            first_invalid_seq_no=result.head_seq_no + 1,
            failure_reason="EXTERNAL_CHECKPOINT_TAIL_TRUNCATED",
        )

    if result.head_seq_no == cp_seq:
        if result.head_event_hash.strip().lower() != cp_hash:
            return AuditVerifyResult(
                integrity_status="FAILED",
                checked_count=result.checked_count,
                head_seq_no=result.head_seq_no,
                head_event_hash=result.head_event_hash,
                first_invalid_seq_no=cp_seq,
                failure_reason="EXTERNAL_CHECKPOINT_HASH_MISMATCH",
            )
        return result

    anchor_row = target.execute(
        text("SELECT event_hash FROM public.audit_events WHERE seq_no = CAST(:seq_no AS pg_catalog.int8)"),
        {"seq_no": cp_seq},
    ).one_or_none()
    if anchor_row is None:
        return AuditVerifyResult(
            integrity_status="FAILED",
            checked_count=result.checked_count,
            head_seq_no=result.head_seq_no,
            head_event_hash=result.head_event_hash,
            first_invalid_seq_no=cp_seq,
            failure_reason="EXTERNAL_CHECKPOINT_ROW_MISSING_OR_FORBIDDEN",
        )
    if str(anchor_row.event_hash).strip().lower() != cp_hash:
        return AuditVerifyResult(
            integrity_status="FAILED",
            checked_count=result.checked_count,
            head_seq_no=result.head_seq_no,
            head_event_hash=result.head_event_hash,
            first_invalid_seq_no=cp_seq,
            failure_reason="EXTERNAL_CHECKPOINT_HASH_MISMATCH",
        )
    return result


def list_audit_events(
    target: Connection | Session,
    *,
    project_id: uuid.UUID | None = None,
    action: str | None = None,
    outcome: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    limit: int = DEFAULT_PAGE_SIZE,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Query audit_events strictly under active transaction FORCE RLS context."""
    safe_limit = max(1, min(int(limit), MAX_PAGE_SIZE))
    safe_offset = max(0, int(offset))

    clauses = ["1 = 1"]
    params: dict[str, Any] = {"limit": safe_limit, "offset": safe_offset}
    if project_id is not None:
        clauses.append("project_id = CAST(:project_id AS pg_catalog.uuid)")
        params["project_id"] = str(project_id)
    if action is not None:
        clauses.append("action = CAST(:action AS pg_catalog.text)")
        params["action"] = action
    if outcome is not None:
        clauses.append("outcome = CAST(:outcome AS pg_catalog.text)")
        params["outcome"] = outcome
    if since is not None:
        clauses.append("occurred_at >= CAST(:since AS pg_catalog.timestamptz)")
        params["since"] = since
    if until is not None:
        clauses.append("occurred_at <= CAST(:until AS pg_catalog.timestamptz)")
        params["until"] = until

    where_sql = " AND ".join(clauses)
    rows = target.execute(
        text(
            f"""
            SELECT event_id, seq_no, occurred_at, actor_user_id, service_id, actor_role,
                   actor_ip, user_agent, session_id_hash, project_id, action,
                   target_resource_type, target_resource_id, outcome, reason_code,
                   lab_override, suppressed_count, metadata, prev_hash, event_hash
              FROM public.audit_events
             WHERE {where_sql}
             ORDER BY seq_no DESC
             LIMIT :limit OFFSET :offset
            """
        ),
        params,
    ).mappings()

    return [
        {
            "event_id": str(r["event_id"]),
            "seq_no": int(r["seq_no"]),
            "occurred_at": r["occurred_at"].isoformat(),
            "actor_user_id": str(r["actor_user_id"]) if r["actor_user_id"] is not None else None,
            "service_id": r["service_id"],
            "actor_role": r["actor_role"],
            "actor_ip": r["actor_ip"],
            "user_agent": r["user_agent"],
            "session_id_hash": str(r["session_id_hash"]).strip() if r["session_id_hash"] is not None else None,
            "project_id": str(r["project_id"]) if r["project_id"] is not None else None,
            "action": r["action"],
            "target_resource_type": r["target_resource_type"],
            "target_resource_id": r["target_resource_id"],
            "outcome": r["outcome"],
            "reason_code": r["reason_code"],
            "lab_override": bool(r["lab_override"]),
            "suppressed_count": int(r["suppressed_count"]),
            "metadata": dict(r["metadata"]) if r["metadata"] is not None else {},
            "prev_hash": str(r["prev_hash"]).strip(),
            "event_hash": str(r["event_hash"]).strip(),
        }
        for r in rows
    ]
