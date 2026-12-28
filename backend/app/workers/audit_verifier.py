"""Daily audit hash-chain integrity verifier job."""

from __future__ import annotations

import logging

from sqlalchemy import Engine

from app.services.audit import AuditEventInput, AuditVerifyResult, AuditWriteError, append_audit_event, verify_audit_chain

logger = logging.getLogger("breachlab.worker.audit_verifier")


def run_audit_integrity_check(engine: Engine, *, hmac_salt: bytes | None = None) -> AuditVerifyResult:
    """Verify global hash chain across RLS; log critical alert on failure."""
    with engine.begin() as conn:
        result = verify_audit_chain(conn)

    if result.integrity_status != "OK":
        logger.critical(
            "AUDIT INTEGRITY FAILURE: reason=%s first_invalid_seq_no=%s checked=%d head=%d",
            result.failure_reason,
            result.first_invalid_seq_no,
            result.checked_count,
            result.head_seq_no,
        )
        try:
            with engine.begin() as alert_conn:
                append_audit_event(
                    alert_conn,
                    AuditEventInput(
                        service_id="worker.audit_verifier",
                        actor_role="system",
                        action="audit.integrity_check_failed",
                        target_resource_type="audit_chain",
                        outcome="failure",
                        reason_code=result.failure_reason or "INTEGRITY_FAILED",
                        metadata={
                            "checked_count": result.checked_count,
                            "head_seq_no": result.head_seq_no,
                            "first_invalid_seq_no": result.first_invalid_seq_no,
                        },
                    ),
                    hmac_salt=hmac_salt,
                )
        except AuditWriteError:
            logger.critical("Failed to record audit.integrity_check_failed event.")
    else:
        logger.info(
            "Audit chain integrity OK (checked=%d, head_seq_no=%d).",
            result.checked_count,
            result.head_seq_no,
        )
    return result
