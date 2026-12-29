"""Global and project-scoped audit log listing, verification, and export routes."""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Engine, text

from app.api.deps import (
    get_db_engine,
    get_settings,
    require_active_session,
    require_admin_or_auditor,
    require_admin_or_auditor_step_up,
)
from app.config import Settings
from app.db.rls import set_rls_context
from app.schemas.errors import AppError
from app.services.audit import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    VALID_OUTCOMES,
    AuditEventInput,
    AuditWriteError,
    append_audit_event,
    list_audit_events,
    verify_audit_chain,
)
from app.services.projects import _load_project_and_role
from app.services.sessions import ActiveSession

logger = logging.getLogger("breachlab.api.audit")

router = APIRouter(prefix="/api/v1/audit", tags=["audit"])
project_audit_router = APIRouter(prefix="/api/v1/projects", tags=["audit"])

MAX_EXPORT_RECORDS = 50_000
MAX_EXPORT_BYTES = 250 * 1024 * 1024


class AuditExportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    project_id: uuid.UUID | None = None
    action: str | None = Field(default=None, min_length=1, max_length=128)
    outcome: str | None = Field(default=None, min_length=1, max_length=32)
    since: datetime | None = None
    until: datetime | None = None
    limit: int = Field(default=5000, ge=1, le=MAX_EXPORT_RECORDS)


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _validate_outcome_filter(outcome: str | None) -> str | None:
    if outcome is None:
        return None
    norm = outcome.strip().lower()
    if norm not in VALID_OUTCOMES:
        raise AppError(422, "VALIDATION_ERROR", "Invalid outcome filter value.")
    return norm


def _validate_time_range(since: datetime | None, until: datetime | None) -> tuple[datetime | None, datetime | None]:
    for label, dt in (("since", since), ("until", until)):
        if dt is not None and (dt.tzinfo is None or dt.utcoffset() is None):
            raise AppError(
                422,
                "VALIDATION_ERROR",
                f"'{label}' must include an explicit timezone offset (e.g. 'Z' or '+00:00').",
            )
    norm_since = since.astimezone(timezone.utc) if since is not None else None
    norm_until = until.astimezone(timezone.utc) if until is not None else None
    if norm_since is not None and norm_until is not None and norm_since > norm_until:
        raise AppError(422, "VALIDATION_ERROR", "'since' must not be later than 'until'.")
    return norm_since, norm_until


def _list_export_events_asc(
    conn: Any,
    *,
    project_id: uuid.UUID | None,
    action: str | None,
    outcome: str | None,
    since: datetime | None,
    until: datetime | None,
    limit: int,
) -> list[dict[str, Any]]:
    clauses = ["1 = 1"]
    params: dict[str, Any] = {"limit": int(limit)}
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
    rows = conn.execute(
        text(
            f"""
            SELECT event_id, seq_no, occurred_at, actor_user_id, service_id, actor_role,
                   actor_ip, user_agent, session_id_hash, project_id, action,
                   target_resource_type, target_resource_id, outcome, reason_code,
                   lab_override, suppressed_count, metadata, prev_hash, event_hash
              FROM public.audit_events
             WHERE {where_sql}
             ORDER BY seq_no ASC
             LIMIT :limit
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


@router.get("/events")
def get_global_audit_events(
    project_id: uuid.UUID | None = Query(default=None),
    action: str | None = Query(default=None, min_length=1, max_length=128),
    outcome: str | None = Query(default=None, min_length=1, max_length=32),
    since: datetime | None = Query(default=None),
    until: datetime | None = Query(default=None),
    limit: int = Query(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    offset: int = Query(default=0, ge=0),
    session: ActiveSession = Depends(require_admin_or_auditor),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    norm_outcome = _validate_outcome_filter(outcome)
    norm_since, norm_until = _validate_time_range(since, until)
    with engine.begin() as conn:
        set_rls_context(conn, user_id=session.user_id, platform_role=session.platform_role)
        events = list_audit_events(
            conn,
            project_id=project_id,
            action=action,
            outcome=norm_outcome,
            since=norm_since,
            until=norm_until,
            limit=limit,
            offset=offset,
        )
    return {"events": events, "limit": limit, "offset": offset}


@router.get("/verify")
def get_audit_verify(
    request: Request,
    session: ActiveSession = Depends(require_admin_or_auditor),
    engine: Engine = Depends(get_db_engine),
    settings: Settings = Depends(get_settings),
) -> dict[str, object]:
    with engine.begin() as conn:
        set_rls_context(conn, user_id=session.user_id, platform_role=session.platform_role)
        result = verify_audit_chain(conn)
        if result.integrity_status != "OK":
            logger.critical(
                "Audit verify endpoint detected integrity failure: reason=%s first_invalid_seq_no=%s",
                result.failure_reason,
                result.first_invalid_seq_no,
            )
            try:
                append_audit_event(
                    conn,
                    AuditEventInput(
                        actor_user_id=session.user_id,
                        actor_role=session.platform_role,
                        actor_ip=_client_ip(request),
                        user_agent=request.headers.get("user-agent"),
                        session_id_hash=session.token_hash,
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
                    hmac_salt=settings.audit_hmac_key,
                )
            except AuditWriteError:
                logger.critical("Failed to record audit.integrity_check_failed from verify endpoint.")
    return {
        "integrity_status": result.integrity_status,
        "checked_count": result.checked_count,
        "head_seq_no": result.head_seq_no,
        "head_event_hash": result.head_event_hash,
        "first_invalid_seq_no": result.first_invalid_seq_no,
        "failure_reason": result.failure_reason,
    }


@router.post("/export")
def post_audit_export(
    payload: AuditExportRequest,
    request: Request,
    session: ActiveSession = Depends(require_admin_or_auditor_step_up),
    engine: Engine = Depends(get_db_engine),
    settings: Settings = Depends(get_settings),
) -> JSONResponse:
    norm_outcome = _validate_outcome_filter(payload.outcome)
    norm_since, norm_until = _validate_time_range(payload.since, payload.until)

    exported_at = datetime.now(timezone.utc)
    with engine.begin() as conn:
        set_rls_context(conn, user_id=session.user_id, platform_role=session.platform_role)
        events = _list_export_events_asc(
            conn,
            project_id=payload.project_id,
            action=payload.action,
            outcome=norm_outcome,
            since=norm_since,
            until=norm_until,
            limit=payload.limit,
        )
        events_json = json.dumps(events, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(events_json) > MAX_EXPORT_BYTES:
            raise AppError(413, "EXPORT_TOO_LARGE", "Audit export exceeds maximum allowed size.")

        bundle_sha256 = hashlib.sha256(events_json).hexdigest()
        manifest = {
            "schema_version": "breachlab.audit_export.v1",
            "exported_at": exported_at.isoformat(),
            "exporter_user_id": str(session.user_id),
            "exporter_role": session.platform_role,
            "redacted": True,
            "event_count": len(events),
            "first_seq_no": events[0]["seq_no"] if events else None,
            "last_seq_no": events[-1]["seq_no"] if events else None,
            "events_sha256": bundle_sha256,
            "filters": {
                "project_id": str(payload.project_id) if payload.project_id is not None else None,
                "action": payload.action,
                "outcome": norm_outcome,
                "since": norm_since.isoformat() if norm_since is not None else None,
                "until": norm_until.isoformat() if norm_until is not None else None,
                "limit": payload.limit,
            },
        }
        try:
            append_audit_event(
                conn,
                AuditEventInput(
                    actor_user_id=session.user_id,
                    actor_role=session.platform_role,
                    actor_ip=_client_ip(request),
                    user_agent=request.headers.get("user-agent"),
                    session_id_hash=session.token_hash,
                    project_id=payload.project_id,
                    action="audit.exported",
                    target_resource_type="audit_export",
                    outcome="success",
                    reason_code="EXPORTED",
                    metadata={
                        "event_count": len(events),
                        "events_sha256": bundle_sha256,
                        "first_seq_no": manifest["first_seq_no"],
                        "last_seq_no": manifest["last_seq_no"],
                    },
                ),
                hmac_salt=settings.audit_hmac_key,
            )
        except AuditWriteError as exc:
            raise AppError(
                503,
                "AUDIT_UNAVAILABLE",
                "Audit export aborted because audit logging is unavailable.",
                retryable=True,
            ) from exc

    stamp = exported_at.strftime("%Y%m%dT%H%M%SZ")
    return JSONResponse(
        status_code=200,
        content={"manifest": manifest, "events": events},
        headers={
            "Content-Disposition": f'attachment; filename="breachlab-audit-export-{stamp}.json"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@project_audit_router.get("/{project_id}/audit/events")
def get_project_audit_events(
    project_id: uuid.UUID,
    action: str | None = Query(default=None, min_length=1, max_length=128),
    outcome: str | None = Query(default=None, min_length=1, max_length=32),
    since: datetime | None = Query(default=None),
    until: datetime | None = Query(default=None),
    limit: int = Query(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    offset: int = Query(default=0, ge=0),
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    norm_outcome = _validate_outcome_filter(outcome)
    norm_since, norm_until = _validate_time_range(since, until)
    with engine.begin() as conn:
        _proj, project_role = _load_project_and_role(conn, actor=session, project_id=project_id, for_update=False)
        if session.platform_role != "admin" and project_role != "project_owner":
            raise AppError(403, "FORBIDDEN", "Only Administrators or the Project Owner can view project audit logs.")
        set_rls_context(
            conn,
            user_id=session.user_id,
            project_id=project_id,
            platform_role=session.platform_role,
            project_role=project_role,
        )
        events = list_audit_events(
            conn,
            project_id=project_id,
            action=action,
            outcome=norm_outcome,
            since=norm_since,
            until=norm_until,
            limit=limit,
            offset=offset,
        )
    return {"project_id": str(project_id), "events": events, "limit": limit, "offset": offset}
