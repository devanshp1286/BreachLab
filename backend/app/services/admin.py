"""Admin user management, last-Admin protection, and dual-control MFA reset service."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from typing import Any

import redis
from sqlalchemy import Connection, Engine, text
from sqlalchemy.exc import IntegrityError

from app.crypto.passwords import PasswordPolicyError, hash_password, validate_password_policy
from app.schemas.errors import AppError
from app.services.audit import AuditEventInput, AuditWriteError, append_audit_event
from app.services.auth import validate_email_format
from app.services.sessions import ActiveSession, revoke_all_user_sessions, utc_now

VALID_PLATFORM_ROLES = frozenset({"admin", "auditor", "standard"})
VALID_USER_STATUSES = frozenset({"active", "disabled", "deactivated"})
MFA_RESET_REQUEST_TTL = timedelta(hours=24)

# Shared advisory lock key serializing Admin role/status changes, MFA resets, and offline CLI.
ADMIN_MUTATION_LOCK_KEY = 782341982341002


def _clean_text(value: str, *, field_name: str, min_len: int = 1, max_len: int = 500) -> str:
    cleaned = value.strip()
    if len(cleaned) < min_len or len(cleaned) > max_len:
        raise AppError(422, "VALIDATION_ERROR", f"{field_name} must be between {min_len} and {max_len} characters.")
    return cleaned


def _format_user_row(row: Any) -> dict[str, Any]:
    return {
        "user_id": str(row.id),
        "email": str(row.email),
        "platform_role": str(row.platform_role),
        "status": str(row.status),
        "mfa_enrolled": row.enrolled_at is not None,
        "mfa_reset_banner": bool(row.mfa_reset_banner),
        "failed_attempts": int(row.failed_attempts),
        "lockout_level": int(row.lockout_level),
        "locked_until": row.locked_until.isoformat() if row.locked_until is not None else None,
        "created_at": row.created_at.isoformat(),
        "deactivated_at": row.deactivated_at.isoformat() if row.deactivated_at is not None else None,
    }


def _format_reset_request_row(row: Any) -> dict[str, Any]:
    return {
        "request_id": str(row.id),
        "target_user_id": str(row.target_user_id),
        "target_email": str(row.target_email),
        "requested_by_id": str(row.requested_by_id),
        "approved_by_id": str(row.approved_by_id) if row.approved_by_id is not None else None,
        "ticket_ref": str(row.ticket_ref),
        "reason": str(row.reason),
        "status": str(row.status),
        "created_at": row.created_at.isoformat(),
        "expires_at": row.expires_at.isoformat(),
        "decided_at": row.decided_at.isoformat() if row.decided_at is not None else None,
    }


def _audit_or_503(conn: Connection, event: AuditEventInput) -> None:
    try:
        append_audit_event(conn, event)
    except AuditWriteError as exc:
        raise AppError(
            503,
            "AUDIT_UNAVAILABLE",
            "Action aborted because audit logging is unavailable.",
            retryable=True,
        ) from exc


def list_users(engine: Engine) -> list[dict[str, Any]]:
    with engine.begin() as conn:
        rows = conn.execute(
            text(
                """
                SELECT u.id, u.email, u.platform_role, u.status, u.mfa_reset_banner,
                       u.failed_attempts, u.lockout_level, u.locked_until,
                       u.created_at, u.deactivated_at, m.enrolled_at
                  FROM public.users AS u
                  LEFT JOIN public.user_mfa AS m ON m.user_id = u.id
                 ORDER BY u.created_at ASC, u.id ASC
                """
            )
        ).all()
    return [_format_user_row(r) for r in rows]


def create_user(
    engine: Engine,
    *,
    actor: ActiveSession,
    email: str,
    password: str,
    platform_role: str,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    norm_email = validate_email_format(email)
    role = platform_role.strip().lower()
    if role not in VALID_PLATFORM_ROLES:
        raise AppError(422, "VALIDATION_ERROR", "Invalid platform role.")
    try:
        validate_password_policy(password)
    except PasswordPolicyError as exc:
        raise AppError(422, "VALIDATION_ERROR", str(exc)) from exc

    current = now or utc_now()
    user_id = uuid.uuid4()
    pw_hash = hash_password(password)

    try:
        with engine.begin() as conn:
            conn.execute(text("SELECT pg_catalog.pg_advisory_xact_lock(:lk)"), {"lk": ADMIN_MUTATION_LOCK_KEY})
            conn.execute(
                text(
                    """
                    INSERT INTO public.users (id, email, password_hash, platform_role, status, created_at)
                    VALUES (
                        CAST(:id AS pg_catalog.uuid),
                        CAST(:email AS pg_catalog.text),
                        CAST(:ph AS pg_catalog.text),
                        CAST(:role AS pg_catalog.text),
                        'active',
                        CAST(:now AS pg_catalog.timestamptz)
                    )
                    """
                ),
                {"id": str(user_id), "email": norm_email, "ph": pw_hash, "role": role, "now": current},
            )
            _audit_or_503(
                conn,
                AuditEventInput(
                    actor_user_id=actor.user_id,
                    actor_role=actor.platform_role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=actor.token_hash,
                    action="admin.user_created",
                    target_resource_type="user",
                    target_resource_id=str(user_id),
                    outcome="success",
                    metadata={"platform_role": role, "mfa_enrollment_required": True},
                ),
            )
            row = conn.execute(
                text(
                    """
                    SELECT u.id, u.email, u.platform_role, u.status, u.mfa_reset_banner,
                           u.failed_attempts, u.lockout_level, u.locked_until,
                           u.created_at, u.deactivated_at, NULL::pg_catalog.timestamptz AS enrolled_at
                      FROM public.users AS u
                     WHERE u.id = CAST(:id AS pg_catalog.uuid)
                    """
                ),
                {"id": str(user_id)},
            ).one()
    except IntegrityError as exc:
        raise AppError(409, "CONFLICT", "An account with that email already exists.") from exc

    return _format_user_row(row)


def update_user(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    target_user_id: uuid.UUID,
    platform_role: str | None = None,
    status: str | None = None,
    unlock: bool = False,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    if platform_role is None and status is None and not unlock:
        raise AppError(422, "VALIDATION_ERROR", "At least one change (platform_role, status, or unlock) is required.")

    norm_role: str | None = None
    if platform_role is not None:
        norm_role = platform_role.strip().lower()
        if norm_role not in VALID_PLATFORM_ROLES:
            raise AppError(422, "VALIDATION_ERROR", "Invalid platform role.")

    norm_status: str | None = None
    if status is not None:
        norm_status = status.strip().lower()
        if norm_status not in VALID_USER_STATUSES:
            raise AppError(422, "VALIDATION_ERROR", "Invalid account status.")

    current = now or utc_now()
    with engine.begin() as conn:
        # Serialize all role/status changes across admins and offline CLI.
        conn.execute(text("SELECT pg_catalog.pg_advisory_xact_lock(:lk)"), {"lk": ADMIN_MUTATION_LOCK_KEY})
        active_admin_rows = conn.execute(
            text(
                """
                SELECT id
                  FROM public.users
                 WHERE platform_role = 'admin'
                   AND status = 'active'
                 ORDER BY id ASC
                   FOR UPDATE
                """
            )
        ).all()
        active_admin_ids = {str(r.id) for r in active_admin_rows}

        target = conn.execute(
            text(
                """
                SELECT id, email, platform_role, status, mfa_reset_banner,
                       failed_attempts, lockout_level, locked_until, created_at, deactivated_at
                  FROM public.users
                 WHERE id = CAST(:uid AS pg_catalog.uuid)
                   FOR UPDATE
                """
            ),
            {"uid": str(target_user_id)},
        ).one_or_none()
        if target is None:
            raise AppError(404, "NOT_FOUND", "User not found.")

        old_role = str(target.platform_role)
        old_status = str(target.status)
        new_role = norm_role if norm_role is not None else old_role
        new_status = norm_status if norm_status is not None else old_status

        if old_role == "admin" and old_status == "active" and (new_role != "admin" or new_status != "active"):
            if len(active_admin_ids) <= 1 and str(target_user_id) in active_admin_ids:
                raise AppError(
                    409,
                    "LAST_ADMIN",
                    "Cannot disable, deactivate, or demote the last active Admin.",
                )

        deactivated_at = target.deactivated_at
        if new_status == "deactivated" and old_status != "deactivated":
            deactivated_at = current
        elif new_status == "active":
            deactivated_at = None

        if unlock:
            conn.execute(
                text(
                    """
                    UPDATE public.users
                       SET platform_role = CAST(:role AS pg_catalog.text),
                           status = CAST(:status AS pg_catalog.text),
                           deactivated_at = CAST(:deact AS pg_catalog.timestamptz),
                           failed_attempts = 0,
                           lockout_level = 0,
                           locked_until = NULL
                     WHERE id = CAST(:uid AS pg_catalog.uuid)
                    """
                ),
                {"role": new_role, "status": new_status, "deact": deactivated_at, "uid": str(target_user_id)},
            )
        else:
            conn.execute(
                text(
                    """
                    UPDATE public.users
                       SET platform_role = CAST(:role AS pg_catalog.text),
                           status = CAST(:status AS pg_catalog.text),
                           deactivated_at = CAST(:deact AS pg_catalog.timestamptz)
                     WHERE id = CAST(:uid AS pg_catalog.uuid)
                    """
                ),
                {"role": new_role, "status": new_status, "deact": deactivated_at, "uid": str(target_user_id)},
            )

        must_revoke = (new_status != "active") or (new_role != old_role)
        revoke_reason = "account_disabled" if new_status != "active" else "role_changed"

        if unlock:
            _audit_or_503(
                conn,
                AuditEventInput(
                    actor_user_id=actor.user_id,
                    actor_role=actor.platform_role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=actor.token_hash,
                    action="admin.user_unlocked",
                    target_resource_type="user",
                    target_resource_id=str(target_user_id),
                    outcome="success",
                    metadata={"previous_lockout_level": int(target.lockout_level)},
                ),
            )

        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                action="admin.user_updated",
                target_resource_type="user",
                target_resource_id=str(target_user_id),
                outcome="success",
                metadata={
                    "old_role": old_role,
                    "new_role": new_role,
                    "old_status": old_status,
                    "new_status": new_status,
                    "unlocked": bool(unlock),
                    "revoking_sessions": must_revoke,
                },
            ),
        )

        # Revoke after DB mutations & domain audits so Redis is only touched if DB state succeeded.
        revoked_count = 0
        if must_revoke:
            try:
                revoked_count = revoke_all_user_sessions(
                    conn,
                    rclient,
                    target_user_id=target_user_id,
                    actor_user_id=actor.user_id,
                    actor_role=actor.platform_role,
                    reason=revoke_reason,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    now=current,
                )
            except AuditWriteError as exc:
                raise AppError(
                    503,
                    "AUDIT_UNAVAILABLE",
                    "Action aborted because audit logging is unavailable.",
                    retryable=True,
                ) from exc

        updated = conn.execute(
            text(
                """
                SELECT u.id, u.email, u.platform_role, u.status, u.mfa_reset_banner,
                       u.failed_attempts, u.lockout_level, u.locked_until,
                       u.created_at, u.deactivated_at, m.enrolled_at
                  FROM public.users AS u
                  LEFT JOIN public.user_mfa AS m ON m.user_id = u.id
                 WHERE u.id = CAST(:uid AS pg_catalog.uuid)
                """
            ),
            {"uid": str(target_user_id)},
        ).one()

    data = _format_user_row(updated)
    data["revoked_sessions"] = revoked_count
    return data


def admin_revoke_user_sessions(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    target_user_id: uuid.UUID,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    current = now or utc_now()
    with engine.begin() as conn:
        exists = conn.execute(
            text("SELECT id FROM public.users WHERE id = CAST(:uid AS pg_catalog.uuid) FOR UPDATE"),
            {"uid": str(target_user_id)},
        ).one_or_none()
        if exists is None:
            raise AppError(404, "NOT_FOUND", "User not found.")
        try:
            revoked_count = revoke_all_user_sessions(
                conn,
                rclient,
                target_user_id=target_user_id,
                actor_user_id=actor.user_id,
                actor_role=actor.platform_role,
                reason="admin_revoked",
                actor_ip=actor_ip,
                user_agent=user_agent,
                now=current,
            )
        except AuditWriteError as exc:
            raise AppError(
                503,
                "AUDIT_UNAVAILABLE",
                "Action aborted because audit logging is unavailable.",
                retryable=True,
            ) from exc
    return {"user_id": str(target_user_id), "revoked_sessions": revoked_count}


def _execute_mfa_reset_in_tx(
    conn: Connection,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    target_user_id: uuid.UUID,
    ticket_ref: str,
    reason: str,
    mode: str,
    request_id: uuid.UUID | None,
    actor_ip: str | None,
    user_agent: str | None,
    now: datetime,
) -> int:
    conn.execute(text("DELETE FROM public.user_mfa WHERE user_id = CAST(:uid AS pg_catalog.uuid)"), {"uid": str(target_user_id)})
    conn.execute(text("DELETE FROM public.recovery_codes WHERE user_id = CAST(:uid AS pg_catalog.uuid)"), {"uid": str(target_user_id)})
    conn.execute(
        text("UPDATE public.users SET mfa_reset_banner = true WHERE id = CAST(:uid AS pg_catalog.uuid)"),
        {"uid": str(target_user_id)},
    )
    meta: dict[str, Any] = {
        "mode": mode,
        "ticket_ref": ticket_ref,
        "reason": reason,
    }
    if request_id is not None:
        meta["request_id"] = str(request_id)
    _audit_or_503(
        conn,
        AuditEventInput(
            actor_user_id=actor.user_id,
            actor_role=actor.platform_role,
            actor_ip=actor_ip,
            user_agent=user_agent,
            session_id_hash=actor.token_hash,
            action="auth.mfa_reset",
            target_resource_type="user",
            target_resource_id=str(target_user_id),
            outcome="success",
            metadata=meta,
        ),
    )
    try:
        return revoke_all_user_sessions(
            conn,
            rclient,
            target_user_id=target_user_id,
            actor_user_id=actor.user_id,
            actor_role=actor.platform_role,
            reason="mfa_reset",
            actor_ip=actor_ip,
            user_agent=user_agent,
            now=now,
        )
    except AuditWriteError as exc:
        raise AppError(
            503,
            "AUDIT_UNAVAILABLE",
            "Action aborted because audit logging is unavailable.",
            retryable=True,
        ) from exc


def initiate_mfa_reset(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    target_user_id: uuid.UUID,
    ticket_ref: str,
    reason: str,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    clean_ticket = _clean_text(ticket_ref, field_name="ticket_ref", min_len=1, max_len=128)
    clean_reason = _clean_text(reason, field_name="reason", min_len=1, max_len=500)
    if target_user_id == actor.user_id:
        raise AppError(403, "FORBIDDEN", "Admins cannot reset their own MFA.")

    current = now or utc_now()
    with engine.begin() as conn:
        conn.execute(text("SELECT pg_catalog.pg_advisory_xact_lock(:lk)"), {"lk": ADMIN_MUTATION_LOCK_KEY})
        target = conn.execute(
            text(
                """
                SELECT id, platform_role, status
                  FROM public.users
                 WHERE id = CAST(:uid AS pg_catalog.uuid)
                   FOR UPDATE
                """
            ),
            {"uid": str(target_user_id)},
        ).one_or_none()
        if target is None:
            raise AppError(404, "NOT_FOUND", "User not found.")

        if str(target.platform_role) != "admin":
            revoked = _execute_mfa_reset_in_tx(
                conn,
                rclient,
                actor=actor,
                target_user_id=target_user_id,
                ticket_ref=clean_ticket,
                reason=clean_reason,
                mode="immediate_admin",
                request_id=None,
                actor_ip=actor_ip,
                user_agent=user_agent,
                now=current,
            )
            return {
                "mode": "executed",
                "target_user_id": str(target_user_id),
                "revoked_sessions": revoked,
            }

        request_id = uuid.uuid4()
        expires_at = current + MFA_RESET_REQUEST_TTL
        conn.execute(
            text(
                """
                INSERT INTO public.mfa_reset_requests (
                    id, target_user_id, requested_by_id, approved_by_id,
                    ticket_ref, reason, status, created_at, expires_at, decided_at
                )
                VALUES (
                    CAST(:id AS pg_catalog.uuid),
                    CAST(:target_id AS pg_catalog.uuid),
                    CAST(:req_by AS pg_catalog.uuid),
                    NULL,
                    CAST(:ticket AS pg_catalog.text),
                    CAST(:reason AS pg_catalog.text),
                    'pending',
                    CAST(:now AS pg_catalog.timestamptz),
                    CAST(:expires AS pg_catalog.timestamptz),
                    NULL
                )
                """
            ),
            {
                "id": str(request_id),
                "target_id": str(target_user_id),
                "req_by": str(actor.user_id),
                "ticket": clean_ticket,
                "reason": clean_reason,
                "now": current,
                "expires": expires_at,
            },
        )
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                action="auth.mfa_reset_requested",
                target_resource_type="mfa_reset_request",
                target_resource_id=str(request_id),
                outcome="success",
                metadata={
                    "target_user_id": str(target_user_id),
                    "ticket_ref": clean_ticket,
                    "reason": clean_reason,
                    "expires_at": expires_at.isoformat(),
                },
            ),
        )
        return {
            "mode": "pending_dual_control",
            "request_id": str(request_id),
            "target_user_id": str(target_user_id),
            "status": "pending",
            "expires_at": expires_at.isoformat(),
        }


def list_mfa_reset_requests(engine: Engine) -> list[dict[str, Any]]:
    with engine.begin() as conn:
        rows = conn.execute(
            text(
                """
                SELECT r.id, r.target_user_id, u.email AS target_email,
                       r.requested_by_id, r.approved_by_id, r.ticket_ref,
                       r.reason, r.status, r.created_at, r.expires_at, r.decided_at
                  FROM public.mfa_reset_requests AS r
                  JOIN public.users AS u ON u.id = r.target_user_id
                 ORDER BY r.created_at DESC, r.id DESC
                 LIMIT 200
                """
            )
        ).all()
    return [_format_reset_request_row(r) for r in rows]


def approve_mfa_reset_request(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    request_id: uuid.UUID,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    current = now or utc_now()
    expired_error: AppError | None = None
    result: dict[str, Any] | None = None

    with engine.begin() as conn:
        conn.execute(text("SELECT pg_catalog.pg_advisory_xact_lock(:lk)"), {"lk": ADMIN_MUTATION_LOCK_KEY})
        req_row = conn.execute(
            text(
                """
                SELECT id, target_user_id, requested_by_id, ticket_ref, reason, status, expires_at
                  FROM public.mfa_reset_requests
                 WHERE id = CAST(:rid AS pg_catalog.uuid)
                   FOR UPDATE
                """
            ),
            {"rid": str(request_id)},
        ).one_or_none()
        if req_row is None:
            raise AppError(404, "NOT_FOUND", "MFA reset request not found.")
        if str(req_row.status) != "pending":
            raise AppError(409, "CONFLICT", "MFA reset request is no longer pending.")

        target_uid = req_row.target_user_id if isinstance(req_row.target_user_id, uuid.UUID) else uuid.UUID(str(req_row.target_user_id))
        requester_uid = req_row.requested_by_id if isinstance(req_row.requested_by_id, uuid.UUID) else uuid.UUID(str(req_row.requested_by_id))

        if req_row.expires_at <= current:
            conn.execute(
                text(
                    """
                    UPDATE public.mfa_reset_requests
                       SET status = 'expired',
                           decided_at = CAST(:now AS pg_catalog.timestamptz)
                     WHERE id = CAST(:rid AS pg_catalog.uuid)
                       AND status = 'pending'
                    """
                ),
                {"now": current, "rid": str(request_id)},
            )
            _audit_or_503(
                conn,
                AuditEventInput(
                    actor_user_id=actor.user_id,
                    actor_role=actor.platform_role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=actor.token_hash,
                    action="auth.mfa_reset_expired",
                    target_resource_type="mfa_reset_request",
                    target_resource_id=str(request_id),
                    outcome="denied",
                    reason_code="REQUEST_EXPIRED",
                    metadata={"target_user_id": str(target_uid)},
                ),
            )
            # Commit status='expired' before raising outside the transaction block.
            expired_error = AppError(409, "REQUEST_EXPIRED", "MFA reset request has expired.")
        elif requester_uid == actor.user_id:
            raise AppError(403, "FORBIDDEN", "Self-approval of an MFA reset request is not allowed.")
        elif target_uid == actor.user_id:
            raise AppError(403, "FORBIDDEN", "Admins cannot approve their own MFA reset.")
        else:
            updated = conn.execute(
                text(
                    """
                    UPDATE public.mfa_reset_requests
                       SET status = 'executed',
                           approved_by_id = CAST(:approver AS pg_catalog.uuid),
                           decided_at = CAST(:now AS pg_catalog.timestamptz)
                     WHERE id = CAST(:rid AS pg_catalog.uuid)
                       AND status = 'pending'
                    """
                ),
                {"approver": str(actor.user_id), "now": current, "rid": str(request_id)},
            )
            if updated.rowcount != 1:
                raise AppError(409, "CONFLICT", "MFA reset request is no longer pending.")

            _audit_or_503(
                conn,
                AuditEventInput(
                    actor_user_id=actor.user_id,
                    actor_role=actor.platform_role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=actor.token_hash,
                    action="auth.mfa_reset_approved",
                    target_resource_type="mfa_reset_request",
                    target_resource_id=str(request_id),
                    outcome="success",
                    metadata={
                        "target_user_id": str(target_uid),
                        "requested_by_id": str(requester_uid),
                        "ticket_ref": str(req_row.ticket_ref),
                        "reason": str(req_row.reason),
                    },
                ),
            )
            revoked = _execute_mfa_reset_in_tx(
                conn,
                rclient,
                actor=actor,
                target_user_id=target_uid,
                ticket_ref=str(req_row.ticket_ref),
                reason=str(req_row.reason),
                mode="dual_control",
                request_id=request_id,
                actor_ip=actor_ip,
                user_agent=user_agent,
                now=current,
            )
            result = {
                "request_id": str(request_id),
                "status": "executed",
                "target_user_id": str(target_uid),
                "revoked_sessions": revoked,
            }

    if expired_error is not None:
        raise expired_error
    assert result is not None
    return result


def reject_mfa_reset_request(
    engine: Engine,
    *,
    actor: ActiveSession,
    request_id: uuid.UUID,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    current = now or utc_now()
    expired_error: AppError | None = None
    result: dict[str, Any] | None = None

    with engine.begin() as conn:
        conn.execute(text("SELECT pg_catalog.pg_advisory_xact_lock(:lk)"), {"lk": ADMIN_MUTATION_LOCK_KEY})
        req_row = conn.execute(
            text(
                """
                SELECT id, target_user_id, requested_by_id, ticket_ref, reason, status, expires_at
                  FROM public.mfa_reset_requests
                 WHERE id = CAST(:rid AS pg_catalog.uuid)
                   FOR UPDATE
                """
            ),
            {"rid": str(request_id)},
        ).one_or_none()
        if req_row is None:
            raise AppError(404, "NOT_FOUND", "MFA reset request not found.")
        if str(req_row.status) != "pending":
            raise AppError(409, "CONFLICT", "MFA reset request is no longer pending.")

        target_uid = req_row.target_user_id if isinstance(req_row.target_user_id, uuid.UUID) else uuid.UUID(str(req_row.target_user_id))
        requester_uid = req_row.requested_by_id if isinstance(req_row.requested_by_id, uuid.UUID) else uuid.UUID(str(req_row.requested_by_id))

        if req_row.expires_at <= current:
            conn.execute(
                text(
                    """
                    UPDATE public.mfa_reset_requests
                       SET status = 'expired',
                           decided_at = CAST(:now AS pg_catalog.timestamptz)
                     WHERE id = CAST(:rid AS pg_catalog.uuid)
                       AND status = 'pending'
                    """
                ),
                {"now": current, "rid": str(request_id)},
            )
            _audit_or_503(
                conn,
                AuditEventInput(
                    actor_user_id=actor.user_id,
                    actor_role=actor.platform_role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=actor.token_hash,
                    action="auth.mfa_reset_expired",
                    target_resource_type="mfa_reset_request",
                    target_resource_id=str(request_id),
                    outcome="denied",
                    reason_code="REQUEST_EXPIRED",
                    metadata={"target_user_id": str(target_uid)},
                ),
            )
            expired_error = AppError(409, "REQUEST_EXPIRED", "MFA reset request has expired.")
        elif requester_uid == actor.user_id:
            raise AppError(403, "FORBIDDEN", "Self-rejection of an MFA reset request is not allowed.")
        elif target_uid == actor.user_id:
            raise AppError(403, "FORBIDDEN", "Admins cannot decide their own MFA reset request.")
        else:
            conn.execute(
                text(
                    """
                    UPDATE public.mfa_reset_requests
                       SET status = 'rejected',
                           approved_by_id = CAST(:approver AS pg_catalog.uuid),
                           decided_at = CAST(:now AS pg_catalog.timestamptz)
                     WHERE id = CAST(:rid AS pg_catalog.uuid)
                       AND status = 'pending'
                    """
                ),
                {"approver": str(actor.user_id), "now": current, "rid": str(request_id)},
            )
            _audit_or_503(
                conn,
                AuditEventInput(
                    actor_user_id=actor.user_id,
                    actor_role=actor.platform_role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=actor.token_hash,
                    action="auth.mfa_reset_rejected",
                    target_resource_type="mfa_reset_request",
                    target_resource_id=str(request_id),
                    outcome="success",
                    metadata={
                        "target_user_id": str(target_uid),
                        "requested_by_id": str(requester_uid),
                        "ticket_ref": str(req_row.ticket_ref),
                    },
                ),
            )
            result = {
                "request_id": str(request_id),
                "status": "rejected",
                "target_user_id": str(target_uid),
            }

    if expired_error is not None:
        raise expired_error
    assert result is not None
    return result
