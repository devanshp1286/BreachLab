"""Per-{user_id, project_id} revocable proxy credential service (no proxy runtime built here)."""

from __future__ import annotations

import hmac
import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import redis
from sqlalchemy import Connection, Engine, text

from app.crypto.tokens import generate_opaque_token, hash_token
from app.db.rls import clear_rls_context, set_rls_context
from app.schemas.errors import AppError
from app.services.audit import AuditEventInput, AuditWriteError, append_audit_event
from app.services.projects import _load_project_and_role, acquire_project_access_lock
from app.services.sessions import ActiveSession, utc_now

PROXY_CREDENTIAL_TTL = timedelta(hours=12)
PROXY_CRED_REVOCATION_CHANNEL = "proxy_creds:revocations"
PROXY_MINT_PROJECT_ROLES = frozenset({"project_owner", "tester"})


@dataclass(frozen=True, slots=True)
class VerifiedProxyCredential:
    credential_id: uuid.UUID
    user_id: uuid.UUID
    project_id: uuid.UUID
    session_id: uuid.UUID
    platform_role: str
    project_role: str | None
    expires_at: datetime
    session_token_hash: str = ""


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


def _publish_cred_revocation(rclient: redis.Redis, payload: dict[str, Any]) -> None:
    try:
        rclient.publish(PROXY_CRED_REVOCATION_CHANNEL, json.dumps(payload, separators=(",", ":")))
    except Exception as exc:
        raise AppError(
            503,
            "SERVICE_UNAVAILABLE",
            "Revocation channel is temporarily unavailable.",
            retryable=True,
        ) from exc


def _format_cred_metadata(row: Any, *, now: datetime) -> dict[str, Any]:
    revoked_at = row.revoked_at
    expires_at = row.expires_at
    return {
        "credential_id": str(row.id),
        "user_id": str(row.user_id),
        "project_id": str(row.project_id),
        "session_id": str(row.session_id),
        "created_at": row.created_at.isoformat(),
        "expires_at": expires_at.isoformat(),
        "revoked_at": revoked_at.isoformat() if revoked_at is not None else None,
        "active": revoked_at is None and expires_at > now,
    }


def mint_proxy_credential(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    salt: bytes,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Mint (or rotate) the single active proxy credential for (actor.user_id, project_id).

    Secret is returned ONCE and never stored in plaintext, logged, or audited.
    Acquires the per-project advisory lock BEFORE reading project/membership state so
    parallel mints leave strictly 1 active credential and concurrent member removals,
    downgrades, archives, or soft-deletes leave strictly 0.
    """
    current = now or utc_now()
    with engine.begin() as conn:
        acquire_project_access_lock(conn, project_id)
        proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)

        if actor.platform_role != "admin" and project_role not in PROXY_MINT_PROJECT_ROLES:
            raise AppError(403, "FORBIDDEN", "Only Administrators, Project Owners, or Testers can mint proxy credentials.")
        if str(proj.status) != "active":
            raise AppError(409, "CONFLICT", "Cannot mint proxy credentials for an archived project.")

        # Serialize against concurrent logout / password change / MFA reset / disable on the user & session.
        user_status = conn.execute(
            text("SELECT status FROM public.users WHERE id = CAST(:uid AS pg_catalog.uuid) FOR UPDATE"),
            {"uid": str(actor.user_id)},
        ).scalar_one_or_none()
        if user_status != "active":
            raise AppError(401, "UNAUTHENTICATED", "Account is inactive.")

        sess_row = conn.execute(
            text(
                """
                SELECT id, state, expires_at, revoked_at
                  FROM public.sessions
                 WHERE id = CAST(:sid AS pg_catalog.uuid)
                   FOR UPDATE
                """
            ),
            {"sid": str(actor.session_id)},
        ).one_or_none()
        if (
            sess_row is None
            or sess_row.revoked_at is not None
            or str(sess_row.state) != "active"
            or sess_row.expires_at <= current
        ):
            raise AppError(401, "UNAUTHENTICATED", "Session is no longer active.")

        # Revoke any previously active credential for (user_id, project_id) -> atomic rotation / single-active invariant.
        prev_rows = conn.execute(
            text(
                """
                UPDATE public.proxy_credentials
                   SET revoked_at = CAST(:now AS pg_catalog.timestamptz)
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                   AND user_id = CAST(:uid AS pg_catalog.uuid)
                   AND revoked_at IS NULL
                RETURNING id
                """
            ),
            {"now": current, "pid": str(project_id), "uid": str(actor.user_id)},
        ).all()
        rotated_ids = [str(r.id) for r in prev_rows]

        cred_id = uuid.uuid4()
        secret = generate_opaque_token(32)
        token_hash = hash_token(secret, salt)
        expires_at = min(current + PROXY_CREDENTIAL_TTL, sess_row.expires_at)

        conn.execute(
            text(
                """
                INSERT INTO public.proxy_credentials (
                    id, user_id, project_id, session_id, token_hash, created_at, expires_at, revoked_at
                )
                VALUES (
                    CAST(:id AS pg_catalog.uuid),
                    CAST(:uid AS pg_catalog.uuid),
                    CAST(:pid AS pg_catalog.uuid),
                    CAST(:sid AS pg_catalog.uuid),
                    CAST(:th AS pg_catalog.bpchar),
                    CAST(:now AS pg_catalog.timestamptz),
                    CAST(:exp AS pg_catalog.timestamptz),
                    NULL
                )
                """
            ),
            {
                "id": str(cred_id),
                "uid": str(actor.user_id),
                "pid": str(project_id),
                "sid": str(actor.session_id),
                "th": token_hash,
                "now": current,
                "exp": expires_at,
            },
        )

        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=project_role or actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="proxy_credential.rotated" if rotated_ids else "proxy_credential.minted",
                target_resource_type="proxy_credential",
                target_resource_id=str(cred_id),
                outcome="success",
                metadata={
                    "expires_at": expires_at.isoformat(),
                    "rotated_previous_count": len(rotated_ids),
                },
            ),
        )

        for old_id in rotated_ids:
            _publish_cred_revocation(
                rclient,
                {
                    "type": "proxy_credential_revoked",
                    "project_id": str(project_id),
                    "user_id": str(actor.user_id),
                    "credential_id": old_id,
                    "reason": "rotated",
                },
            )

    return {
        "credential_id": str(cred_id),
        "user_id": str(actor.user_id),
        "project_id": str(project_id),
        "session_id": str(actor.session_id),
        "secret": secret,
        "created_at": current.isoformat(),
        "expires_at": expires_at.isoformat(),
        "rotated_previous_count": len(rotated_ids),
    }


def list_proxy_credentials(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Return non-secret metadata only (never returns secret or token_hash)."""
    current = now or utc_now()
    with engine.begin() as conn:
        _proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        if actor.platform_role != "admin" and project_role not in PROXY_MINT_PROJECT_ROLES:
            raise AppError(403, "FORBIDDEN", "Only Administrators, Project Owners, or Testers can view proxy credentials.")

        rows = conn.execute(
            text(
                """
                SELECT id, user_id, project_id, session_id, created_at, expires_at, revoked_at
                  FROM public.proxy_credentials
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                 ORDER BY created_at DESC, id ASC
                """
            ),
            {"pid": str(project_id)},
        ).all()
        return [_format_cred_metadata(r, now=current) for r in rows]


def revoke_proxy_credential(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    credential_id: uuid.UUID,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    current = now or utc_now()
    with engine.begin() as conn:
        acquire_project_access_lock(conn, project_id)
        _proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        if actor.platform_role != "admin" and project_role not in PROXY_MINT_PROJECT_ROLES:
            raise AppError(403, "FORBIDDEN", "Only Administrators, Project Owners, or Testers can revoke proxy credentials.")

        row = conn.execute(
            text(
                """
                UPDATE public.proxy_credentials
                   SET revoked_at = CAST(:now AS pg_catalog.timestamptz)
                 WHERE id = CAST(:cid AS pg_catalog.uuid)
                   AND project_id = CAST(:pid AS pg_catalog.uuid)
                   AND revoked_at IS NULL
                RETURNING id, user_id
                """
            ),
            {"now": current, "cid": str(credential_id), "pid": str(project_id)},
        ).one_or_none()
        if row is None:
            raise AppError(404, "NOT_FOUND", "Proxy credential not found.")

        owner_uid = row.user_id if isinstance(row.user_id, uuid.UUID) else uuid.UUID(str(row.user_id))
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=project_role or actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="proxy_credential.revoked",
                target_resource_type="proxy_credential",
                target_resource_id=str(credential_id),
                outcome="success",
                metadata={"target_user_id": str(owner_uid)},
            ),
        )
        _publish_cred_revocation(
            rclient,
            {
                "type": "proxy_credential_revoked",
                "project_id": str(project_id),
                "user_id": str(owner_uid),
                "credential_id": str(credential_id),
                "reason": "manual_revoked",
            },
        )
    return {"credential_id": str(credential_id), "project_id": str(project_id), "revoked": True}


def verify_proxy_credential(
    conn: Connection,
    *,
    secret: str,
    project_id: uuid.UUID,
    salt: bytes,
    expected_user_id: uuid.UUID | None = None,
    now: datetime | None = None,
) -> VerifiedProxyCredential:
    """Validate a presented proxy credential strictly against its bound {user_id, project_id},
    session state, user status, project status, and current role (for Phase 2 control plane)."""
    if not secret:
        raise AppError(401, "PROXY_CREDENTIAL_INVALID", "Invalid or revoked proxy credential.")
    current = now or utc_now()
    cand_hash = hash_token(secret, salt)

    # FORCE RLS applies to proxy_credentials/projects/project_members; scope narrowly and clear in finally.
    set_rls_context(conn, platform_role="admin")
    try:
        row = conn.execute(
            text(
                """
                SELECT pc.id, pc.user_id, pc.project_id, pc.session_id, pc.token_hash,
                       pc.expires_at, pc.revoked_at,
                       u.platform_role, u.status AS user_status,
                       s.state AS session_state, s.expires_at AS session_expires_at, s.revoked_at AS session_revoked_at,
                       p.status AS project_status,
                       pm.role AS project_role
                  FROM public.proxy_credentials AS pc
                  JOIN public.users AS u ON u.id = pc.user_id
                  JOIN public.sessions AS s ON s.id = pc.session_id
                  JOIN public.projects AS p ON p.id = pc.project_id
                  LEFT JOIN public.project_members AS pm
                    ON pm.project_id = pc.project_id
                   AND pm.user_id = pc.user_id
                 WHERE pc.token_hash = CAST(:th AS pg_catalog.bpchar)
                """
            ),
            {"th": cand_hash},
        ).one_or_none()
    finally:
        clear_rls_context(conn)

    if row is None or not hmac.compare_digest(str(row.token_hash).strip(), cand_hash):
        raise AppError(401, "PROXY_CREDENTIAL_INVALID", "Invalid or revoked proxy credential.")

    row_pid = row.project_id if isinstance(row.project_id, uuid.UUID) else uuid.UUID(str(row.project_id))
    row_uid = row.user_id if isinstance(row.user_id, uuid.UUID) else uuid.UUID(str(row.user_id))
    if row_pid != project_id:
        raise AppError(401, "PROXY_CREDENTIAL_INVALID", "Invalid or revoked proxy credential.")
    if expected_user_id is not None and row_uid != expected_user_id:
        raise AppError(401, "PROXY_CREDENTIAL_INVALID", "Invalid or revoked proxy credential.")

    if row.revoked_at is not None or current >= row.expires_at:
        raise AppError(401, "PROXY_CREDENTIAL_INVALID", "Invalid or revoked proxy credential.")
    if row.user_status != "active" or row.project_status != "active":
        raise AppError(401, "PROXY_CREDENTIAL_INVALID", "Invalid or revoked proxy credential.")
    if (
        row.session_revoked_at is not None
        or str(row.session_state) != "active"
        or current >= row.session_expires_at
    ):
        raise AppError(401, "PROXY_CREDENTIAL_INVALID", "Invalid or revoked proxy credential.")

    plat = str(row.platform_role)
    proj_role = str(row.project_role) if row.project_role is not None else None
    if plat != "admin" and proj_role not in PROXY_MINT_PROJECT_ROLES:
        raise AppError(401, "PROXY_CREDENTIAL_INVALID", "Invalid or revoked proxy credential.")

    return VerifiedProxyCredential(
        credential_id=row.id if isinstance(row.id, uuid.UUID) else uuid.UUID(str(row.id)),
        user_id=row_uid,
        project_id=row_pid,
        session_id=row.session_id if isinstance(row.session_id, uuid.UUID) else uuid.UUID(str(row.session_id)),
        platform_role=plat,
        project_role=proj_role,
        expires_at=row.expires_at,
    )


def authenticate_proxy_credential(
    conn: Connection,
    rclient: redis.Redis,
    *,
    secret: str,
    salt: bytes,
    now: datetime | None = None,
    lock_for_share: bool = False,
) -> VerifiedProxyCredential:
    """Derive {user_id, project_id, role} strictly from a verified proxy credential.

    Never accepts caller-supplied project_id or user_id. Re-queries PostgreSQL and Redis
    session state on every call (zero positive caching) and fails closed (503) if either
    PostgreSQL or Redis is unavailable.
    """
    if not secret or not isinstance(secret, str):
        raise AppError(401, "PROXY_CREDENTIAL_INVALID", "Invalid or revoked proxy credential.")
    if len(secret) > 256:
        raise AppError(401, "PROXY_CREDENTIAL_INVALID", "Invalid or revoked proxy credential.")
    current = now or utc_now()
    cand_hash = hash_token(secret, salt)
    lock_clause = "FOR SHARE OF pc, u, s, p" if lock_for_share else ""

    set_rls_context(conn, platform_role="admin")
    try:
        row = conn.execute(
            text(
                f"""
                SELECT pc.id, pc.user_id, pc.project_id, pc.session_id, pc.token_hash,
                       pc.expires_at, pc.revoked_at,
                       u.platform_role, u.status AS user_status,
                       s.token_hash AS session_token_hash,
                       s.state AS session_state, s.expires_at AS session_expires_at,
                       s.revoked_at AS session_revoked_at,
                       p.status AS project_status,
                       pm.role AS project_role
                  FROM public.proxy_credentials AS pc
                  JOIN public.users AS u ON u.id = pc.user_id
                  JOIN public.sessions AS s ON s.id = pc.session_id
                  JOIN public.projects AS p ON p.id = pc.project_id
                  LEFT JOIN public.project_members AS pm
                    ON pm.project_id = pc.project_id
                   AND pm.user_id = pc.user_id
                 WHERE pc.token_hash = CAST(:th AS pg_catalog.bpchar)
                 {lock_clause}
                """
            ),
            {"th": cand_hash},
        ).one_or_none()
    finally:
        clear_rls_context(conn)

    if row is None or not hmac.compare_digest(str(row.token_hash).strip(), cand_hash):
        raise AppError(401, "PROXY_CREDENTIAL_INVALID", "Invalid or revoked proxy credential.")

    if row.revoked_at is not None or current >= row.expires_at:
        raise AppError(401, "PROXY_CREDENTIAL_INVALID", "Invalid or revoked proxy credential.")
    if row.user_status != "active" or row.project_status != "active":
        raise AppError(401, "PROXY_CREDENTIAL_INVALID", "Invalid or revoked proxy credential.")
    if (
        row.session_revoked_at is not None
        or str(row.session_state) != "active"
        or current >= row.session_expires_at
    ):
        raise AppError(401, "PROXY_CREDENTIAL_INVALID", "Invalid or revoked proxy credential.")

    plat = str(row.platform_role)
    proj_role = str(row.project_role) if row.project_role is not None else None
    if plat != "admin" and proj_role not in PROXY_MINT_PROJECT_ROLES:
        raise AppError(401, "PROXY_CREDENTIAL_INVALID", "Invalid or revoked proxy credential.")

    sess_tok_hash = str(row.session_token_hash).strip()
    try:
        cached_sess = rclient.get(f"sess:{sess_tok_hash}")
    except Exception as exc:
        raise AppError(
            503,
            "SERVICE_UNAVAILABLE",
            "Session revocation store is temporarily unavailable.",
            retryable=True,
        ) from exc
    if cached_sess is None:
        raise AppError(401, "PROXY_CREDENTIAL_INVALID", "Invalid or revoked proxy credential.")

    return VerifiedProxyCredential(
        credential_id=row.id if isinstance(row.id, uuid.UUID) else uuid.UUID(str(row.id)),
        user_id=row.user_id if isinstance(row.user_id, uuid.UUID) else uuid.UUID(str(row.user_id)),
        project_id=row.project_id if isinstance(row.project_id, uuid.UUID) else uuid.UUID(str(row.project_id)),
        session_id=row.session_id if isinstance(row.session_id, uuid.UUID) else uuid.UUID(str(row.session_id)),
        platform_role=plat,
        project_role=proj_role,
        expires_at=row.expires_at,
        session_token_hash=sess_tok_hash,
    )
