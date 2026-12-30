"""Project lifecycle, memberships, RBAC enforcement, RLS context binding, and legal hold."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timedelta
from typing import Any

import redis
from sqlalchemy import Connection, Engine, text
from sqlalchemy.exc import IntegrityError

from app.db.rls import set_rls_context
from app.schemas.errors import AppError
from app.services.audit import AuditEventInput, AuditWriteError, append_audit_event
from app.services.sessions import ActiveSession, WS_REVOCATION_CHANNEL, require_fresh_step_up, utc_now

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]\Z")
VALID_PROJECT_ROLES = frozenset({"project_owner", "tester", "viewer"})
_ROLE_RANK = {"viewer": 1, "tester": 2, "project_owner": 3}

DEFAULT_MAX_PROJECTS = 200
MAX_PROJECT_MEMBERS = 50
DEFAULT_MAX_AUTHZ_DAYS = 90
SOFT_DELETE_RECOVERY_DAYS = 30
EMPTY_SCOPE_HASH = hashlib.sha256(b"[]").hexdigest()

PROJECT_CREATE_LOCK_KEY = 782341982341003
PROJECT_ACCESS_LOCK_NS = 782341004


def acquire_project_access_lock(conn: Connection, project_id: uuid.UUID) -> None:
    """Serialize membership/lifecycle mutations with proxy credential minting per project."""
    subkey = int.from_bytes(project_id.bytes[:4], byteorder="big", signed=True)
    conn.execute(
        text("SELECT pg_catalog.pg_advisory_xact_lock(:ns, :sk)"),
        {"ns": PROJECT_ACCESS_LOCK_NS, "sk": subkey},
    )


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


def _publish_ws_event(rclient: redis.Redis, payload: dict[str, Any]) -> None:
    try:
        rclient.publish(WS_REVOCATION_CHANNEL, json.dumps(payload, separators=(",", ":")))
    except Exception as exc:
        raise AppError(
            503,
            "SERVICE_UNAVAILABLE",
            "Revocation channel is temporarily unavailable.",
            retryable=True,
        ) from exc


def _validate_slug(slug: str) -> str:
    norm = slug.strip()
    if not SLUG_RE.fullmatch(norm):
        raise AppError(
            422,
            "VALIDATION_ERROR",
            "Project slug must be 3-63 lowercase alphanumeric or hyphen characters and cannot start or end with a hyphen.",
        )
    return norm


def _clean_text(value: str, *, field_name: str, min_len: int = 1, max_len: int = 120) -> str:
    cleaned = value.strip()
    if len(cleaned) < min_len or len(cleaned) > max_len:
        raise AppError(422, "VALIDATION_ERROR", f"{field_name} must be between {min_len} and {max_len} characters.")
    return cleaned


def _format_project(row: Any, *, my_project_role: str | None = None, include_settings: bool = True) -> dict[str, Any]:
    data: dict[str, Any] = {
        "project_id": str(row.id),
        "slug": str(row.slug),
        "name": str(row.name),
        "description": str(row.description) if row.description is not None else None,
        "status": str(row.status),
        "legal_hold": bool(row.legal_hold),
        "legal_hold_reason": str(row.legal_hold_reason) if row.legal_hold_reason is not None else None,
        "target_scope_version": int(row.target_scope_version),
        "scope_hash": str(row.scope_hash).strip(),
        "max_authz_days": int(row.max_authz_days),
        "created_by": str(row.created_by),
        "created_at": row.created_at.isoformat(),
    }
    if include_settings:
        data["unredacted_export_enabled"] = bool(row.unredacted_export_enabled)
        data["allow_invalid_upstream_tls"] = bool(getattr(row, "allow_invalid_upstream_tls", False))
    if my_project_role is not None:
        data["project_role"] = my_project_role
    return data


def _format_member(row: Any) -> dict[str, Any]:
    return {
        "project_id": str(row.project_id),
        "user_id": str(row.user_id),
        "email": str(row.email),
        "platform_role": str(row.platform_role),
        "role": str(row.role),
        "added_at": row.added_at.isoformat(),
    }


def _load_project_and_role(
    conn: Connection,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    for_update: bool = False,
) -> tuple[Any, str | None]:
    """Load non-soft-deleted project under FORCE RLS.

    Returns (project_row, project_role) where project_role is None for Admin/Auditor.
    Non-member standard users, missing projects, and soft-deleted projects ALL raise 404
    to prevent project ID enumeration. For mutating calls (for_update=True), authorizes
    admin/project_owner BEFORE issuing SELECT ... FOR UPDATE (since projects_update RLS
    hides non-updatable rows on FOR UPDATE) and re-verifies membership after locking.
    """
    set_rls_context(conn, user_id=actor.user_id, platform_role=actor.platform_role)
    row = conn.execute(
        text(
            """
            SELECT id, slug, name, description, status, legal_hold, legal_hold_reason,
                   target_scope_version, scope_hash, unredacted_export_enabled,
                   allow_invalid_upstream_tls,
                   max_authz_days, created_by, created_at, deleted_at, purge_after
              FROM public.projects
             WHERE id = CAST(:pid AS pg_catalog.uuid)
               AND status <> 'soft_deleted'
            """
        ),
        {"pid": str(project_id)},
    ).one_or_none()
    if row is None:
        raise AppError(404, "NOT_FOUND", "Project not found.")

    project_role: str | None = None
    if actor.platform_role == "standard":
        set_rls_context(conn, user_id=actor.user_id, project_id=project_id, platform_role=actor.platform_role)
        mrow = conn.execute(
            text(
                """
                SELECT role
                  FROM public.project_members
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                   AND user_id = CAST(:uid AS pg_catalog.uuid)
                """
            ),
            {"pid": str(project_id), "uid": str(actor.user_id)},
        ).one_or_none()
        if mrow is None:
            raise AppError(404, "NOT_FOUND", "Project not found.")
        project_role = str(mrow.role)

    set_rls_context(
        conn,
        user_id=actor.user_id,
        project_id=project_id,
        platform_role=actor.platform_role,
        project_role=project_role,
    )
    if for_update:
        if actor.platform_role != "admin" and project_role != "project_owner":
            raise AppError(403, "FORBIDDEN", "Only Administrators or Project Owners can perform this action.")
        row = conn.execute(
            text(
                """
                SELECT id, slug, name, description, status, legal_hold, legal_hold_reason,
                       target_scope_version, scope_hash, unredacted_export_enabled,
                       allow_invalid_upstream_tls,
                       max_authz_days, created_by, created_at, deleted_at, purge_after
                  FROM public.projects
                 WHERE id = CAST(:pid AS pg_catalog.uuid)
                   AND status <> 'soft_deleted'
                   FOR UPDATE
                """
            ),
            {"pid": str(project_id)},
        ).one_or_none()
        if row is None:
            raise AppError(404, "NOT_FOUND", "Project not found.")
        if actor.platform_role == "standard":
            mrow2 = conn.execute(
                text(
                    """
                    SELECT role
                      FROM public.project_members
                     WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                       AND user_id = CAST(:uid AS pg_catalog.uuid)
                    """
                ),
                {"pid": str(project_id), "uid": str(actor.user_id)},
            ).one_or_none()
            if mrow2 is None:
                raise AppError(404, "NOT_FOUND", "Project not found.")
            project_role = str(mrow2.role)
            if project_role != "project_owner":
                raise AppError(403, "FORBIDDEN", "Only Administrators or Project Owners can perform this action.")
            set_rls_context(
                conn,
                user_id=actor.user_id,
                project_id=project_id,
                platform_role=actor.platform_role,
                project_role=project_role,
            )
    return row, project_role


def _revoke_project_proxy_creds(
    conn: Connection,
    *,
    project_id: uuid.UUID,
    now: datetime,
    user_id: uuid.UUID | None = None,
) -> int:
    if user_id is None:
        res = conn.execute(
            text(
                """
                UPDATE public.proxy_credentials
                   SET revoked_at = CAST(:now AS pg_catalog.timestamptz)
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                   AND revoked_at IS NULL
                """
            ),
            {"now": now, "pid": str(project_id)},
        )
    else:
        res = conn.execute(
            text(
                """
                UPDATE public.proxy_credentials
                   SET revoked_at = CAST(:now AS pg_catalog.timestamptz)
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                   AND user_id = CAST(:uid AS pg_catalog.uuid)
                   AND revoked_at IS NULL
                """
            ),
            {"now": now, "pid": str(project_id), "uid": str(user_id)},
        )
    return int(res.rowcount or 0)


def list_projects(engine: Engine, *, actor: ActiveSession) -> list[dict[str, Any]]:
    with engine.begin() as conn:
        set_rls_context(conn, user_id=actor.user_id, platform_role=actor.platform_role)
        if actor.platform_role in {"admin", "auditor"}:
            rows = conn.execute(
                text(
                    """
                    SELECT id, slug, name, description, status, legal_hold, legal_hold_reason,
                           target_scope_version, scope_hash, unredacted_export_enabled,
                           allow_invalid_upstream_tls,
                           max_authz_days, created_by, created_at
                      FROM public.projects
                     WHERE status <> 'soft_deleted'
                     ORDER BY created_at DESC, id ASC
                    """
                )
            ).all()
            include_settings = actor.platform_role == "admin"
            return [_format_project(r, include_settings=include_settings) for r in rows]

        rows = conn.execute(
            text(
                """
                SELECT p.id, p.slug, p.name, p.description, p.status, p.legal_hold, p.legal_hold_reason,
                       p.target_scope_version, p.scope_hash, p.unredacted_export_enabled,
                       p.allow_invalid_upstream_tls,
                       p.max_authz_days, p.created_by, p.created_at, pm.role AS my_role
                  FROM public.projects AS p
                  JOIN public.project_members AS pm
                    ON pm.project_id = p.id
                   AND pm.user_id = CAST(:uid AS pg_catalog.uuid)
                 WHERE p.status <> 'soft_deleted'
                 ORDER BY p.created_at DESC, p.id ASC
                """
            ),
            {"uid": str(actor.user_id)},
        ).all()
        return [_format_project(r, my_project_role=str(r.my_role), include_settings=True) for r in rows]


def create_project(
    engine: Engine,
    *,
    actor: ActiveSession,
    slug: str,
    name: str,
    description: str | None = None,
    max_authz_days: int = DEFAULT_MAX_AUTHZ_DAYS,
    max_projects: int = DEFAULT_MAX_PROJECTS,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    if actor.platform_role != "admin":
        raise AppError(403, "FORBIDDEN", "Only Administrators can create projects.")

    clean_slug = _validate_slug(slug)
    clean_name = _clean_text(name, field_name="name", min_len=1, max_len=120)
    clean_desc = _clean_text(description, field_name="description", min_len=0, max_len=1000) if description is not None else None
    if not (1 <= max_authz_days <= 365):
        raise AppError(422, "VALIDATION_ERROR", "max_authz_days must be between 1 and 365.")

    current = now or utc_now()
    project_id = uuid.uuid4()

    try:
        with engine.begin() as conn:
            # Serialize platform-wide project count check against concurrent creates.
            conn.execute(text("SELECT pg_catalog.pg_advisory_xact_lock(:lk)"), {"lk": PROJECT_CREATE_LOCK_KEY})
            set_rls_context(conn, user_id=actor.user_id, platform_role="admin")
            total = int(conn.execute(text("SELECT count(*) FROM public.projects")).scalar_one())
            if total >= max_projects:
                raise AppError(409, "LIMIT_EXCEEDED", f"Platform limit of {max_projects} projects has been reached.")

            conn.execute(
                text(
                    """
                    INSERT INTO public.projects (
                        id, slug, name, description, status, legal_hold, legal_hold_reason,
                        target_scope_version, scope_hash, unredacted_export_enabled,
                        max_authz_days, created_by, created_at
                    )
                    VALUES (
                        CAST(:id AS pg_catalog.uuid),
                        CAST(:slug AS pg_catalog.text),
                        CAST(:name AS pg_catalog.text),
                        CAST(:desc AS pg_catalog.text),
                        'active',
                        false,
                        NULL,
                        0,
                        CAST(:sh AS pg_catalog.bpchar),
                        false,
                        :max_days,
                        CAST(:cb AS pg_catalog.uuid),
                        CAST(:now AS pg_catalog.timestamptz)
                    )
                    """
                ),
                {
                    "id": str(project_id),
                    "slug": clean_slug,
                    "name": clean_name,
                    "desc": clean_desc,
                    "sh": EMPTY_SCOPE_HASH,
                    "max_days": max_authz_days,
                    "cb": str(actor.user_id),
                    "now": current,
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
                    project_id=project_id,
                    action="project.created",
                    target_resource_type="project",
                    target_resource_id=str(project_id),
                    outcome="success",
                    metadata={"slug": clean_slug, "max_authz_days": max_authz_days},
                ),
            )
            row = conn.execute(
                text(
                    """
                    SELECT id, slug, name, description, status, legal_hold, legal_hold_reason,
                           target_scope_version, scope_hash, unredacted_export_enabled,
                           allow_invalid_upstream_tls,
                           max_authz_days, created_by, created_at
                      FROM public.projects
                     WHERE id = CAST(:id AS pg_catalog.uuid)
                    """
                ),
                {"id": str(project_id)},
            ).one()
    except IntegrityError as exc:
        raise AppError(409, "CONFLICT", "A project with that slug already exists.") from exc

    return _format_project(row, include_settings=True)


def get_project(engine: Engine, *, actor: ActiveSession, project_id: uuid.UUID) -> dict[str, Any]:
    with engine.begin() as conn:
        row, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        return _format_project(row, my_project_role=project_role, include_settings=(actor.platform_role != "auditor"))


def update_project(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    name: str | None = None,
    description: str | None = None,
    unredacted_export_enabled: bool | None = None,
    max_authz_days: int | None = None,
    actor_ip: str | None = None,
    user_agent: str | None = None,
) -> dict[str, Any]:
    if name is None and description is None and unredacted_export_enabled is None and max_authz_days is None:
        raise AppError(422, "VALIDATION_ERROR", "At least one field must be provided.")

    with engine.begin() as conn:
        row, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=True)
        if actor.platform_role != "admin" and project_role != "project_owner":
            raise AppError(403, "FORBIDDEN", "Only Administrators or Project Owners can update project settings.")
        if (unredacted_export_enabled is not None or max_authz_days is not None) and actor.platform_role != "admin":
            raise AppError(403, "FORBIDDEN", "Only Administrators can modify unredacted export policy or max authorization duration.")
        if str(row.status) != "active":
            raise AppError(409, "CONFLICT", "Archived projects cannot be modified.")

        new_name = _clean_text(name, field_name="name", min_len=1, max_len=120) if name is not None else str(row.name)
        new_desc = (
            _clean_text(description, field_name="description", min_len=0, max_len=1000)
            if description is not None
            else (str(row.description) if row.description is not None else None)
        )
        new_unred = bool(unredacted_export_enabled) if unredacted_export_enabled is not None else bool(row.unredacted_export_enabled)
        if max_authz_days is not None:
            if not (1 <= max_authz_days <= 365):
                raise AppError(422, "VALIDATION_ERROR", "max_authz_days must be between 1 and 365.")
            new_max_days = max_authz_days
        else:
            new_max_days = int(row.max_authz_days)

        updated = conn.execute(
            text(
                """
                UPDATE public.projects
                   SET name = CAST(:name AS pg_catalog.text),
                       description = CAST(:desc AS pg_catalog.text),
                       unredacted_export_enabled = :unred,
                       max_authz_days = :max_days
                 WHERE id = CAST(:pid AS pg_catalog.uuid)
                RETURNING id, slug, name, description, status, legal_hold, legal_hold_reason,
                          target_scope_version, scope_hash, unredacted_export_enabled,
                          allow_invalid_upstream_tls,
                          max_authz_days, created_by, created_at
                """
            ),
            {
                "name": new_name,
                "desc": new_desc,
                "unred": new_unred,
                "max_days": new_max_days,
                "pid": str(project_id),
            },
        ).one()

        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=project_role or actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="project.updated",
                target_resource_type="project",
                target_resource_id=str(project_id),
                outcome="success",
                metadata={
                    "unredacted_export_enabled": new_unred,
                    "max_authz_days": new_max_days,
                },
            ),
        )
        return _format_project(updated, my_project_role=project_role, include_settings=True)


def archive_project(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    current = now or utc_now()
    blocked_error: AppError | None = None
    result: dict[str, Any] | None = None

    with engine.begin() as conn:
        acquire_project_access_lock(conn, project_id)
        row, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=True)
        if actor.platform_role != "admin" and project_role != "project_owner":
            raise AppError(403, "FORBIDDEN", "Only Administrators or Project Owners can archive a project.")
        require_fresh_step_up(actor, now=current)

        if bool(row.legal_hold):
            _audit_or_503(
                conn,
                AuditEventInput(
                    actor_user_id=actor.user_id,
                    actor_role=project_role or actor.platform_role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=actor.token_hash,
                    project_id=project_id,
                    action="project.archive_blocked_legal_hold",
                    target_resource_type="project",
                    target_resource_id=str(project_id),
                    outcome="denied",
                    reason_code="LEGAL_HOLD_ACTIVE",
                ),
            )
            blocked_error = AppError(423, "LEGAL_HOLD_ACTIVE", "Project is under legal hold and cannot be archived.")
        elif str(row.status) == "archived":
            raise AppError(409, "CONFLICT", "Project is already archived.")
        else:
            updated = conn.execute(
                text(
                    """
                    UPDATE public.projects
                       SET status = 'archived'
                     WHERE id = CAST(:pid AS pg_catalog.uuid)
                    RETURNING id, slug, name, description, status, legal_hold, legal_hold_reason,
                              target_scope_version, scope_hash, unredacted_export_enabled,
                              allow_invalid_upstream_tls,
                              max_authz_days, created_by, created_at
                    """
                ),
                {"pid": str(project_id)},
            ).one()
            revoked_creds = _revoke_project_proxy_creds(conn, project_id=project_id, now=current)
            _audit_or_503(
                conn,
                AuditEventInput(
                    actor_user_id=actor.user_id,
                    actor_role=project_role or actor.platform_role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=actor.token_hash,
                    project_id=project_id,
                    action="project.archived",
                    target_resource_type="project",
                    target_resource_id=str(project_id),
                    outcome="success",
                    metadata={"revoked_proxy_credentials": revoked_creds},
                ),
            )
            _publish_ws_event(
                rclient,
                {"type": "project_revoked", "project_id": str(project_id), "reason": "project_archived"},
            )
            result = _format_project(updated, my_project_role=project_role, include_settings=True)

    if blocked_error is not None:
        raise blocked_error
    assert result is not None
    return result


def soft_delete_project(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    confirm_slug: str,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    current = now or utc_now()
    purge_after = current + timedelta(days=SOFT_DELETE_RECOVERY_DAYS)
    blocked_error: AppError | None = None
    result: dict[str, Any] | None = None

    with engine.begin() as conn:
        acquire_project_access_lock(conn, project_id)
        row, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=True)
        if actor.platform_role != "admin" and project_role != "project_owner":
            raise AppError(403, "FORBIDDEN", "Only Administrators or Project Owners can delete a project.")
        require_fresh_step_up(actor, now=current)

        if bool(row.legal_hold):
            _audit_or_503(
                conn,
                AuditEventInput(
                    actor_user_id=actor.user_id,
                    actor_role=project_role or actor.platform_role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=actor.token_hash,
                    project_id=project_id,
                    action="project.delete_blocked_legal_hold",
                    target_resource_type="project",
                    target_resource_id=str(project_id),
                    outcome="denied",
                    reason_code="LEGAL_HOLD_ACTIVE",
                ),
            )
            blocked_error = AppError(423, "LEGAL_HOLD_ACTIVE", "Project is under legal hold and cannot be deleted.")
        elif confirm_slug.strip() != str(row.slug):
            raise AppError(422, "VALIDATION_ERROR", "Typed confirmation slug does not match project slug.")
        else:
            conn.execute(
                text(
                    """
                    UPDATE public.projects
                       SET status = 'soft_deleted',
                           deleted_at = CAST(:now AS pg_catalog.timestamptz),
                           purge_after = CAST(:purge AS pg_catalog.timestamptz)
                     WHERE id = CAST(:pid AS pg_catalog.uuid)
                    """
                ),
                {"now": current, "purge": purge_after, "pid": str(project_id)},
            )
            revoked_creds = _revoke_project_proxy_creds(conn, project_id=project_id, now=current)
            _audit_or_503(
                conn,
                AuditEventInput(
                    actor_user_id=actor.user_id,
                    actor_role=project_role or actor.platform_role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=actor.token_hash,
                    project_id=project_id,
                    action="project.soft_deleted",
                    target_resource_type="project",
                    target_resource_id=str(project_id),
                    outcome="success",
                    metadata={
                        "slug": str(row.slug),
                        "purge_after": purge_after.isoformat(),
                        "revoked_proxy_credentials": revoked_creds,
                    },
                ),
            )
            _publish_ws_event(
                rclient,
                {"type": "project_revoked", "project_id": str(project_id), "reason": "project_deleted"},
            )
            result = {
                "project_id": str(project_id),
                "status": "soft_deleted",
                "deleted_at": current.isoformat(),
                "purge_after": purge_after.isoformat(),
            }

    if blocked_error is not None:
        raise blocked_error
    assert result is not None
    return result


def set_legal_hold(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    enabled: bool,
    reason: str,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    clean_reason = _clean_text(reason, field_name="reason", min_len=1, max_len=500)
    current = now or utc_now()

    with engine.begin() as conn:
        row, _ = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=True)
        if actor.platform_role != "admin":
            raise AppError(403, "FORBIDDEN", "Only Administrators can place or lift legal holds.")
        require_fresh_step_up(actor, now=current)

        new_reason = clean_reason if enabled else None
        updated = conn.execute(
            text(
                """
                UPDATE public.projects
                   SET legal_hold = :lh,
                       legal_hold_reason = CAST(:reason AS pg_catalog.text)
                 WHERE id = CAST(:pid AS pg_catalog.uuid)
                RETURNING id, slug, name, description, status, legal_hold, legal_hold_reason,
                          target_scope_version, scope_hash, unredacted_export_enabled,
                          allow_invalid_upstream_tls,
                          max_authz_days, created_by, created_at
                """
            ),
            {"lh": bool(enabled), "reason": new_reason, "pid": str(project_id)},
        ).one()
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="project.legal_hold_enabled" if enabled else "project.legal_hold_released",
                target_resource_type="project",
                target_resource_id=str(project_id),
                outcome="success",
                metadata={"previous_legal_hold": bool(row.legal_hold), "reason": clean_reason},
            ),
        )
        return _format_project(updated, include_settings=True)


def list_project_members(engine: Engine, *, actor: ActiveSession, project_id: uuid.UUID) -> list[dict[str, Any]]:
    with engine.begin() as conn:
        _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        if actor.platform_role == "auditor":
            raise AppError(403, "FORBIDDEN", "Auditors do not have access to project memberships.")
        rows = conn.execute(
            text(
                """
                SELECT pm.project_id, pm.user_id, u.email, u.platform_role, pm.role, pm.added_at
                  FROM public.project_members AS pm
                  JOIN public.users AS u ON u.id = pm.user_id
                 WHERE pm.project_id = CAST(:pid AS pg_catalog.uuid)
                 ORDER BY pm.added_at ASC, pm.user_id ASC
                """
            ),
            {"pid": str(project_id)},
        ).all()
        return [_format_member(r) for r in rows]


def add_project_member(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    target_user_id: uuid.UUID,
    role: str,
    max_members: int = MAX_PROJECT_MEMBERS,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    norm_role = role.strip().lower()
    if norm_role not in VALID_PROJECT_ROLES:
        raise AppError(422, "VALIDATION_ERROR", "Invalid project role; must be project_owner, tester, or viewer.")

    current = now or utc_now()
    try:
        with engine.begin() as conn:
            proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=True)
            if actor.platform_role != "admin" and project_role != "project_owner":
                raise AppError(403, "FORBIDDEN", "Only Administrators or Project Owners can manage project members.")
            if str(proj.status) != "active":
                raise AppError(409, "CONFLICT", "Cannot modify members of an archived project.")

            target_user = conn.execute(
                text("SELECT id, email, platform_role, status FROM public.users WHERE id = CAST(:uid AS pg_catalog.uuid)"),
                {"uid": str(target_user_id)},
            ).one_or_none()
            if target_user is None:
                raise AppError(404, "NOT_FOUND", "User not found.")
            if str(target_user.status) != "active":
                raise AppError(409, "CONFLICT", "Cannot add an inactive user to a project.")

            existing_cnt = int(
                conn.execute(
                    text("SELECT count(*) FROM public.project_members WHERE project_id = CAST(:pid AS pg_catalog.uuid)"),
                    {"pid": str(project_id)},
                ).scalar_one()
            )
            if existing_cnt >= max_members:
                raise AppError(409, "LIMIT_EXCEEDED", f"Project limit of {max_members} members has been reached.")

            conn.execute(
                text(
                    """
                    INSERT INTO public.project_members (project_id, user_id, role, added_at)
                    VALUES (
                        CAST(:pid AS pg_catalog.uuid),
                        CAST(:uid AS pg_catalog.uuid),
                        CAST(:role AS pg_catalog.text),
                        CAST(:now AS pg_catalog.timestamptz)
                    )
                    """
                ),
                {"pid": str(project_id), "uid": str(target_user_id), "role": norm_role, "now": current},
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
                    action="project.member_added",
                    target_resource_type="user",
                    target_resource_id=str(target_user_id),
                    outcome="success",
                    metadata={"role": norm_role},
                ),
            )
            return {
                "project_id": str(project_id),
                "user_id": str(target_user_id),
                "email": str(target_user.email),
                "platform_role": str(target_user.platform_role),
                "role": norm_role,
                "added_at": current.isoformat(),
            }
    except IntegrityError as exc:
        raise AppError(409, "CONFLICT", "User is already a member of this project.") from exc


def update_project_member(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    target_user_id: uuid.UUID,
    role: str,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    norm_role = role.strip().lower()
    if norm_role not in VALID_PROJECT_ROLES:
        raise AppError(422, "VALIDATION_ERROR", "Invalid project role; must be project_owner, tester, or viewer.")

    current = now or utc_now()
    with engine.begin() as conn:
        acquire_project_access_lock(conn, project_id)
        proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=True)
        if actor.platform_role != "admin" and project_role != "project_owner":
            raise AppError(403, "FORBIDDEN", "Only Administrators or Project Owners can manage project members.")
        if str(proj.status) != "active":
            raise AppError(409, "CONFLICT", "Cannot modify members of an archived project.")

        mrow = conn.execute(
            text(
                """
                SELECT pm.project_id, pm.user_id, pm.role, pm.added_at, u.email, u.platform_role
                  FROM public.project_members AS pm
                  JOIN public.users AS u ON u.id = pm.user_id
                 WHERE pm.project_id = CAST(:pid AS pg_catalog.uuid)
                   AND pm.user_id = CAST(:uid AS pg_catalog.uuid)
                   FOR UPDATE OF pm
                """
            ),
            {"pid": str(project_id), "uid": str(target_user_id)},
        ).one_or_none()
        if mrow is None:
            raise AppError(404, "NOT_FOUND", "Project member not found.")

        old_role = str(mrow.role)
        conn.execute(
            text(
                """
                UPDATE public.project_members
                   SET role = CAST(:role AS pg_catalog.text)
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                   AND user_id = CAST(:uid AS pg_catalog.uuid)
                """
            ),
            {"role": norm_role, "pid": str(project_id), "uid": str(target_user_id)},
        )

        downgraded = _ROLE_RANK[norm_role] < _ROLE_RANK[old_role]
        revoked_creds = 0
        if downgraded:
            revoked_creds = _revoke_project_proxy_creds(conn, project_id=project_id, user_id=target_user_id, now=current)

        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=project_role or actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="project.member_role_updated",
                target_resource_type="user",
                target_resource_id=str(target_user_id),
                outcome="success",
                metadata={
                    "old_role": old_role,
                    "new_role": norm_role,
                    "downgraded": downgraded,
                    "revoked_proxy_credentials": revoked_creds,
                },
            ),
        )
        if downgraded:
            _publish_ws_event(
                rclient,
                {
                    "type": "project_member_updated",
                    "project_id": str(project_id),
                    "user_id": str(target_user_id),
                    "reason": "member_role_downgraded",
                },
            )
        return {
            "project_id": str(project_id),
            "user_id": str(target_user_id),
            "email": str(mrow.email),
            "platform_role": str(mrow.platform_role),
            "role": norm_role,
            "added_at": mrow.added_at.isoformat(),
            "revoked_proxy_credentials": revoked_creds,
        }


def remove_project_member(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    target_user_id: uuid.UUID,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    current = now or utc_now()
    with engine.begin() as conn:
        acquire_project_access_lock(conn, project_id)
        proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=True)
        if actor.platform_role != "admin" and project_role != "project_owner":
            raise AppError(403, "FORBIDDEN", "Only Administrators or Project Owners can manage project members.")
        if str(proj.status) != "active":
            raise AppError(409, "CONFLICT", "Cannot modify members of an archived project.")

        deleted = conn.execute(
            text(
                """
                DELETE FROM public.project_members
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                   AND user_id = CAST(:uid AS pg_catalog.uuid)
                RETURNING role
                """
            ),
            {"pid": str(project_id), "uid": str(target_user_id)},
        ).one_or_none()
        if deleted is None:
            raise AppError(404, "NOT_FOUND", "Project member not found.")

        revoked_creds = _revoke_project_proxy_creds(conn, project_id=project_id, user_id=target_user_id, now=current)
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=project_role or actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="project.member_removed",
                target_resource_type="user",
                target_resource_id=str(target_user_id),
                outcome="success",
                metadata={"previous_role": str(deleted.role), "revoked_proxy_credentials": revoked_creds},
            ),
        )
        _publish_ws_event(
            rclient,
            {
                "type": "project_member_revoked",
                "project_id": str(project_id),
                "user_id": str(target_user_id),
                "reason": "member_removed",
            },
        )
        return {
            "project_id": str(project_id),
            "user_id": str(target_user_id),
            "removed": True,
            "revoked_proxy_credentials": revoked_creds,
        }
