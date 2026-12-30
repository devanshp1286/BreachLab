"""Minimal fail-closed kill-switch state persistence & Redis broadcast hooks (Phase 1 Task 8)."""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from typing import Any

import redis
from sqlalchemy import Connection, Engine, text

from app.db.rls import set_rls_context
from app.schemas.errors import AppError
from app.services.audit import AuditEventInput, AuditWriteError, append_audit_event
from app.services.projects import _load_project_and_role
from app.services.sessions import ActiveSession, WS_REVOCATION_CHANNEL, require_fresh_step_up, utc_now

KILL_SWITCH_CHANNEL = "kill_switch:events"
GLOBAL_SCOPE_KEY = "global"
PROJECT_STOP_ROLES = frozenset({"project_owner", "tester"})


def _project_scope_key(project_id: uuid.UUID) -> str:
    return f"project:{project_id}"


def _redis_key_for_scope(scope_key: str) -> str:
    if scope_key == GLOBAL_SCOPE_KEY:
        return "global:kill_switch"
    pid = scope_key[len("project:") :]
    return f"proj:{pid}:kill_switch"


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


def _sync_redis_state(rclient: redis.Redis, *, scope_key: str, stopped: bool, reason: str | None) -> None:
    try:
        rclient.set(_redis_key_for_scope(scope_key), "1" if stopped else "0")
        rclient.publish(
            KILL_SWITCH_CHANNEL,
            json.dumps(
                {
                    "type": "kill_switch",
                    "scope_key": scope_key,
                    "stopped": stopped,
                    "reason": reason,
                },
                separators=(",", ":"),
            ),
        )
    except Exception as exc:
        raise AppError(
            503,
            "SERVICE_UNAVAILABLE",
            "Kill-switch channel is temporarily unavailable.",
            retryable=True,
        ) from exc


def _format_state(row: Any, *, global_stopped: bool) -> dict[str, Any]:
    stopped = bool(row.stopped) if row is not None else False
    return {
        "scope_key": str(row.scope_key) if row is not None else None,
        "stopped": stopped,
        "global_stopped": global_stopped,
        "effective_stopped": stopped or global_stopped,
        "reason": str(row.reason) if (row is not None and row.reason is not None) else None,
        "engaged_by": str(row.engaged_by) if (row is not None and row.engaged_by is not None) else None,
        "engaged_at": row.engaged_at.isoformat() if (row is not None and row.engaged_at is not None) else None,
        "resumed_by": str(row.resumed_by) if (row is not None and row.resumed_by is not None) else None,
        "resumed_at": row.resumed_at.isoformat() if (row is not None and row.resumed_at is not None) else None,
        "version": int(row.version) if row is not None else 0,
    }


def _clean_reason(raw: str | None, *, required: bool) -> str | None:
    if raw is None:
        if required:
            raise AppError(422, "VALIDATION_ERROR", "A reason is required to resume.")
        return None
    cleaned = raw.strip()
    if required and (len(cleaned) < 1 or len(cleaned) > 500):
        raise AppError(422, "VALIDATION_ERROR", "reason must be between 1 and 500 characters.")
    if len(cleaned) > 500:
        raise AppError(422, "VALIDATION_ERROR", "reason must be at most 500 characters.")
    return cleaned or None


def _upsert_kill_switch(
    conn: Connection,
    *,
    scope_key: str,
    stopped: bool,
    actor_user_id: uuid.UUID,
    reason: str | None,
    now: datetime,
) -> Any:
    if stopped:
        return conn.execute(
            text(
                """
                INSERT INTO public.kill_switch_state (scope_key, stopped, reason, engaged_by, engaged_at, version)
                VALUES (
                    CAST(:sk AS pg_catalog.text),
                    true,
                    CAST(:reason AS pg_catalog.text),
                    CAST(:uid AS pg_catalog.uuid),
                    CAST(:now AS pg_catalog.timestamptz),
                    1
                )
                ON CONFLICT (scope_key) DO UPDATE
                   SET stopped = true,
                       reason = CAST(:reason AS pg_catalog.text),
                       engaged_by = CAST(:uid AS pg_catalog.uuid),
                       engaged_at = CAST(:now AS pg_catalog.timestamptz),
                       version = public.kill_switch_state.version + 1
                RETURNING scope_key, stopped, reason, engaged_by, engaged_at, resumed_by, resumed_at, version
                """
            ),
            {"sk": scope_key, "reason": reason, "uid": str(actor_user_id), "now": now},
        ).one()
    return conn.execute(
        text(
            """
            INSERT INTO public.kill_switch_state (scope_key, stopped, reason, resumed_by, resumed_at, version)
            VALUES (
                CAST(:sk AS pg_catalog.text),
                false,
                CAST(:reason AS pg_catalog.text),
                CAST(:uid AS pg_catalog.uuid),
                CAST(:now AS pg_catalog.timestamptz),
                1
            )
            ON CONFLICT (scope_key) DO UPDATE
               SET stopped = false,
                   reason = CAST(:reason AS pg_catalog.text),
                   resumed_by = CAST(:uid AS pg_catalog.uuid),
                   resumed_at = CAST(:now AS pg_catalog.timestamptz),
                   version = public.kill_switch_state.version + 1
            RETURNING scope_key, stopped, reason, engaged_by, engaged_at, resumed_by, resumed_at, version
            """
        ),
        {"sk": scope_key, "reason": reason, "uid": str(actor_user_id), "now": now},
    ).one()


def get_global_kill_switch(engine: Engine) -> dict[str, Any]:
    with engine.begin() as conn:
        row = conn.execute(
            text(
                """
                SELECT scope_key, stopped, reason, engaged_by, engaged_at, resumed_by, resumed_at, version
                  FROM public.kill_switch_state
                 WHERE scope_key = 'global'
                """
            )
        ).one_or_none()
    global_stopped = bool(row.stopped) if row is not None else False
    return _format_state(row, global_stopped=global_stopped)


def set_global_kill_switch(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    stopped: bool,
    reason: str | None = None,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    if actor.platform_role != "admin":
        raise AppError(403, "FORBIDDEN", "Administrator access is required.")
    current = now or utc_now()
    if not stopped:
        require_fresh_step_up(actor, now=current)
    clean_reason = _clean_reason(reason, required=not stopped)

    dropped_items: list[tuple[uuid.UUID, uuid.UUID]] = []
    with engine.begin() as conn:
        row = _upsert_kill_switch(
            conn,
            scope_key=GLOBAL_SCOPE_KEY,
            stopped=stopped,
            actor_user_id=actor.user_id,
            reason=clean_reason,
            now=current,
        )
        if stopped:
            from app.services.intercept import drop_held_items_in_tx

            set_rls_context(conn, user_id=actor.user_id, platform_role="admin")
            dropped_items = drop_held_items_in_tx(
                conn,
                project_id=None,
                status_value="kill_switch_dropped",
                now=current,
            )
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                action="stop_all.engaged" if stopped else "stop_all.resumed",
                target_resource_type="kill_switch",
                target_resource_id=GLOBAL_SCOPE_KEY,
                outcome="success",
                metadata={
                    "scope": "global",
                    "reason": clean_reason,
                    "version": int(row.version),
                    "intercept_dropped": len(dropped_items),
                },
            ),
        )
        _sync_redis_state(rclient, scope_key=GLOBAL_SCOPE_KEY, stopped=stopped, reason=clean_reason)
    for pid, iid in dropped_items:
        try:
            rclient.publish(
                WS_REVOCATION_CHANNEL,
                json.dumps(
                    {
                        "type": "intercept_item_resolved",
                        "project_id": str(pid),
                        "item_id": str(iid),
                        "status": "kill_switch_dropped",
                        "decision": "drop",
                    },
                    separators=(",", ":"),
                ),
            )
        except Exception:
            pass
    return _format_state(row, global_stopped=stopped)


def get_project_kill_switch(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
) -> dict[str, Any]:
    with engine.begin() as conn:
        _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        rows = conn.execute(
            text(
                """
                SELECT scope_key, stopped, reason, engaged_by, engaged_at, resumed_by, resumed_at, version
                  FROM public.kill_switch_state
                 WHERE scope_key IN ('global', CAST(:pk AS pg_catalog.text))
                """
            ),
            {"pk": _project_scope_key(project_id)},
        ).all()
    by_key = {str(r.scope_key): r for r in rows}
    g_row = by_key.get(GLOBAL_SCOPE_KEY)
    p_row = by_key.get(_project_scope_key(project_id))
    global_stopped = bool(g_row.stopped) if g_row is not None else False
    res = _format_state(p_row, global_stopped=global_stopped)
    res["scope_key"] = _project_scope_key(project_id)
    res["project_id"] = str(project_id)
    return res


def set_project_kill_switch(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    stopped: bool,
    reason: str | None = None,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    current = now or utc_now()
    scope_key = _project_scope_key(project_id)

    with engine.begin() as conn:
        _proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        if stopped:
            if actor.platform_role != "admin" and project_role not in PROJECT_STOP_ROLES:
                raise AppError(403, "FORBIDDEN", "Only Administrators, Project Owners, or Testers can engage Stop-All.")
        else:
            if actor.platform_role != "admin" and project_role != "project_owner":
                raise AppError(403, "FORBIDDEN", "Only Administrators or Project Owners can resume Stop-All.")
            require_fresh_step_up(actor, now=current)

        clean_reason = _clean_reason(reason, required=not stopped)
        dropped_items: list[tuple[uuid.UUID, uuid.UUID]] = []
        row = _upsert_kill_switch(
            conn,
            scope_key=scope_key,
            stopped=stopped,
            actor_user_id=actor.user_id,
            reason=clean_reason,
            now=current,
        )
        if stopped:
            from app.services.intercept import drop_held_items_in_tx

            set_rls_context(
                conn,
                user_id=actor.user_id,
                project_id=project_id,
                platform_role=actor.platform_role,
                project_role=project_role,
            )
            dropped_items = drop_held_items_in_tx(
                conn,
                project_id=project_id,
                status_value="kill_switch_dropped",
                now=current,
            )
        g_stopped = bool(
            conn.execute(
                text("SELECT stopped FROM public.kill_switch_state WHERE scope_key = 'global'")
            ).scalar_one_or_none()
            or False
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
                action="stop_all.engaged" if stopped else "stop_all.resumed",
                target_resource_type="kill_switch",
                target_resource_id=scope_key,
                outcome="success",
                metadata={
                    "scope": "project",
                    "reason": clean_reason,
                    "version": int(row.version),
                    "intercept_dropped": len(dropped_items),
                },
            ),
        )
        _sync_redis_state(rclient, scope_key=scope_key, stopped=stopped, reason=clean_reason)
    for pid, iid in dropped_items:
        try:
            rclient.publish(
                WS_REVOCATION_CHANNEL,
                json.dumps(
                    {
                        "type": "intercept_item_resolved",
                        "project_id": str(pid),
                        "item_id": str(iid),
                        "status": "kill_switch_dropped",
                        "decision": "drop",
                    },
                    separators=(",", ":"),
                ),
            )
        except Exception:
            pass
    res = _format_state(row, global_stopped=g_stopped)
    res["project_id"] = str(project_id)
    return res


def is_kill_switch_stopped(engine: Engine, rclient: redis.Redis, *, project_id: uuid.UUID) -> bool:
    """Fail-closed kill-switch evaluator: unreadable DB or Redis state returns True (stopped)."""
    scope_key = _project_scope_key(project_id)
    try:
        g_val = rclient.get(_redis_key_for_scope(GLOBAL_SCOPE_KEY))
        p_val = rclient.get(_redis_key_for_scope(scope_key))
        if g_val == "1" or p_val == "1":
            return True
    except Exception:
        return True

    try:
        with engine.begin() as conn:
            rows = conn.execute(
                text(
                    """
                    SELECT scope_key, stopped
                      FROM public.kill_switch_state
                     WHERE scope_key IN ('global', CAST(:pk AS pg_catalog.text))
                    """
                ),
                {"pk": scope_key},
            ).all()
    except Exception:
        return True

    for r in rows:
        if bool(r.stopped):
            return True
    return False
