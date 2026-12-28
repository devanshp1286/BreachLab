"""Transaction-local PostgreSQL Row-Level Security (RLS) context helpers."""

from __future__ import annotations

import uuid

from sqlalchemy import Connection, text
from sqlalchemy.orm import Session

VALID_PLATFORM_ROLES = frozenset({"admin", "auditor", "standard"})
VALID_PROJECT_ROLES = frozenset({"project_owner", "tester", "viewer"})


def set_rls_context(
    target: Connection | Session,
    *,
    user_id: uuid.UUID | str | None = None,
    project_id: uuid.UUID | str | None = None,
    platform_role: str | None = None,
    project_role: str | None = None,
) -> None:
    """Bind fail-closed RLS variables strictly to the current transaction (is_local=true)."""
    uid_str = str(uuid.UUID(str(user_id))) if user_id is not None else ""
    pid_str = str(uuid.UUID(str(project_id))) if project_id is not None else ""

    plat = (platform_role or "").strip().lower()
    if plat and plat not in VALID_PLATFORM_ROLES:
        raise ValueError(f"Invalid platform_role: {platform_role!r}")

    proj = (project_role or "").strip().lower()
    if proj and proj not in VALID_PROJECT_ROLES:
        raise ValueError(f"Invalid project_role: {project_role!r}")

    target.execute(
        text(
            "SELECT "
            "pg_catalog.set_config('app.current_user_id', :uid, true), "
            "pg_catalog.set_config('app.current_project_id', :pid, true), "
            "pg_catalog.set_config('app.platform_role', :plat, true), "
            "pg_catalog.set_config('app.project_role', :proj, true)"
        ),
        {"uid": uid_str, "pid": pid_str, "plat": plat, "proj": proj},
    )


def clear_rls_context(target: Connection | Session) -> None:
    """Reset transaction-local RLS context to empty (fail-closed: 0 rows)."""
    set_rls_context(target)
