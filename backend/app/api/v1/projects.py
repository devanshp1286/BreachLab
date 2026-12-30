"""Project CRUD, memberships, RBAC matrix, archive/soft-delete, and legal hold routes."""

from __future__ import annotations

import uuid

import redis
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Engine

from app.api.deps import (
    get_db_engine,
    get_redis_sync,
    get_settings,
    require_active_session,
    require_csrf,
)
from app.config import Settings
from app.services.kill_switch import get_project_kill_switch, set_project_kill_switch
from app.services.budgets import sync_project_budget_to_redis
from app.services.proxy_credentials import (
    list_proxy_credentials,
    mint_proxy_credential,
    revoke_proxy_credential,
)
from app.services.projects import (
    DEFAULT_MAX_AUTHZ_DAYS,
    add_project_member,
    archive_project,
    create_project,
    get_project,
    list_project_members,
    list_projects,
    remove_project_member,
    set_legal_hold,
    soft_delete_project,
    update_project,
    update_project_member,
)
from app.services.sessions import ActiveSession

router = APIRouter(prefix="/api/v1/projects", tags=["projects"])


class CreateProjectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    slug: str = Field(min_length=3, max_length=63)
    name: str = Field(min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    max_authz_days: int = Field(default=DEFAULT_MAX_AUTHZ_DAYS, ge=1, le=365)


class UpdateProjectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    unredacted_export_enabled: bool | None = None
    max_authz_days: int | None = Field(default=None, ge=1, le=365)


class DeleteProjectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirm_slug: str = Field(min_length=1, max_length=63)


class LegalHoldRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool
    reason: str = Field(min_length=1, max_length=500)


class AddMemberRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: uuid.UUID
    role: str = Field(min_length=1, max_length=32)


class UpdateMemberRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: str = Field(min_length=1, max_length=32)


class KillSwitchStopRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=500)


class KillSwitchResumeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=500)


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.get("")
def get_projects(
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return {"projects": list_projects(engine, actor=session)}


@router.post("", status_code=201)
def post_project(
    payload: CreateProjectRequest,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    created = create_project(
        engine,
        actor=session,
        slug=payload.slug,
        name=payload.name,
        description=payload.description,
        max_authz_days=payload.max_authz_days,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    try:
        sync_project_budget_to_redis(engine, rclient, project_id=uuid.UUID(str(created["project_id"])))
    except Exception:
        # Leave unhydrated if Redis is unavailable so egress/budgets stay fail-closed.
        pass
    return created


@router.get("/{project_id}")
def get_project_detail(
    project_id: uuid.UUID,
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return get_project(engine, actor=session, project_id=project_id)


@router.patch("/{project_id}")
def patch_project(
    project_id: uuid.UUID,
    payload: UpdateProjectRequest,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return update_project(
        engine,
        actor=session,
        project_id=project_id,
        name=payload.name,
        description=payload.description,
        unredacted_export_enabled=payload.unredacted_export_enabled,
        max_authz_days=payload.max_authz_days,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.post("/{project_id}/archive")
def post_archive_project(
    project_id: uuid.UUID,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return archive_project(
        engine,
        rclient,
        actor=session,
        project_id=project_id,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.delete("/{project_id}")
def delete_project(
    project_id: uuid.UUID,
    payload: DeleteProjectRequest,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return soft_delete_project(
        engine,
        rclient,
        actor=session,
        project_id=project_id,
        confirm_slug=payload.confirm_slug,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.post("/{project_id}/legal-hold")
def post_project_legal_hold(
    project_id: uuid.UUID,
    payload: LegalHoldRequest,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return set_legal_hold(
        engine,
        actor=session,
        project_id=project_id,
        enabled=payload.enabled,
        reason=payload.reason,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.get("/{project_id}/members")
def get_members(
    project_id: uuid.UUID,
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return {"members": list_project_members(engine, actor=session, project_id=project_id)}


@router.post("/{project_id}/members", status_code=201)
def post_member(
    project_id: uuid.UUID,
    payload: AddMemberRequest,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return add_project_member(
        engine,
        actor=session,
        project_id=project_id,
        target_user_id=payload.user_id,
        role=payload.role,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.patch("/{project_id}/members/{user_id}")
def patch_member(
    project_id: uuid.UUID,
    user_id: uuid.UUID,
    payload: UpdateMemberRequest,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return update_project_member(
        engine,
        rclient,
        actor=session,
        project_id=project_id,
        target_user_id=user_id,
        role=payload.role,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.delete("/{project_id}/members/{user_id}")
def delete_member(
    project_id: uuid.UUID,
    user_id: uuid.UUID,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return remove_project_member(
        engine,
        rclient,
        actor=session,
        project_id=project_id,
        target_user_id=user_id,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.get("/{project_id}/proxy-credentials")
def get_proxy_credentials(
    project_id: uuid.UUID,
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return {"credentials": list_proxy_credentials(engine, actor=session, project_id=project_id)}


@router.post("/{project_id}/proxy-credentials", status_code=201)
def post_proxy_credential(
    project_id: uuid.UUID,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    settings: Settings = Depends(get_settings),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return mint_proxy_credential(
        engine,
        rclient,
        actor=session,
        project_id=project_id,
        salt=settings.session_hash_salt,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.delete("/{project_id}/proxy-credentials/{credential_id}")
def delete_proxy_credential(
    project_id: uuid.UUID,
    credential_id: uuid.UUID,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return revoke_proxy_credential(
        engine,
        rclient,
        actor=session,
        project_id=project_id,
        credential_id=credential_id,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.get("/{project_id}/kill-switch")
def get_proj_kill_switch(
    project_id: uuid.UUID,
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return get_project_kill_switch(engine, actor=session, project_id=project_id)


@router.post("/{project_id}/stop-all")
def post_proj_stop_all(
    project_id: uuid.UUID,
    request: Request,
    payload: KillSwitchStopRequest | None = None,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return set_project_kill_switch(
        engine,
        rclient,
        actor=session,
        project_id=project_id,
        stopped=True,
        reason=payload.reason if payload is not None else None,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.post("/{project_id}/resume")
def post_proj_resume(
    project_id: uuid.UUID,
    payload: KillSwitchResumeRequest,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return set_project_kill_switch(
        engine,
        rclient,
        actor=session,
        project_id=project_id,
        stopped=False,
        reason=payload.reason,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
