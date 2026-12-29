"""Target scope, preview-diff, lab targets, and pass-through API routes (Task 10)."""

from __future__ import annotations

import uuid
from datetime import datetime

import redis
from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, ConfigDict, Field, StrictInt
from sqlalchemy import Engine

from app.api.deps import (
    get_db_engine,
    get_redis_sync,
    get_settings,
    require_active_session,
    require_admin,
    require_csrf,
)
from app.config import Settings
from app.services.scope import (
    MAX_PASSTHROUGH_RULES,
    MAX_SCOPE_RULES,
    create_lab_target,
    get_project_passthrough,
    get_project_scope,
    list_admin_lab_targets,
    list_project_lab_targets,
    preview_project_scope_diff,
    revoke_lab_target,
    update_lab_target,
    update_project_passthrough,
    update_project_scope,
)
from app.services.sessions import ActiveSession

router = APIRouter(prefix="/api/v1/projects", tags=["scope"])
admin_lab_router = APIRouter(prefix="/api/v1/admin", tags=["lab-targets"])


class ScopeRulePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_type: str = Field(min_length=1, max_length=16)
    scheme: str | None = Field(default="any", max_length=16)
    host_pattern: str = Field(min_length=1, max_length=255)
    ports: list[StrictInt] | None = None
    path_prefix: str = Field(default="/", max_length=512)


class PreviewScopeDiffRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rules: list[ScopeRulePayload] = Field(max_length=MAX_SCOPE_RULES)


class UpdateScopeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_version: StrictInt = Field(ge=0)
    rules: list[ScopeRulePayload] = Field(max_length=MAX_SCOPE_RULES)


class CreateLabTargetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str = Field(min_length=1, max_length=120)
    cidr: str = Field(min_length=1, max_length=64)
    ports: list[StrictInt]
    justification: str = Field(min_length=1, max_length=500)
    expires_at: datetime | None = None
    expected_scope_version: StrictInt | None = Field(default=None, ge=0)


class UpdateLabTargetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str | None = Field(default=None, min_length=1, max_length=120)
    cidr: str | None = Field(default=None, min_length=1, max_length=64)
    ports: list[StrictInt] | None = None
    justification: str | None = Field(default=None, min_length=1, max_length=500)
    expires_at: datetime | None = None
    expected_scope_version: StrictInt | None = Field(default=None, ge=0)


class PassthroughRulePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host_pattern: str = Field(min_length=1, max_length=255)
    ports: list[StrictInt]
    justification: str = Field(min_length=1, max_length=500)


class UpdatePassthroughRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rules: list[PassthroughRulePayload] = Field(max_length=MAX_PASSTHROUGH_RULES)


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.get("/{project_id}/scope")
def get_scope(
    project_id: uuid.UUID,
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return get_project_scope(engine, actor=session, project_id=project_id)


@router.post("/{project_id}/scope/preview-diff")
def post_scope_preview_diff(
    project_id: uuid.UUID,
    payload: PreviewScopeDiffRequest,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return preview_project_scope_diff(
        engine,
        actor=session,
        project_id=project_id,
        raw_rules=[r.model_dump() for r in payload.rules],
    )


@router.put("/{project_id}/scope")
def put_scope(
    project_id: uuid.UUID,
    payload: UpdateScopeRequest,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return update_project_scope(
        engine,
        rclient,
        actor=session,
        project_id=project_id,
        expected_version=payload.expected_version,
        raw_rules=[r.model_dump() for r in payload.rules],
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@admin_lab_router.get("/lab-targets")
def get_admin_lab_targets(
    project_id: uuid.UUID | None = Query(default=None),
    session: ActiveSession = Depends(require_admin),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return {"lab_targets": list_admin_lab_targets(engine, actor=session, project_id=project_id)}


@router.get("/{project_id}/lab-targets")
def get_project_lab_targets(
    project_id: uuid.UUID,
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return {"lab_targets": list_project_lab_targets(engine, actor=session, project_id=project_id)}


@router.post("/{project_id}/lab-targets", status_code=201)
def post_lab_target(
    project_id: uuid.UUID,
    payload: CreateLabTargetRequest,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
    settings: Settings = Depends(get_settings),
) -> dict[str, object]:
    return create_lab_target(
        engine,
        rclient,
        actor=session,
        settings=settings,
        project_id=project_id,
        label=payload.label,
        raw_cidr=payload.cidr,
        ports=payload.ports,
        justification=payload.justification,
        expires_at=payload.expires_at,
        expected_scope_version=payload.expected_scope_version,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.patch("/{project_id}/lab-targets/{target_id}")
def patch_lab_target(
    project_id: uuid.UUID,
    target_id: uuid.UUID,
    payload: UpdateLabTargetRequest,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
    settings: Settings = Depends(get_settings),
) -> dict[str, object]:
    return update_lab_target(
        engine,
        rclient,
        actor=session,
        settings=settings,
        project_id=project_id,
        target_id=target_id,
        label=payload.label,
        raw_cidr=payload.cidr,
        ports=payload.ports,
        justification=payload.justification,
        expires_at=payload.expires_at,
        expected_scope_version=payload.expected_scope_version,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.delete("/{project_id}/lab-targets/{target_id}")
def delete_lab_target(
    project_id: uuid.UUID,
    target_id: uuid.UUID,
    request: Request,
    expected_scope_version: int | None = Query(default=None, ge=0),
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return revoke_lab_target(
        engine,
        rclient,
        actor=session,
        project_id=project_id,
        target_id=target_id,
        expected_scope_version=expected_scope_version,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.get("/{project_id}/passthrough")
def get_passthrough(
    project_id: uuid.UUID,
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return get_project_passthrough(engine, actor=session, project_id=project_id)


@router.put("/{project_id}/passthrough")
def put_passthrough(
    project_id: uuid.UUID,
    payload: UpdatePassthroughRequest,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
    settings: Settings = Depends(get_settings),
) -> dict[str, object]:
    return update_project_passthrough(
        engine,
        rclient,
        actor=session,
        settings=settings,
        project_id=project_id,
        raw_rules=[r.model_dump() for r in payload.rules],
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
