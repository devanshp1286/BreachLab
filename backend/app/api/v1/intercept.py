"""Project intercept settings and queue management API routes (Phase 2 Task 7)."""

from __future__ import annotations

import uuid
from typing import Any

import redis
from fastapi import APIRouter, Depends, Query, Request, Response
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
from app.services.intercept import (
    drop_all_held_intercept_items,
    drop_intercept_item,
    forward_intercept_item,
    get_intercept_item,
    get_intercept_settings,
    list_intercept_items,
    update_intercept_settings,
)
from app.services.sessions import ActiveSession

router = APIRouter(prefix="/api/v1/projects", tags=["intercept"])


class UpdateInterceptSettingsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    intercept_http_requests: bool
    intercept_http_responses: bool
    intercept_ws_messages: bool
    queue_soft_cap: int = Field(default=100, ge=1, le=500)
    queue_hard_cap: int = Field(default=500, ge=1, le=500)
    hold_timeout_seconds: int = Field(default=120, ge=10, le=300)


class ForwardInterceptItemRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    payload: dict[str, Any] | None = None


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.get("/{project_id}/intercept/settings")
def api_get_intercept_settings(
    project_id: uuid.UUID,
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, Any]:
    return get_intercept_settings(engine, actor=session, project_id=project_id)


@router.put("/{project_id}/intercept/settings")
def api_put_intercept_settings(
    project_id: uuid.UUID,
    body: UpdateInterceptSettingsRequest,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    settings: Settings = Depends(get_settings),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, Any]:
    return update_intercept_settings(
        engine,
        rclient,
        settings=settings,
        actor=session,
        project_id=project_id,
        intercept_http_requests=body.intercept_http_requests,
        intercept_http_responses=body.intercept_http_responses,
        intercept_ws_messages=body.intercept_ws_messages,
        queue_soft_cap=body.queue_soft_cap,
        queue_hard_cap=body.queue_hard_cap,
        hold_timeout_seconds=body.hold_timeout_seconds,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.get("/{project_id}/intercept/items")
def api_list_intercept_items(
    project_id: uuid.UUID,
    status: str = Query(default="held", min_length=3, max_length=32),
    limit: int = Query(default=100, ge=1, le=200),
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, Any]:
    return list_intercept_items(engine, actor=session, project_id=project_id, status_filter=status, limit=limit)


@router.get("/{project_id}/intercept/items/{item_id}")
def api_get_intercept_item(
    project_id: uuid.UUID,
    item_id: uuid.UUID,
    request: Request,
    response: Response,
    session: ActiveSession = Depends(require_active_session),
    settings: Settings = Depends(get_settings),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return get_intercept_item(
        engine,
        settings=settings,
        actor=session,
        project_id=project_id,
        item_id=item_id,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.post("/{project_id}/intercept/items/{item_id}/forward")
def api_forward_intercept_item(
    project_id: uuid.UUID,
    item_id: uuid.UUID,
    body: ForwardInterceptItemRequest,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    settings: Settings = Depends(get_settings),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, Any]:
    return forward_intercept_item(
        engine,
        rclient,
        settings=settings,
        actor=session,
        project_id=project_id,
        item_id=item_id,
        edited_payload=body.payload,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.post("/{project_id}/intercept/items/{item_id}/drop")
def api_drop_intercept_item(
    project_id: uuid.UUID,
    item_id: uuid.UUID,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, Any]:
    return drop_intercept_item(
        engine,
        rclient,
        actor=session,
        project_id=project_id,
        item_id=item_id,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.post("/{project_id}/intercept/drop-all")
def api_drop_all_intercept_items(
    project_id: uuid.UUID,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, Any]:
    return drop_all_held_intercept_items(
        engine,
        rclient,
        actor=session,
        project_id=project_id,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
