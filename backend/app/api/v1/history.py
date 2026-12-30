"""Project proxy history search, reveal, update, deletion & capacity status API (Phase 2 Task 9)."""

from __future__ import annotations

import uuid
from datetime import datetime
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
    require_step_up,
)
from app.config import Settings
from app.services.history import (
    DEFAULT_PAGE_SIZE,
    MAX_PAGE_SIZE,
    bulk_delete_history,
    delete_history_item,
    get_history_item,
    get_storage_status,
    reveal_history_item,
    search_history,
    update_history_item,
)
from app.services.sessions import ActiveSession

router = APIRouter(prefix="/api/v1/projects", tags=["history"])


class UpdateHistoryItemRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pinned: bool | None = None
    notes: str | None = Field(default=None, max_length=16_384)
    tags: list[str] | None = Field(default=None, max_length=20)


class RevealHistoryItemRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    part: str = Field(..., min_length=4, max_length=16)
    ws_message_id: uuid.UUID | None = None


class BulkDeleteHistoryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    confirm_count: int = Field(..., ge=0)
    reason: str = Field(default="bulk_delete", min_length=1, max_length=256)
    include_protected: bool = False
    q: str | None = Field(default=None, max_length=256)
    method: str | None = Field(default=None, max_length=32)
    host: str | None = Field(default=None, max_length=253)
    scheme: str | None = Field(default=None, max_length=16)
    protocol: str | None = Field(default=None, max_length=16)
    status_code: int | None = Field(default=None, ge=100, le=599)
    status_min: int | None = Field(default=None, ge=100, le=599)
    status_max: int | None = Field(default=None, ge=100, le=599)
    mime_type: str | None = Field(default=None, max_length=128)
    has_ws: bool | None = None
    pinned: bool | None = None
    lab_override: bool | None = None
    tags: list[str] | None = Field(default=None, max_length=20)
    since: datetime | None = None
    until: datetime | None = None


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.get("/{project_id}/history")
def api_search_history(
    project_id: uuid.UUID,
    q: str | None = Query(default=None, max_length=256),
    method: str | None = Query(default=None, max_length=32),
    host: str | None = Query(default=None, max_length=253),
    scheme: str | None = Query(default=None, max_length=16),
    protocol: str | None = Query(default=None, max_length=16),
    status_code: int | None = Query(default=None, ge=100, le=599),
    status_min: int | None = Query(default=None, ge=100, le=599),
    status_max: int | None = Query(default=None, ge=100, le=599),
    mime_type: str | None = Query(default=None, max_length=128),
    has_ws: bool | None = Query(default=None),
    pinned: bool | None = Query(default=None),
    lab_override: bool | None = Query(default=None),
    tag: list[str] | None = Query(default=None),
    since: datetime | None = Query(default=None),
    until: datetime | None = Query(default=None),
    cursor: str | None = Query(default=None, max_length=256),
    limit: int = Query(default=DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, Any]:
    return search_history(
        engine,
        actor=session,
        project_id=project_id,
        q=q,
        method=method,
        host=host,
        scheme=scheme,
        protocol=protocol,
        status_code=status_code,
        status_min=status_min,
        status_max=status_max,
        mime_type=mime_type,
        has_ws=has_ws,
        pinned=pinned,
        lab_override=lab_override,
        tags=tag,
        since=since,
        until=until,
        cursor=cursor,
        limit=limit,
    )


@router.get("/{project_id}/history/storage")
def api_get_history_storage(
    project_id: uuid.UUID,
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, Any]:
    return get_storage_status(engine, actor=session, project_id=project_id)


@router.post("/{project_id}/history/bulk-delete")
def api_bulk_delete_history(
    project_id: uuid.UUID,
    body: BulkDeleteHistoryRequest,
    request: Request,
    session: ActiveSession = Depends(require_step_up),
    settings: Settings = Depends(get_settings),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, Any]:
    return bulk_delete_history(
        engine,
        rclient,
        settings,
        actor=session,
        project_id=project_id,
        confirm_count=body.confirm_count,
        reason=body.reason,
        include_protected=body.include_protected,
        q=body.q,
        method=body.method,
        host=body.host,
        scheme=body.scheme,
        protocol=body.protocol,
        status_code=body.status_code,
        status_min=body.status_min,
        status_max=body.status_max,
        mime_type=body.mime_type,
        has_ws=body.has_ws,
        pinned=body.pinned,
        lab_override=body.lab_override,
        tags=body.tags,
        since=body.since,
        until=body.until,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.get("/{project_id}/history/{history_id}")
def api_get_history_item(
    project_id: uuid.UUID,
    history_id: uuid.UUID,
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, Any]:
    return get_history_item(engine, actor=session, project_id=project_id, history_id=history_id)


@router.patch("/{project_id}/history/{history_id}")
def api_update_history_item(
    project_id: uuid.UUID,
    history_id: uuid.UUID,
    body: UpdateHistoryItemRequest,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    settings: Settings = Depends(get_settings),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, Any]:
    return update_history_item(
        engine,
        settings,
        actor=session,
        project_id=project_id,
        history_id=history_id,
        pinned=body.pinned,
        notes=body.notes,
        tags=body.tags,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.post("/{project_id}/history/{history_id}/reveal")
def api_reveal_history_item(
    project_id: uuid.UUID,
    history_id: uuid.UUID,
    body: RevealHistoryItemRequest,
    request: Request,
    response: Response,
    session: ActiveSession = Depends(require_csrf),
    settings: Settings = Depends(get_settings),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, Any]:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return reveal_history_item(
        engine,
        settings,
        actor=session,
        project_id=project_id,
        history_id=history_id,
        part=body.part,
        ws_message_id=body.ws_message_id,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.delete("/{project_id}/history/{history_id}")
def api_delete_history_item(
    project_id: uuid.UUID,
    history_id: uuid.UUID,
    request: Request,
    reason: str = Query(default="manual_delete", min_length=1, max_length=256),
    session: ActiveSession = Depends(require_csrf),
    settings: Settings = Depends(get_settings),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, Any]:
    return delete_history_item(
        engine,
        rclient,
        settings,
        actor=session,
        project_id=project_id,
        history_id=history_id,
        reason=reason,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
