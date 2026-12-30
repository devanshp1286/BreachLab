"""Per-project CA, PAC download, and invalid-upstream-TLS routes (Phase 2 Task 4)."""

from __future__ import annotations

import uuid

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
from app.services.pac import generate_project_pac
from app.services.project_ca import (
    download_project_ca_public_cert,
    generate_project_ca,
    get_project_ca,
    get_project_tls_settings,
    rotate_project_ca,
    update_project_tls_settings,
)
from app.services.sessions import ActiveSession

router = APIRouter(prefix="/api/v1/projects", tags=["proxy-ca"])


class UpdateTlsSettingsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allow_invalid_upstream_tls: bool
    reason: str = Field(min_length=1, max_length=500)


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.get("/{project_id}/ca")
def get_ca_metadata(
    project_id: uuid.UUID,
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return get_project_ca(engine, actor=session, project_id=project_id)


@router.post("/{project_id}/ca", status_code=201)
def post_generate_ca(
    project_id: uuid.UUID,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    settings: Settings = Depends(get_settings),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return generate_project_ca(
        engine,
        kek=settings.kek,
        actor=session,
        project_id=project_id,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.get("/{project_id}/ca/download")
def get_ca_download(
    project_id: uuid.UUID,
    request: Request,
    format: str = Query(default="pem", min_length=3, max_length=4),
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
) -> Response:
    payload, media_type, filename = download_project_ca_public_cert(
        engine,
        actor=session,
        project_id=project_id,
        fmt=format,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    return Response(
        content=payload,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@router.post("/{project_id}/ca/rotate")
def post_rotate_ca(
    project_id: uuid.UUID,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    settings: Settings = Depends(get_settings),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return rotate_project_ca(
        engine,
        rclient,
        kek=settings.kek,
        actor=session,
        project_id=project_id,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.get("/{project_id}/proxy/pac")
def get_proxy_pac(
    project_id: uuid.UUID,
    session: ActiveSession = Depends(require_active_session),
    settings: Settings = Depends(get_settings),
    engine: Engine = Depends(get_db_engine),
) -> Response:
    script, filename = generate_project_pac(
        engine,
        actor=session,
        project_id=project_id,
        proxy_host=settings.proxy_listen_host,
        proxy_port=settings.proxy_listen_port,
    )
    return Response(
        content=script.encode("utf-8"),
        media_type="application/x-ns-proxy-autoconfig; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@router.get("/{project_id}/proxy/tls-settings")
def get_tls_settings(
    project_id: uuid.UUID,
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return get_project_tls_settings(engine, actor=session, project_id=project_id)


@router.put("/{project_id}/proxy/tls-settings")
def put_tls_settings(
    project_id: uuid.UUID,
    payload: UpdateTlsSettingsRequest,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return update_project_tls_settings(
        engine,
        rclient,
        actor=session,
        project_id=project_id,
        allow_invalid_upstream_tls=payload.allow_invalid_upstream_tls,
        reason=payload.reason,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
