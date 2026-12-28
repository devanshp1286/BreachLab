"""Session inspection and self-revocation routes (no test login routes)."""

from __future__ import annotations

import uuid

import redis
from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import Engine

from app.api.deps import get_db_engine, get_redis_sync, get_settings, require_active_session, require_csrf
from app.config import Settings
from app.schemas.errors import AppError
from app.services.sessions import (
    ActiveSession,
    clear_session_cookie,
    list_user_sessions,
    revoke_all_user_sessions,
    revoke_session,
)

router = APIRouter(prefix="/api/v1/me/sessions", tags=["sessions"])


@router.get("")
def get_my_sessions(
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    try:
        with engine.begin() as conn:
            sessions = list_user_sessions(
                conn,
                user_id=session.user_id,
                current_session_id=session.session_id,
            )
    except AppError:
        raise
    except Exception as exc:
        raise AppError(
            503,
            "SERVICE_UNAVAILABLE",
            "Session service is temporarily unavailable.",
            retryable=True,
            log_note=type(exc).__name__,
        ) from exc
    return {"sessions": sessions}


@router.delete("/{session_id}")
def delete_my_session(
    session_id: uuid.UUID,
    request: Request,
    response: Response,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
    settings: Settings = Depends(get_settings),
) -> dict[str, object]:
    client_ip = request.client.host if request.client else None
    ua = request.headers.get("user-agent")
    try:
        with engine.begin() as conn:
            revoked = revoke_session(
                conn,
                rclient,
                session_id=session_id,
                actor_user_id=session.user_id,
                actor_role=session.platform_role,
                reason="user_revoked",
                restrict_to_user_id=session.user_id,
                actor_ip=client_ip,
                user_agent=ua,
            )
    except AppError:
        raise
    except Exception as exc:
        raise AppError(
            503,
            "SERVICE_UNAVAILABLE",
            "Session service is temporarily unavailable.",
            retryable=True,
            log_note=type(exc).__name__,
        ) from exc

    if not revoked:
        raise AppError(404, "NOT_FOUND", "Session not found.")
    if session_id == session.session_id:
        clear_session_cookie(response, dev_allow_insecure_localhost=settings.dev_allow_insecure_localhost)
    return {"revoked": True, "session_id": str(session_id)}


@router.post("/revoke-all")
def post_revoke_all_my_sessions(
    request: Request,
    response: Response,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
    settings: Settings = Depends(get_settings),
) -> dict[str, object]:
    client_ip = request.client.host if request.client else None
    ua = request.headers.get("user-agent")
    try:
        with engine.begin() as conn:
            count = revoke_all_user_sessions(
                conn,
                rclient,
                target_user_id=session.user_id,
                actor_user_id=session.user_id,
                actor_role=session.platform_role,
                reason="sign_out_all",
                actor_ip=client_ip,
                user_agent=ua,
            )
    except AppError:
        raise
    except Exception as exc:
        raise AppError(
            503,
            "SERVICE_UNAVAILABLE",
            "Session service is temporarily unavailable.",
            retryable=True,
            log_note=type(exc).__name__,
        ) from exc

    clear_session_cookie(response, dev_allow_insecure_localhost=settings.dev_allow_insecure_localhost)
    return {"revoked_count": count}
