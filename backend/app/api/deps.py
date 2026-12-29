"""FastAPI dependencies for session, CSRF, Origin, state gating, and step-up enforcement."""

from __future__ import annotations

from typing import Callable

from fastapi import Depends, Request
import redis
from sqlalchemy import Engine

from app.config import Settings
from app.schemas.errors import AppError
from app.services.sessions import (
    CSRF_HEADER_NAME,
    ActiveSession,
    cookie_name,
    require_fresh_step_up,
    validate_session,
    verify_csrf_token,
    verify_origin,
)


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_db_engine(request: Request) -> Engine:
    return request.app.state.db_engine


def get_redis_sync(request: Request) -> redis.Redis:
    return request.app.state.redis_sync


def _validate_request_session(
    request: Request,
    settings: Settings,
    engine: Engine,
    rclient: redis.Redis,
    *,
    require_state: str,
) -> ActiveSession:
    cname = cookie_name(dev_allow_insecure_localhost=settings.dev_allow_insecure_localhost)
    raw_token = request.cookies.get(cname)
    try:
        with engine.begin() as conn:
            try:
                return validate_session(
                    conn,
                    rclient,
                    session_token=raw_token,
                    salt=settings.session_hash_salt,
                    require_state=require_state,
                    touch=True,
                )
            except AppError as exc:
                if exc.error_code == "SESSION_EXPIRED":
                    conn.commit()
                raise
    except AppError:
        raise
    except Exception as exc:
        raise AppError(
            503,
            "SERVICE_UNAVAILABLE",
            "Authentication service is temporarily unavailable.",
            retryable=True,
            log_note=type(exc).__name__,
        ) from exc


def require_active_session(
    request: Request,
    settings: Settings = Depends(get_settings),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> ActiveSession:
    return _validate_request_session(request, settings, engine, rclient, require_state="active")


def require_session_with_state(required_state: str) -> Callable[..., ActiveSession]:
    def _dep(
        request: Request,
        settings: Settings = Depends(get_settings),
        engine: Engine = Depends(get_db_engine),
        rclient: redis.Redis = Depends(get_redis_sync),
    ) -> ActiveSession:
        return _validate_request_session(request, settings, engine, rclient, require_state=required_state)

    return _dep


def require_csrf(
    request: Request,
    session: ActiveSession = Depends(require_active_session),
    settings: Settings = Depends(get_settings),
) -> ActiveSession:
    verify_origin(
        origin_header=request.headers.get("origin"),
        referer_header=request.headers.get("referer"),
        allowed_origins=settings.allowed_origins,
        require_origin_header=False,
    )
    verify_csrf_token(
        presented_token=request.headers.get(CSRF_HEADER_NAME),
        expected_csrf_hash=session.csrf_token_hash,
        salt=settings.session_hash_salt,
    )
    return session


def require_csrf_for_state(required_state: str) -> Callable[..., ActiveSession]:
    state_dep = require_session_with_state(required_state)

    def _dep(
        request: Request,
        session: ActiveSession = Depends(state_dep),
        settings: Settings = Depends(get_settings),
    ) -> ActiveSession:
        verify_origin(
            origin_header=request.headers.get("origin"),
            referer_header=request.headers.get("referer"),
            allowed_origins=settings.allowed_origins,
            require_origin_header=False,
        )
        verify_csrf_token(
            presented_token=request.headers.get(CSRF_HEADER_NAME),
            expected_csrf_hash=session.csrf_token_hash,
            salt=settings.session_hash_salt,
        )
        return session

    return _dep


def require_step_up(session: ActiveSession = Depends(require_csrf)) -> ActiveSession:
    require_fresh_step_up(session)
    return session


def require_admin(session: ActiveSession = Depends(require_active_session)) -> ActiveSession:
    if session.platform_role != "admin":
        raise AppError(403, "FORBIDDEN", "Administrator access is required.")
    return session


def require_admin_step_up(session: ActiveSession = Depends(require_csrf)) -> ActiveSession:
    if session.platform_role != "admin":
        raise AppError(403, "FORBIDDEN", "Administrator access is required.")
    require_fresh_step_up(session)
    return session


def require_admin_or_auditor(session: ActiveSession = Depends(require_active_session)) -> ActiveSession:
    if session.platform_role not in {"admin", "auditor"}:
        raise AppError(403, "FORBIDDEN", "Administrator or Auditor access is required.")
    return session


def require_admin_or_auditor_step_up(session: ActiveSession = Depends(require_csrf)) -> ActiveSession:
    if session.platform_role not in {"admin", "auditor"}:
        raise AppError(403, "FORBIDDEN", "Administrator or Auditor access is required.")
    require_fresh_step_up(session)
    return session
