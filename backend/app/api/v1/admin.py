"""Admin user management and dual-control MFA reset routes."""

from __future__ import annotations

import uuid

import redis
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Engine

from app.api.deps import (
    get_db_engine,
    get_redis_sync,
    require_admin,
    require_admin_step_up,
    require_csrf,
)
from app.schemas.errors import AppError
from app.services.admin import (
    admin_revoke_user_sessions,
    approve_mfa_reset_request,
    create_user,
    initiate_mfa_reset,
    list_mfa_reset_requests,
    list_users,
    reject_mfa_reset_request,
    update_user,
)
from app.services.kill_switch import get_global_kill_switch, set_global_kill_switch
from app.services.sessions import ActiveSession

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])


class CreateUserRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=12, max_length=128)
    platform_role: str = Field(default="standard", min_length=1, max_length=32)


class UpdateUserRequest(BaseModel):
    platform_role: str | None = Field(default=None, min_length=1, max_length=32)
    status: str | None = Field(default=None, min_length=1, max_length=32)
    unlock: bool = False


class MFAResetRequestBody(BaseModel):
    ticket_ref: str = Field(min_length=1, max_length=128)
    reason: str = Field(min_length=1, max_length=500)


class GlobalStopAllRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=500)


class GlobalResumeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=500)


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.get("/users")
def get_admin_users(
    _session: ActiveSession = Depends(require_admin),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return {"users": list_users(engine)}


@router.post("/users", status_code=201)
def post_admin_user(
    payload: CreateUserRequest,
    request: Request,
    session: ActiveSession = Depends(require_admin_step_up),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    user = create_user(
        engine,
        actor=session,
        email=payload.email,
        password=payload.password,
        platform_role=payload.platform_role,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    return user


@router.patch("/users/{user_id}")
def patch_admin_user(
    user_id: uuid.UUID,
    payload: UpdateUserRequest,
    request: Request,
    session: ActiveSession = Depends(require_admin_step_up),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return update_user(
        engine,
        rclient,
        actor=session,
        target_user_id=user_id,
        platform_role=payload.platform_role,
        status=payload.status,
        unlock=payload.unlock,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.delete("/users/{user_id}/sessions")
def delete_admin_user_sessions(
    user_id: uuid.UUID,
    request: Request,
    session: ActiveSession = Depends(require_admin_step_up),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return admin_revoke_user_sessions(
        engine,
        rclient,
        actor=session,
        target_user_id=user_id,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.post("/users/{user_id}/mfa-reset")
def post_admin_user_mfa_reset(
    user_id: uuid.UUID,
    payload: MFAResetRequestBody,
    request: Request,
    session: ActiveSession = Depends(require_admin_step_up),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return initiate_mfa_reset(
        engine,
        rclient,
        actor=session,
        target_user_id=user_id,
        ticket_ref=payload.ticket_ref,
        reason=payload.reason,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.get("/mfa-reset-requests")
def get_admin_mfa_reset_requests(
    _session: ActiveSession = Depends(require_admin),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return {"requests": list_mfa_reset_requests(engine)}


@router.post("/mfa-reset-requests/{request_id}/approve")
def post_approve_mfa_reset_request(
    request_id: uuid.UUID,
    request: Request,
    session: ActiveSession = Depends(require_admin_step_up),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return approve_mfa_reset_request(
        engine,
        rclient,
        actor=session,
        request_id=request_id,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.post("/mfa-reset-requests/{request_id}/reject")
def post_reject_mfa_reset_request(
    request_id: uuid.UUID,
    request: Request,
    session: ActiveSession = Depends(require_admin_step_up),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return reject_mfa_reset_request(
        engine,
        actor=session,
        request_id=request_id,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.get("/kill-switch")
def get_admin_kill_switch(
    _session: ActiveSession = Depends(require_admin),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return get_global_kill_switch(engine)


@router.post("/stop-all")
def post_admin_stop_all(
    request: Request,
    payload: GlobalStopAllRequest | None = None,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    # Global Stop-All engages instantly (zero step-up required), Admin only.
    if session.platform_role != "admin":
        raise AppError(403, "FORBIDDEN", "Administrator access is required.")
    return set_global_kill_switch(
        engine,
        rclient,
        actor=session,
        stopped=True,
        reason=payload.reason if payload is not None else None,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.post("/resume")
def post_admin_resume(
    payload: GlobalResumeRequest,
    request: Request,
    session: ActiveSession = Depends(require_admin_step_up),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return set_global_kill_switch(
        engine,
        rclient,
        actor=session,
        stopped=False,
        reason=payload.reason,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
