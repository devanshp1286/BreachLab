"""Global and per-project request budget & concurrency limit routes."""

from __future__ import annotations

import uuid

import redis
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, StrictInt
from sqlalchemy import Engine

from app.api.deps import (
    get_db_engine,
    get_redis_sync,
    require_active_session,
    require_admin,
    require_admin_step_up,
)
from app.services.budgets import (
    BudgetLimits,
    get_global_budget,
    get_project_budget,
    update_global_budget,
    update_project_budget,
)
from app.services.sessions import ActiveSession

admin_budgets_router = APIRouter(prefix="/api/v1/admin/budgets", tags=["admin-budgets"])
project_budgets_router = APIRouter(prefix="/api/v1/projects", tags=["project-budgets"])


class UpdateBudgetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rps: StrictInt
    rpm: StrictInt
    rpd: StrictInt
    bytes_per_day: StrictInt
    max_http_conn: StrictInt
    max_ws_conn: StrictInt

    def to_limits(self) -> BudgetLimits:
        return BudgetLimits(
            rps=int(self.rps),
            rpm=int(self.rpm),
            rpd=int(self.rpd),
            bytes_per_day=int(self.bytes_per_day),
            max_http_conn=int(self.max_http_conn),
            max_ws_conn=int(self.max_ws_conn),
        )


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@admin_budgets_router.get("")
def get_admin_budgets(
    _session: ActiveSession = Depends(require_admin),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return get_global_budget(engine, rclient)


@admin_budgets_router.put("")
def put_admin_budgets(
    payload: UpdateBudgetRequest,
    request: Request,
    session: ActiveSession = Depends(require_admin_step_up),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return update_global_budget(
        engine,
        rclient,
        actor=session,
        limits=payload.to_limits(),
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@project_budgets_router.get("/{project_id}/budgets")
def get_proj_budgets(
    project_id: uuid.UUID,
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return get_project_budget(engine, rclient, actor=session, project_id=project_id)


@project_budgets_router.put("/{project_id}/budgets")
def put_proj_budgets(
    project_id: uuid.UUID,
    payload: UpdateBudgetRequest,
    request: Request,
    session: ActiveSession = Depends(require_admin_step_up),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return update_project_budget(
        engine,
        rclient,
        actor=session,
        project_id=project_id,
        limits=payload.to_limits(),
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
