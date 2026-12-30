"""BreachLab FastAPI entrypoint (Task 4: error contract, CSRF, sessions, and WebSocket hub)."""

from __future__ import annotations

import asyncio
import logging
import uuid
from contextlib import asynccontextmanager
from typing import AsyncIterator

import psycopg
import redis
import redis.asyncio as aioredis
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from app.api.v1.admin import router as admin_router
from app.api.v1.audit import project_audit_router, router as audit_router
from app.api.v1.auth import auth_router, me_router
from app.api.v1.authorizations import router as authorizations_router
from app.api.v1.budgets import admin_budgets_router, project_budgets_router
from app.api.v1.history import router as history_router
from app.api.v1.intercept import router as intercept_router
from app.api.v1.projects import router as projects_router
from app.api.v1.proxy_ca import router as proxy_ca_router
from app.api.v1.scope import admin_lab_router, router as scope_router
from app.api.v1.sessions import router as sessions_router
from app.api.v1.ws import router as ws_router
from app.config import Settings
from app.db.session import DatabaseConfig, build_engine
from app.schemas.errors import build_error_json, register_exception_handlers
from app.services.budgets import hydrate_global_and_projects_to_redis
from app.services.ws_hub import WebSocketHub

logger = logging.getLogger("breachlab.api")


def create_app(settings_override: Settings | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        settings = settings_override or Settings.load()
        db_cfg = DatabaseConfig(
            host=settings.postgres_host,
            port=settings.postgres_port,
            dbname=settings.postgres_db,
            user=settings.postgres_user,
            password=settings.postgres_password,
        )
        db_engine = build_engine(db_cfg, pool_size=8, max_overflow=8)
        redis_sync = redis.Redis(
            host=settings.redis_host,
            port=settings.redis_port,
            username=settings.redis_username,
            password=settings.redis_password,
            socket_connect_timeout=2.0,
            socket_timeout=2.0,
            decode_responses=True,
        )
        redis_async = aioredis.Redis(
            host=settings.redis_host,
            port=settings.redis_port,
            username=settings.redis_username,
            password=settings.redis_password,
            socket_connect_timeout=2.0,
            socket_timeout=2.0,
            decode_responses=True,
        )
        # Dedicated pub/sub connection: socket_timeout=None prevents spurious idle timeouts.
        redis_pubsub = aioredis.Redis(
            host=settings.redis_host,
            port=settings.redis_port,
            username=settings.redis_username,
            password=settings.redis_password,
            socket_connect_timeout=2.0,
            socket_timeout=None,
            health_check_interval=15,
            decode_responses=True,
        )
        ws_hub = WebSocketHub()
        stop_event = asyncio.Event()
        listener_task = asyncio.create_task(ws_hub.run_revocation_listener(redis_pubsub, stop_event))

        app.state.settings = settings
        app.state.db_engine = db_engine
        app.state.redis_sync = redis_sync
        app.state.redis = redis_async
        app.state.redis_pubsub = redis_pubsub
        app.state.ws_hub = ws_hub
        try:
            hydrate_global_and_projects_to_redis(db_engine, redis_sync)
        except Exception as exc:
            logger.warning("Startup budget/kill-switch Redis hydration failed (%s); staying fail-closed.", type(exc).__name__)
        try:
            yield
        finally:
            stop_event.set()
            listener_task.cancel()
            try:
                await listener_task
            except asyncio.CancelledError:
                pass
            await ws_hub.close_all(code=1001, reason="SERVER_SHUTDOWN")
            await redis_pubsub.aclose()
            await redis_async.aclose()
            redis_sync.close()
            db_engine.dispose()

    app = FastAPI(
        title="BreachLab API",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    register_exception_handlers(app)

    @app.middleware("http")
    async def add_request_id(request: Request, call_next):
        req_id = str(uuid.uuid4())
        request.state.request_id = req_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = req_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/api/v1/health")
    async def health(request: Request) -> JSONResponse:
        settings: Settings = request.app.state.settings
        redis_client: aioredis.Redis = request.app.state.redis
        req_id = str(getattr(request.state, "request_id", uuid.uuid4()))

        db_ok = False
        try:
            async with await psycopg.AsyncConnection.connect(
                host=settings.postgres_host,
                port=settings.postgres_port,
                dbname=settings.postgres_db,
                user=settings.postgres_user,
                password=settings.postgres_password,
                connect_timeout=2,
            ) as conn:
                async with conn.cursor() as cur:
                    await cur.execute("SELECT 1")
                    row = await cur.fetchone()
                    db_ok = row == (1,)
        except Exception:
            logger.warning("Health check database failure request_id=%s", req_id)

        redis_ok = False
        try:
            redis_ok = bool(await redis_client.ping())
        except Exception:
            logger.warning("Health check redis failure request_id=%s", req_id)

        if db_ok and redis_ok:
            return JSONResponse(
                status_code=200,
                content={
                    "status": "ok",
                    "checks": {"database": "ok", "redis": "ok"},
                },
            )
        resp = build_error_json(
            status_code=503,
            error_code="DEPENDENCY_UNAVAILABLE",
            message="One or more required services are unavailable.",
            request_id=req_id,
            retryable=True,
        )
        return resp

    app.include_router(admin_budgets_router)
    app.include_router(admin_lab_router)
    app.include_router(admin_router)
    app.include_router(audit_router)
    app.include_router(auth_router)
    app.include_router(authorizations_router)
    app.include_router(history_router)
    app.include_router(intercept_router)
    app.include_router(me_router)
    app.include_router(project_audit_router)
    app.include_router(project_budgets_router)
    app.include_router(projects_router)
    app.include_router(proxy_ca_router)
    app.include_router(scope_router)
    app.include_router(sessions_router)
    app.include_router(ws_router)
    return app


app = create_app()
