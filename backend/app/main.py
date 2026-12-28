"""BreachLab FastAPI entrypoint (Task 1: fail-fast config & health check only)."""

from __future__ import annotations

import logging
import uuid
from contextlib import asynccontextmanager
from typing import AsyncIterator

import psycopg
import redis.asyncio as aioredis
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.config import Settings

logger = logging.getLogger("breachlab.api")


def _error_payload(
    error_code: str,
    message: str,
    request_id: str,
    *,
    retryable: bool = False,
    retry_after_seconds: int | None = None,
) -> dict[str, object]:
    payload: dict[str, object] = {
        "error_code": error_code,
        "message": message,
        "request_id": request_id,
        "retryable": retryable,
    }
    if retry_after_seconds is not None:
        payload["retry_after_seconds"] = retry_after_seconds
    return payload


def create_app() -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        settings = Settings.load()
        redis_client = aioredis.Redis(
            host=settings.redis_host,
            port=settings.redis_port,
            username=settings.redis_username,
            password=settings.redis_password,
            socket_connect_timeout=2.0,
            socket_timeout=2.0,
            decode_responses=True,
        )
        app.state.settings = settings
        app.state.redis = redis_client
        try:
            yield
        finally:
            await redis_client.aclose()

    app = FastAPI(
        title="BreachLab API",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def add_request_id(request: Request, call_next):
        req_id = str(uuid.uuid4())
        request.state.request_id = req_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = req_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        req_id = getattr(request.state, "request_id", str(uuid.uuid4()))
        code_map = {
            400: "BAD_REQUEST",
            401: "UNAUTHENTICATED",
            403: "FORBIDDEN",
            404: "NOT_FOUND",
            405: "METHOD_NOT_ALLOWED",
            409: "CONFLICT",
            413: "PAYLOAD_TOO_LARGE",
            422: "VALIDATION_ERROR",
            423: "LOCKED",
            429: "RATE_LIMITED",
            503: "SERVICE_UNAVAILABLE",
        }
        error_code = code_map.get(exc.status_code, "REQUEST_ERROR")
        safe_msg = exc.detail if isinstance(exc.detail, str) and exc.status_code < 500 else "Request failed."
        return JSONResponse(
            status_code=exc.status_code,
            content=_error_payload(error_code, safe_msg, req_id, retryable=exc.status_code in {429, 503}),
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, _exc: Exception) -> JSONResponse:
        req_id = getattr(request.state, "request_id", str(uuid.uuid4()))
        logger.error("Unhandled API exception request_id=%s", req_id)
        return JSONResponse(
            status_code=500,
            content=_error_payload("INTERNAL_ERROR", "An unexpected internal error occurred.", req_id),
        )

    @app.get("/api/v1/health")
    async def health(request: Request) -> JSONResponse:
        settings: Settings = request.app.state.settings
        redis_client: aioredis.Redis = request.app.state.redis
        req_id = getattr(request.state, "request_id", str(uuid.uuid4()))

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
        return JSONResponse(
            status_code=503,
            content={
                **_error_payload(
                    "DEPENDENCY_UNAVAILABLE",
                    "One or more required services are unavailable.",
                    req_id,
                    retryable=True,
                ),
                "status": "degraded",
                "checks": {
                    "database": "ok" if db_ok else "unavailable",
                    "redis": "ok" if redis_ok else "unavailable",
                },
            },
        )

    return app


app = create_app()
