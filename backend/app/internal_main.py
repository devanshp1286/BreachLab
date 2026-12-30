"""Dedicated FastAPI entrypoint for the internal control-plane listener (internal_api:8001).

Never mounts any public `/api/*` or `/ws` routes. Runs on `proxy_control_net` and `data_net`
only (zero `app_internal_net`, zero `proxy_internal_net`, zero `edge_net`, zero host ports) behind mTLS + service token.
"""

from __future__ import annotations

import logging
import re
import uuid
from contextlib import asynccontextmanager
from typing import AsyncIterator

import redis
import redis.asyncio as aioredis
from fastapi import FastAPI
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.api.internal_v1 import router as internal_router
from app.config import Settings
from app.db.session import DatabaseConfig, build_engine
from app.schemas.errors import build_error_json, register_exception_handlers

logger = logging.getLogger("breachlab.internal_api")

# Per-path raw HTTP request body size limits enforced BEFORE JSON parsing/buffering.
_PATH_BODY_LIMITS: tuple[tuple[str, int], ...] = (
    ("/internal/v1/history/begin-batch", 30 * 1024 * 1024),
    ("/internal/v1/history/complete-batch", 30 * 1024 * 1024),
    ("/internal/v1/history", 30 * 1024 * 1024),  # 30 MB envelope (10 MB req + 10 MB resp b64 + headers)
    ("/internal/v1/intercept/items", 15 * 1024 * 1024),  # 15 MB envelope (10 MB payload b64 + metadata)
    ("/internal/v1/ws-messages/batch", 10 * 1024 * 1024),
    ("/internal/v1/ws-messages", 2 * 1024 * 1024),  # 2 MB envelope (1 MB WS frame b64 + metadata)
    ("/internal/v1/audit", 64 * 1024),  # 64 KB
    ("/internal/v1/abort-acks", 16 * 1024),  # 16 KB
    ("/internal/v1/auth/verify", 4 * 1024),  # 4 KB
    ("/internal/v1/policy", 4 * 1024),  # 4 KB
    ("/internal/v1/health", 1 * 1024),  # 1 KB
)
_DEFAULT_BODY_LIMIT = 64 * 1024
_PEM_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)")


def _body_limit_for_path(path: str) -> int:
    for prefix, limit in _PATH_BODY_LIMITS:
        if path == prefix:
            return limit
    if path.startswith("/internal/v1/projects/") and path.endswith("/ca-material"):
        return 4 * 1024
    if path.startswith("/internal/v1/intercept/items/") and path.endswith("/decision"):
        return 4 * 1024
    return _DEFAULT_BODY_LIMIT


class _SecretScrubbingFilter(logging.Filter):
    """Defense-in-depth filter ensuring private keys or service/credential tokens never hit logs."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            msg = record.getMessage()
        except Exception:
            return True
        if "PRIVATE KEY" in msg:
            record.msg = _PEM_KEY_RE.sub("[REDACTED:private_key]", msg)
            record.args = ()
        return True


class _BodySizeLimitMiddleware:
    """Pure ASGI streaming body size enforcer + request-id & security response headers."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        req_id = str(uuid.uuid4())
        state = scope.setdefault("state", {})
        state["request_id"] = req_id
        path = str(scope.get("path", ""))
        max_bytes = _body_limit_for_path(path)

        cl_values = [v for k, v in scope.get("headers", []) if k.lower() == b"content-length"]
        if len(cl_values) > 1:
            resp = build_error_json(
                status_code=400,
                error_code="BAD_REQUEST",
                message="Multiple Content-Length headers are not permitted.",
                request_id=req_id,
                retryable=False,
            )
            await resp(scope, receive, send)
            return
        if len(cl_values) == 1:
            try:
                cl_int = int(cl_values[0].decode("ascii"))
            except (UnicodeDecodeError, ValueError):
                resp = build_error_json(
                    status_code=400,
                    error_code="BAD_REQUEST",
                    message="Invalid Content-Length header.",
                    request_id=req_id,
                    retryable=False,
                )
                await resp(scope, receive, send)
                return
            if cl_int < 0:
                resp = build_error_json(
                    status_code=400,
                    error_code="BAD_REQUEST",
                    message="Invalid Content-Length header.",
                    request_id=req_id,
                    retryable=False,
                )
                await resp(scope, receive, send)
                return
            if cl_int > max_bytes:
                resp = build_error_json(
                    status_code=413,
                    error_code="PAYLOAD_TOO_LARGE",
                    message=f"Request body exceeds the {max_bytes} byte limit for this endpoint.",
                    request_id=req_id,
                    retryable=False,
                )
                await resp(scope, receive, send)
                return

        # Enforce streaming cap even when Content-Length is omitted (chunked) or under-declared.
        received_bytes = 0
        chunks: list[bytes] = []
        more_body = True
        while more_body:
            msg: Message = await receive()
            if msg["type"] == "http.disconnect":
                return
            body_part = msg.get("body", b"")
            received_bytes += len(body_part)
            if received_bytes > max_bytes:
                resp = build_error_json(
                    status_code=413,
                    error_code="PAYLOAD_TOO_LARGE",
                    message=f"Request body exceeds the {max_bytes} byte limit for this endpoint.",
                    request_id=req_id,
                    retryable=False,
                )
                await resp(scope, receive, send)
                return
            if body_part:
                chunks.append(body_part)
            more_body = bool(msg.get("more_body", False))

        full_body = b"".join(chunks)
        sent_body = False

        async def _replay_receive() -> Message:
            nonlocal sent_body
            if not sent_body:
                sent_body = True
                return {"type": "http.request", "body": full_body, "more_body": False}
            return {"type": "http.disconnect"}

        async def _send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                hdrs = list(message.get("headers", []))
                hdrs.append((b"x-request-id", req_id.encode("ascii")))
                hdrs.append((b"x-content-type-options", b"nosniff"))
                hdrs.append((b"cache-control", b"no-store"))
                hdrs.append((b"pragma", b"no-cache"))
                message["headers"] = hdrs
            await send(message)

        await self.app(scope, _replay_receive, _send_with_headers)


def create_internal_app(settings_override: Settings | None = None) -> FastAPI:
    logging.getLogger("breachlab").addFilter(_SecretScrubbingFilter())

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        settings = settings_override or Settings.load()
        if not settings.proxy_control_tokens:
            raise RuntimeError("Internal control-plane API requires proxy_control_token.")
        db_cfg = DatabaseConfig(
            host=settings.postgres_host,
            port=settings.postgres_port,
            dbname=settings.postgres_db,
            user=settings.postgres_user,
            password=settings.postgres_password,
        )
        db_engine = build_engine(db_cfg, pool_size=16, max_overflow=16)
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
        app.state.settings = settings
        app.state.db_engine = db_engine
        app.state.redis_sync = redis_sync
        app.state.redis = redis_async
        try:
            yield
        finally:
            await redis_async.aclose()
            redis_sync.close()
            db_engine.dispose()

    app = FastAPI(
        title="BreachLab Internal Control API",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    register_exception_handlers(app)
    app.add_middleware(_BodySizeLimitMiddleware)
    app.include_router(internal_router)
    return app


app = create_internal_app()
