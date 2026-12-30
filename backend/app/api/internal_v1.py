"""Internal control-plane FastAPI routes (mounted ONLY on internal_api:8001, never on backend:8000)."""

from __future__ import annotations

import hmac
import json
import logging
import uuid
from typing import Any, Literal

import psycopg
import redis
from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import Engine

from app.config import Settings
from app.schemas.errors import AppError
from app.services.internal_control import (
    enqueue_intercept_item,
    get_intercept_item_decision,
    get_proxy_policy_snapshot,
    persist_proxy_history,
    persist_proxy_history_begin_batch,
    persist_proxy_history_complete_batch,
    persist_proxy_ws_message,
    persist_proxy_ws_messages_batch,
    record_abort_ack,
    release_project_ca_material,
    submit_proxy_audit_event,
)
from app.services.proxy_credentials import VerifiedProxyCredential, authenticate_proxy_credential

logger = logging.getLogger("breachlab.internal_api")

SERVICE_TOKEN_HEADER = "x-breachlab-service-token"
PROXY_CREDENTIAL_HEADER = "x-breachlab-proxy-credential"

FORBIDDEN_IDENTITY_HEADERS = frozenset(
    {
        "x-project-id",
        "x-user-id",
        "x-actor-user-id",
        "x-actor-role",
        "x-service-id",
        "x-session-id",
    }
)
FORBIDDEN_QUERY_PARAMS = frozenset(
    {
        "project_id",
        "user_id",
        "actor_user_id",
        "actor_role",
        "service_id",
        "session_id",
        "token",
        "service_token",
        "credential",
        "proxy_credential",
        "api_key",
        "auth",
    }
)

MAX_AUDIT_METADATA_JSON_BYTES = 32 * 1024
MAX_HEADERS_COUNT = 256
MAX_HEADER_NAME_LEN = 128
MAX_HEADER_VALUE_LEN = 16_384

router = APIRouter(prefix="/internal/v1", tags=["internal-control"])


def _get_settings(request: Request) -> Settings:
    return request.app.state.settings


def _get_engine(request: Request) -> Engine:
    return request.app.state.db_engine


def _get_redis_sync(request: Request) -> redis.Redis:
    return request.app.state.redis_sync


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def require_service_token(
    request: Request,
    settings: Settings = Depends(_get_settings),
) -> None:
    """Authenticate internal service caller with constant-time check against active/rotated tokens."""
    for qk in request.query_params.keys():
        if qk.lower() in FORBIDDEN_QUERY_PARAMS:
            raise AppError(400, "BAD_REQUEST", "Identity and credential parameters are forbidden in query strings.")
    for hk in request.headers.keys():
        if hk.lower() in FORBIDDEN_IDENTITY_HEADERS:
            raise AppError(403, "IDENTITY_OVERRIDE_FORBIDDEN", "Caller-supplied identity headers are not trusted.")

    service_tokens = request.headers.getlist(SERVICE_TOKEN_HEADER)
    if len(service_tokens) > 1:
        raise AppError(400, "BAD_REQUEST", "Duplicate service token headers are not permitted.")
    presented = service_tokens[0] if service_tokens else None
    if not presented or not settings.proxy_control_tokens:
        raise AppError(401, "INTERNAL_AUTH_REQUIRED", "Valid internal service authentication is required.")
    if len(presented) > 512:
        raise AppError(401, "INTERNAL_AUTH_INVALID", "Invalid internal service token.")

    matched = False
    for candidate in settings.proxy_control_tokens:
        if hmac.compare_digest(presented, candidate):
            matched = True
    if not matched:
        raise AppError(401, "INTERNAL_AUTH_INVALID", "Invalid internal service token.")


def require_proxy_credential(
    request: Request,
    _: None = Depends(require_service_token),
    settings: Settings = Depends(_get_settings),
    engine: Engine = Depends(_get_engine),
    rclient: redis.Redis = Depends(_get_redis_sync),
) -> tuple[VerifiedProxyCredential, str]:
    """Derive {user_id, project_id, role} strictly from PostgreSQL + Redis on EVERY request."""
    cred_headers = request.headers.getlist(PROXY_CREDENTIAL_HEADER)
    if len(cred_headers) > 1:
        raise AppError(400, "BAD_REQUEST", "Duplicate proxy credential headers are not permitted.")
    secret = cred_headers[0] if cred_headers else None
    if not secret:
        raise AppError(401, "PROXY_CREDENTIAL_INVALID", "Valid proxy credential is required.")
    try:
        with engine.begin() as conn:
            cred = authenticate_proxy_credential(
                conn,
                rclient,
                secret=secret,
                salt=settings.session_hash_salt,
            )
        return cred, secret
    except AppError:
        raise
    except Exception as exc:
        logger.warning("Proxy credential verification backend failure type=%s", type(exc).__name__)
        raise AppError(
            503,
            "SERVICE_UNAVAILABLE",
            "Proxy authentication service is temporarily unavailable.",
            retryable=True,
        ) from exc


class HeaderPair(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=MAX_HEADER_NAME_LEN)
    value: str = Field(min_length=0, max_length=MAX_HEADER_VALUE_LEN)


class EmptyVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PersistHistoryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    protocol: Literal["http/1.1", "h2", "ws", "wss"]
    method: str = Field(min_length=1, max_length=32)
    scheme: Literal["http", "https", "ws", "wss"]
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(ge=1, le=65535)
    raw_url: str = Field(min_length=1, max_length=8192)
    request_headers: list[HeaderPair] = Field(default_factory=list, max_length=MAX_HEADERS_COUNT)
    request_body_b64: str | None = None
    request_truncated: bool = False
    status_code: int | None = Field(default=None, ge=100, le=599)
    mime_type: str | None = Field(default=None, max_length=256)
    response_headers: list[HeaderPair] = Field(default_factory=list, max_length=MAX_HEADERS_COUNT)
    response_body_b64: str | None = None
    response_truncated: bool = False
    duration_ms: int = Field(default=0, ge=0, le=3_600_000)
    tls_version: str | None = Field(default=None, max_length=32)
    scope_rule_id: uuid.UUID | None = None
    authz_id: uuid.UUID | None = None
    lab_override: bool = False


class PersistWsMessageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    history_id: uuid.UUID
    seq_no: int = Field(ge=1)
    direction: Literal["client_to_server", "server_to_client"]
    opcode: Literal["text", "binary", "close"]
    compressed: bool = False
    payload_b64: str | None = None


class HistoryBeginItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    history_id: uuid.UUID
    protocol: Literal["http/1.1", "h2", "ws", "wss"]
    method: str = Field(min_length=1, max_length=32)
    scheme: Literal["http", "https", "ws", "wss"]
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(ge=1, le=65535)
    raw_url: str = Field(min_length=1, max_length=8192)
    request_headers: list[HeaderPair] = Field(default_factory=list, max_length=MAX_HEADERS_COUNT)
    request_body_b64: str | None = None
    request_truncated: bool = False
    tls_version: str | None = Field(default=None, max_length=32)
    scope_rule_id: uuid.UUID | None = None
    authz_id: uuid.UUID | None = None
    lab_override: bool = False


class HistoryBeginBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[HistoryBeginItem] = Field(min_length=1, max_length=50)


class HistoryCompleteItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    history_id: uuid.UUID
    raw_url: str = Field(min_length=1, max_length=8192)
    request_body_b64: str | None = None
    request_truncated: bool = False
    status_code: int | None = Field(default=None, ge=100, le=599)
    mime_type: str | None = Field(default=None, max_length=256)
    response_headers: list[HeaderPair] = Field(default_factory=list, max_length=MAX_HEADERS_COUNT)
    response_body_b64: str | None = None
    response_truncated: bool = False
    duration_ms: int = Field(default=0, ge=0, le=3_600_000)
    tls_version: str | None = Field(default=None, max_length=32)


class HistoryCompleteBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[HistoryCompleteItem] = Field(min_length=1, max_length=50)


class WsMessageBatchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[PersistWsMessageRequest] = Field(min_length=1, max_length=50)


class EnqueueInterceptRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    item_kind: Literal["http_request", "http_response", "ws_client_to_server", "ws_server_to_client"]
    method: str | None = Field(default=None, min_length=1, max_length=32)
    target_host: str = Field(min_length=1, max_length=253)
    target_port: int = Field(ge=1, le=65535)
    scheme: Literal["http", "https", "ws", "wss"]
    raw_url: str = Field(min_length=1, max_length=8192)
    scope_hash_at_capture: str = Field(pattern=r"^[0-9a-f]{64}$")
    authz_id: uuid.UUID | None = None
    lab_override: bool = False
    content_type: str | None = Field(default=None, max_length=256)
    content_encoding: str | None = Field(default=None, max_length=128)
    payload_b64: str | None = None


class SubmitProxyAuditRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str = Field(min_length=3, max_length=80)
    target_resource_type: str = Field(min_length=1, max_length=64)
    target_resource_id: str | None = Field(default=None, max_length=256)
    outcome: Literal["allowed", "denied", "success", "failure"]
    reason_code: str | None = Field(default=None, max_length=80)
    target_host: str | None = Field(default=None, max_length=253)
    lab_override: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("metadata")
    @classmethod
    def _bound_metadata(cls, v: dict[str, Any]) -> dict[str, Any]:
        encoded = json.dumps(v, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        if len(encoded) > MAX_AUDIT_METADATA_JSON_BYTES:
            raise ValueError("metadata exceeds 32 KB limit")
        return v


class AbortAckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    trigger: str = Field(min_length=1, max_length=64)
    aborted_http: int = Field(default=0, ge=0, le=1_000_000)
    aborted_ws: int = Field(default=0, ge=0, le=1_000_000)
    aborted_passthrough: int = Field(default=0, ge=0, le=1_000_000)
    aborted_intercept: int = Field(default=0, ge=0, le=1_000_000)
    elapsed_ms: int = Field(default=0, ge=0, le=300_000)


@router.get("/health", dependencies=[Depends(require_service_token)])
async def internal_health(
    request: Request,
    settings: Settings = Depends(_get_settings),
) -> dict[str, object]:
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
                db_ok = (await cur.fetchone()) == (1,)
    except Exception:
        logger.warning("Internal API health database failure")

    redis_ok = False
    try:
        redis_ok = bool(await request.app.state.redis.ping())
    except Exception:
        logger.warning("Internal API health redis failure")

    if not (db_ok and redis_ok):
        raise AppError(503, "DEPENDENCY_UNAVAILABLE", "One or more required services are unavailable.", retryable=True)
    return {"status": "ok", "checks": {"database": "ok", "redis": "ok"}}


@router.post("/auth/verify")
def post_verify_proxy_credential(
    _payload: EmptyVerifyRequest | None = None,
    auth: tuple[VerifiedProxyCredential, str] = Depends(require_proxy_credential),
) -> dict[str, object]:
    cred, _secret = auth
    return {
        "credential_id": str(cred.credential_id),
        "user_id": str(cred.user_id),
        "project_id": str(cred.project_id),
        "session_id": str(cred.session_id),
        "platform_role": cred.platform_role,
        "project_role": cred.project_role,
        "expires_at": cred.expires_at.isoformat(),
    }


@router.get("/policy")
def get_policy(
    auth: tuple[VerifiedProxyCredential, str] = Depends(require_proxy_credential),
    settings: Settings = Depends(_get_settings),
    engine: Engine = Depends(_get_engine),
    rclient: redis.Redis = Depends(_get_redis_sync),
) -> dict[str, object]:
    cred, _secret = auth
    try:
        return get_proxy_policy_snapshot(engine, rclient, settings, cred=cred)
    except AppError:
        raise
    except Exception as exc:
        logger.warning("Internal policy snapshot error type=%s", type(exc).__name__)
        raise AppError(503, "SERVICE_UNAVAILABLE", "Policy service is temporarily unavailable.", retryable=True) from exc


@router.get("/projects/{project_id}/ca-material")
def get_ca_material(
    project_id: uuid.UUID,
    request: Request,
    auth: tuple[VerifiedProxyCredential, str] = Depends(require_proxy_credential),
    settings: Settings = Depends(_get_settings),
    engine: Engine = Depends(_get_engine),
    rclient: redis.Redis = Depends(_get_redis_sync),
) -> dict[str, object]:
    cred, secret = auth
    try:
        return release_project_ca_material(
            engine,
            rclient,
            settings=settings,
            cred=cred,
            proxy_secret=secret,
            requested_project_id=project_id,
            actor_ip=_client_ip(request),
        )
    except AppError:
        raise
    except Exception as exc:
        logger.warning("Internal CA key release failure type=%s", type(exc).__name__)
        raise AppError(503, "SERVICE_UNAVAILABLE", "CA key service is temporarily unavailable.", retryable=True) from exc


@router.post("/history", status_code=201)
def post_history(
    payload: PersistHistoryRequest,
    auth: tuple[VerifiedProxyCredential, str] = Depends(require_proxy_credential),
    settings: Settings = Depends(_get_settings),
    engine: Engine = Depends(_get_engine),
    rclient: redis.Redis = Depends(_get_redis_sync),
) -> dict[str, object]:
    cred, _secret = auth
    try:
        return persist_proxy_history(
            engine,
            settings,
            cred=cred,
            protocol=payload.protocol,
            method=payload.method,
            scheme=payload.scheme,
            host=payload.host,
            port=payload.port,
            raw_url=payload.raw_url,
            request_headers=[(h.name, h.value) for h in payload.request_headers],
            request_body_b64=payload.request_body_b64,
            request_truncated=payload.request_truncated,
            status_code=payload.status_code,
            mime_type=payload.mime_type,
            response_headers=[(h.name, h.value) for h in payload.response_headers],
            response_body_b64=payload.response_body_b64,
            response_truncated=payload.response_truncated,
            duration_ms=payload.duration_ms,
            tls_version=payload.tls_version,
            scope_rule_id=payload.scope_rule_id,
            authz_id=payload.authz_id,
            lab_override=payload.lab_override,
            rclient=rclient,
        )
    except AppError:
        raise
    except Exception as exc:
        logger.warning("Internal history persistence failure type=%s", type(exc).__name__)
        raise AppError(503, "SERVICE_UNAVAILABLE", "History storage is temporarily unavailable.", retryable=True) from exc


@router.post("/history/begin-batch", status_code=201)
def post_history_begin_batch(
    payload: HistoryBeginBatchRequest,
    auth: tuple[VerifiedProxyCredential, str] = Depends(require_proxy_credential),
    settings: Settings = Depends(_get_settings),
    engine: Engine = Depends(_get_engine),
    rclient: redis.Redis = Depends(_get_redis_sync),
) -> dict[str, object]:
    cred, _secret = auth
    try:
        items = [
            {
                "history_id": it.history_id,
                "protocol": it.protocol,
                "method": it.method,
                "scheme": it.scheme,
                "host": it.host,
                "port": it.port,
                "raw_url": it.raw_url,
                "request_headers": [(h.name, h.value) for h in it.request_headers],
                "request_body_b64": it.request_body_b64,
                "request_truncated": it.request_truncated,
                "tls_version": it.tls_version,
                "scope_rule_id": it.scope_rule_id,
                "authz_id": it.authz_id,
                "lab_override": it.lab_override,
            }
            for it in payload.items
        ]
        return persist_proxy_history_begin_batch(engine, settings, cred=cred, items=items, rclient=rclient)
    except AppError:
        raise
    except Exception as exc:
        logger.warning("Internal history begin-batch failure type=%s", type(exc).__name__)
        raise AppError(503, "SERVICE_UNAVAILABLE", "History storage is temporarily unavailable.", retryable=True) from exc


@router.post("/history/complete-batch", status_code=200)
def post_history_complete_batch(
    payload: HistoryCompleteBatchRequest,
    auth: tuple[VerifiedProxyCredential, str] = Depends(require_proxy_credential),
    settings: Settings = Depends(_get_settings),
    engine: Engine = Depends(_get_engine),
    rclient: redis.Redis = Depends(_get_redis_sync),
) -> dict[str, object]:
    cred, _secret = auth
    try:
        items = [
            {
                "history_id": it.history_id,
                "raw_url": it.raw_url,
                "request_body_b64": it.request_body_b64,
                "request_truncated": it.request_truncated,
                "status_code": it.status_code,
                "mime_type": it.mime_type,
                "response_headers": [(h.name, h.value) for h in it.response_headers],
                "response_body_b64": it.response_body_b64,
                "response_truncated": it.response_truncated,
                "duration_ms": it.duration_ms,
                "tls_version": it.tls_version,
            }
            for it in payload.items
        ]
        return persist_proxy_history_complete_batch(engine, settings, cred=cred, items=items, rclient=rclient)
    except AppError:
        raise
    except Exception as exc:
        logger.warning("Internal history complete-batch failure type=%s", type(exc).__name__)
        raise AppError(503, "SERVICE_UNAVAILABLE", "History storage is temporarily unavailable.", retryable=True) from exc


@router.post("/ws-messages/batch", status_code=201)
def post_ws_messages_batch(
    payload: WsMessageBatchRequest,
    auth: tuple[VerifiedProxyCredential, str] = Depends(require_proxy_credential),
    settings: Settings = Depends(_get_settings),
    engine: Engine = Depends(_get_engine),
    rclient: redis.Redis = Depends(_get_redis_sync),
) -> dict[str, object]:
    cred, _secret = auth
    try:
        items = [
            {
                "history_id": it.history_id,
                "seq_no": it.seq_no,
                "direction": it.direction,
                "opcode": it.opcode,
                "compressed": it.compressed,
                "payload_b64": it.payload_b64,
            }
            for it in payload.items
        ]
        return persist_proxy_ws_messages_batch(engine, settings, cred=cred, items=items, rclient=rclient)
    except AppError:
        raise
    except Exception as exc:
        logger.warning("Internal WS batch persistence failure type=%s", type(exc).__name__)
        raise AppError(503, "SERVICE_UNAVAILABLE", "History storage is temporarily unavailable.", retryable=True) from exc


@router.post("/ws-messages", status_code=201)
def post_ws_message(
    payload: PersistWsMessageRequest,
    auth: tuple[VerifiedProxyCredential, str] = Depends(require_proxy_credential),
    settings: Settings = Depends(_get_settings),
    engine: Engine = Depends(_get_engine),
    rclient: redis.Redis = Depends(_get_redis_sync),
) -> dict[str, object]:
    cred, _secret = auth
    try:
        return persist_proxy_ws_message(
            engine,
            settings,
            cred=cred,
            history_id=payload.history_id,
            seq_no=payload.seq_no,
            direction=payload.direction,
            opcode=payload.opcode,
            compressed=payload.compressed,
            payload_b64=payload.payload_b64,
            rclient=rclient,
        )
    except AppError:
        raise
    except Exception as exc:
        logger.warning("Internal WS message persistence failure type=%s", type(exc).__name__)
        raise AppError(503, "SERVICE_UNAVAILABLE", "History storage is temporarily unavailable.", retryable=True) from exc


@router.post("/intercept/items", status_code=201)
def post_intercept_item(
    payload: EnqueueInterceptRequest,
    auth: tuple[VerifiedProxyCredential, str] = Depends(require_proxy_credential),
    settings: Settings = Depends(_get_settings),
    engine: Engine = Depends(_get_engine),
    rclient: redis.Redis = Depends(_get_redis_sync),
) -> dict[str, object]:
    cred, _secret = auth
    try:
        return enqueue_intercept_item(
            engine,
            rclient,
            settings,
            cred=cred,
            item_kind=payload.item_kind,
            method=payload.method,
            target_host=payload.target_host,
            target_port=payload.target_port,
            scheme=payload.scheme,
            raw_url=payload.raw_url,
            scope_hash_at_capture=payload.scope_hash_at_capture,
            authz_id=payload.authz_id,
            lab_override=payload.lab_override,
            content_type=payload.content_type,
            content_encoding=payload.content_encoding,
            payload_b64=payload.payload_b64,
        )
    except AppError:
        raise
    except Exception as exc:
        logger.warning("Internal intercept enqueue failure type=%s", type(exc).__name__)
        raise AppError(503, "SERVICE_UNAVAILABLE", "Intercept queue is temporarily unavailable.", retryable=True) from exc


@router.get("/intercept/items/{item_id}/decision")
def get_intercept_decision(
    item_id: uuid.UUID,
    auth: tuple[VerifiedProxyCredential, str] = Depends(require_proxy_credential),
    settings: Settings = Depends(_get_settings),
    engine: Engine = Depends(_get_engine),
    rclient: redis.Redis = Depends(_get_redis_sync),
) -> dict[str, object]:
    cred, _secret = auth
    try:
        return get_intercept_item_decision(engine, rclient, settings, cred=cred, item_id=item_id)
    except AppError:
        raise
    except Exception as exc:
        logger.warning("Internal intercept decision failure type=%s", type(exc).__name__)
        raise AppError(503, "SERVICE_UNAVAILABLE", "Intercept queue is temporarily unavailable.", retryable=True) from exc


@router.post("/audit", status_code=201)
def post_proxy_audit(
    payload: SubmitProxyAuditRequest,
    request: Request,
    auth: tuple[VerifiedProxyCredential, str] = Depends(require_proxy_credential),
    settings: Settings = Depends(_get_settings),
    engine: Engine = Depends(_get_engine),
) -> dict[str, object]:
    cred, _secret = auth
    try:
        return submit_proxy_audit_event(
            engine,
            settings,
            cred=cred,
            action=payload.action,
            target_resource_type=payload.target_resource_type,
            target_resource_id=payload.target_resource_id,
            outcome=payload.outcome,
            reason_code=payload.reason_code,
            target_host=payload.target_host,
            lab_override=payload.lab_override,
            metadata=payload.metadata,
            actor_ip=_client_ip(request),
        )
    except AppError:
        raise
    except Exception as exc:
        logger.warning("Internal audit submission failure type=%s", type(exc).__name__)
        raise AppError(503, "AUDIT_UNAVAILABLE", "Audit logging is temporarily unavailable.", retryable=True) from exc


@router.post("/abort-acks", status_code=201)
def post_abort_ack(
    payload: AbortAckRequest,
    request: Request,
    auth: tuple[VerifiedProxyCredential, str] = Depends(require_proxy_credential),
    settings: Settings = Depends(_get_settings),
    engine: Engine = Depends(_get_engine),
    rclient: redis.Redis = Depends(_get_redis_sync),
) -> dict[str, object]:
    cred, _secret = auth
    try:
        return record_abort_ack(
            engine,
            rclient,
            settings,
            cred=cred,
            trigger=payload.trigger,
            aborted_http=payload.aborted_http,
            aborted_ws=payload.aborted_ws,
            aborted_passthrough=payload.aborted_passthrough,
            aborted_intercept=payload.aborted_intercept,
            elapsed_ms=payload.elapsed_ms,
            actor_ip=_client_ip(request),
        )
    except AppError:
        raise
    except Exception as exc:
        logger.warning("Internal abort ack failure type=%s", type(exc).__name__)
        raise AppError(503, "SERVICE_UNAVAILABLE", "Abort acknowledgement could not be recorded.", retryable=True) from exc
