"""Standard API error contract matching SPEC.md Section 4.3."""

from __future__ import annotations

import logging
import uuid
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from starlette.exceptions import HTTPException as StarletteHTTPException

logger = logging.getLogger("breachlab.errors")


class ErrorDetail(BaseModel):
    field: str
    code: str
    message: str


class ErrorResponse(BaseModel):
    error_code: str
    message: str
    request_id: str
    retryable: bool = False
    retry_after_seconds: int | None = None
    details: list[ErrorDetail] | None = None


class AppError(Exception):
    """Structured domain error safe to serialize directly into ErrorResponse."""

    def __init__(
        self,
        status_code: int,
        error_code: str,
        message: str,
        *,
        retryable: bool = False,
        retry_after_seconds: int | None = None,
        details: list[ErrorDetail] | None = None,
        log_note: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code
        self.message = message
        self.retryable = retryable
        self.retry_after_seconds = retry_after_seconds
        self.details = details
        self.log_note = log_note


_STATUS_ERROR_CODES: dict[int, str] = {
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
    500: "INTERNAL_ERROR",
    502: "BAD_GATEWAY",
    503: "SERVICE_UNAVAILABLE",
    504: "GATEWAY_TIMEOUT",
}


def build_error_json(
    *,
    status_code: int,
    error_code: str,
    message: str,
    request_id: str,
    retryable: bool = False,
    retry_after_seconds: int | None = None,
    details: list[ErrorDetail] | None = None,
) -> JSONResponse:
    body = ErrorResponse(
        error_code=error_code,
        message=message,
        request_id=request_id,
        retryable=retryable,
        retry_after_seconds=retry_after_seconds,
        details=details,
    )
    headers: dict[str, str] = {"X-Request-ID": request_id, "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"}
    if retry_after_seconds is not None and status_code in {429, 503}:
        headers["Retry-After"] = str(max(1, int(retry_after_seconds)))
    return JSONResponse(
        status_code=status_code,
        content=body.model_dump(exclude_none=True),
        headers=headers,
    )


def _req_id(request: Request) -> str:
    return str(getattr(request.state, "request_id", uuid.uuid4()))


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def handle_app_error(request: Request, exc: AppError) -> JSONResponse:
        rid = _req_id(request)
        if exc.log_note:
            logger.warning("AppError code=%s status=%d request_id=%s note=%s", exc.error_code, exc.status_code, rid, exc.log_note)
        return build_error_json(
            status_code=exc.status_code,
            error_code=exc.error_code,
            message=exc.message,
            request_id=rid,
            retryable=exc.retryable,
            retry_after_seconds=exc.retry_after_seconds,
            details=exc.details,
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        rid = _req_id(request)
        details: list[ErrorDetail] = []
        for err in exc.errors()[:25]:
            loc = ".".join(str(p) for p in err.get("loc", ()) if p != "body")
            details.append(
                ErrorDetail(
                    field=loc or "request",
                    code=str(err.get("type", "invalid")),
                    message="Invalid value.",
                )
            )
        return build_error_json(
            status_code=422,
            error_code="VALIDATION_ERROR",
            message="One or more request fields failed validation.",
            request_id=rid,
            details=details,
        )

    @app.exception_handler(StarletteHTTPException)
    async def handle_http_exception(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        rid = _req_id(request)
        code = _STATUS_ERROR_CODES.get(exc.status_code, "REQUEST_ERROR")
        if exc.status_code >= 500:
            msg = "An unexpected internal error occurred." if exc.status_code == 500 else "Service temporarily unavailable."
        elif isinstance(exc.detail, str) and exc.detail:
            msg = exc.detail
        else:
            msg = "Request failed."
        return build_error_json(
            status_code=exc.status_code,
            error_code=code,
            message=msg,
            request_id=rid,
            retryable=exc.status_code in {429, 503, 504},
        )

    @app.exception_handler(Exception)
    async def handle_unhandled_exception(request: Request, exc: Exception) -> JSONResponse:
        rid = _req_id(request)
        # Never expose exception text, SQL errors, internal IPs, or tracebacks to clients.
        logger.error("Unhandled API exception type=%s request_id=%s", type(exc).__name__, rid)
        return build_error_json(
            status_code=500,
            error_code="INTERNAL_ERROR",
            message="An unexpected internal error occurred.",
            request_id=rid,
            retryable=False,
        )
