"""Standard BreachLab JSON error payloads for proxy responses (never HTML, never Server: mitmproxy)."""

from __future__ import annotations

import json
import uuid

from mitmproxy import http


def format_error_bytes(
    *,
    error_code: str,
    message: str,
    retryable: bool = False,
    retry_after_seconds: int | None = None,
    request_id: str | None = None,
) -> bytes:
    payload: dict[str, object] = {
        "error_code": error_code,
        "message": message,
        "request_id": request_id or str(uuid.uuid4()),
        "retryable": bool(retryable),
    }
    if retry_after_seconds is not None:
        payload["retry_after_seconds"] = max(1, int(retry_after_seconds))
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def make_json_error(
    status_code: int,
    error_code: str,
    message: str,
    *,
    retryable: bool = False,
    retry_after_seconds: int | None = None,
    extra_headers: dict[str, str] | None = None,
    close: bool = True,
) -> http.Response:
    rid = str(uuid.uuid4())
    body = format_error_bytes(
        error_code=error_code,
        message=message,
        retryable=retryable,
        retry_after_seconds=retry_after_seconds,
        request_id=rid,
    )
    headers: dict[str, str] = {
        "content-type": "application/json",
        "x-content-type-options": "nosniff",
        "cache-control": "no-store",
        "x-request-id": rid,
    }
    if close:
        headers["connection"] = "close"
    if retry_after_seconds is not None and status_code in (429, 503):
        headers["retry-after"] = str(max(1, int(retry_after_seconds)))
    if extra_headers:
        for k, v in extra_headers.items():
            headers[k.lower()] = v
    return http.Response.make(status_code, body, headers)


def make_proxy_auth_required() -> http.Response:
    return make_json_error(
        407,
        "PROXY_AUTH_REQUIRED",
        "Valid BreachLab proxy credentials are required.",
        extra_headers={"proxy-authenticate": 'Basic realm="BreachLab"'},
    )
