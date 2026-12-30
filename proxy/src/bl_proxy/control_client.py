"""Audited mTLS control-plane client talking strictly to BreachLab internal_api:8001."""

from __future__ import annotations

import base64
import http.client
import json
import queue
import ssl
import threading
import time
from dataclasses import dataclass
from typing import Any

from bl_proxy.config import ProxySettings


class ControlPlaneError(RuntimeError):
    """Structured error from internal_api without exposing credentials or tokens."""

    def __init__(self, status_code: int, error_code: str, message: str, *, retryable: bool = False) -> None:
        super().__init__(f"{status_code} {error_code}: {message}")
        self.status_code = status_code
        self.error_code = error_code
        self.message = message
        self.retryable = retryable


@dataclass(frozen=True, slots=True)
class _PooledConn:
    conn: http.client.HTTPSConnection
    last_used_mono: float


class InternalControlClient:
    """Thread-safe keep-alive mTLS client locked strictly to settings.internal_api_host:port."""

    def __init__(self, settings: ProxySettings, *, max_pool: int = 24, timeout_s: float = 10.0, max_idle_s: float = 4.0) -> None:
        self._settings = settings
        self._timeout_s = timeout_s
        self._max_idle_s = max_idle_s
        self._ssl_ctx = ssl.create_default_context(cafile=str(settings.internal_mtls_ca_cert))
        self._ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self._ssl_ctx.check_hostname = True
        self._ssl_ctx.verify_mode = ssl.CERT_REQUIRED
        self._ssl_ctx.load_cert_chain(
            certfile=str(settings.proxy_mtls_client_cert),
            keyfile=str(settings.proxy_mtls_client_key),
        )
        self._pool: queue.LifoQueue[_PooledConn] = queue.LifoQueue(maxsize=max_pool)
        self._closed = False
        self._lock = threading.Lock()

    def _new_conn(self) -> http.client.HTTPSConnection:
        return http.client.HTTPSConnection(
            host=self._settings.internal_api_host,
            port=self._settings.internal_api_port,
            timeout=self._timeout_s,
            context=self._ssl_ctx,
        )

    def _acquire(self, *, force_fresh: bool = False) -> http.client.HTTPSConnection:
        if force_fresh:
            return self._new_conn()
        now = time.monotonic()
        while True:
            try:
                entry = self._pool.get_nowait()
            except queue.Empty:
                return self._new_conn()
            if (now - entry.last_used_mono) < self._max_idle_s:
                return entry.conn
            try:
                entry.conn.close()
            except Exception:
                pass

    def _release(self, conn: http.client.HTTPSConnection, *, healthy: bool) -> None:
        with self._lock:
            closed = self._closed
        if not healthy or closed:
            try:
                conn.close()
            except Exception:
                pass
            return
        try:
            self._pool.put_nowait(_PooledConn(conn=conn, last_used_mono=time.monotonic()))
        except queue.Full:
            try:
                conn.close()
            except Exception:
                pass

    def close(self) -> None:
        with self._lock:
            self._closed = True
        while True:
            try:
                entry = self._pool.get_nowait()
            except queue.Empty:
                break
            try:
                entry.conn.close()
            except Exception:
                pass

    def _request(
        self,
        method: str,
        path: str,
        *,
        proxy_secret: str | None = None,
        payload: dict[str, Any] | None = None,
        timeout_s: float | None = None,
        retry_on_timeout: bool = True,
    ) -> dict[str, Any]:
        if not path.startswith("/internal/v1/"):
            raise ValueError("InternalControlClient may only call /internal/v1/* endpoints.")
        req_timeout = self._timeout_s if timeout_s is None else timeout_s
        hdrs: dict[str, str] = {
            "X-BreachLab-Service-Token": self._settings.proxy_control_token,
            "Connection": "keep-alive",
        }
        if proxy_secret is not None:
            hdrs["X-BreachLab-Proxy-Credential"] = proxy_secret
        raw_body: bytes | None = None
        if payload is not None:
            raw_body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            hdrs["Content-Type"] = "application/json"

        last_exc: Exception | None = None
        for attempt in range(2):
            conn = self._acquire(force_fresh=(attempt > 0))
            conn.timeout = req_timeout
            if conn.sock is not None:
                try:
                    conn.sock.settimeout(req_timeout)
                except OSError:
                    pass
            healthy = False
            try:
                conn.request(method, path, body=raw_body, headers=hdrs)
                resp = conn.getresponse()
                data = resp.read()
                conn_hdr = (resp.getheader("Connection") or "").lower()
                healthy = resp.status < 500 and "close" not in conn_hdr
                try:
                    parsed = json.loads(data.decode("utf-8")) if data else {}
                except Exception:
                    parsed = {}
                if 200 <= resp.status < 300:
                    return parsed if isinstance(parsed, dict) else {}
                code = str(parsed.get("error_code") or "CONTROL_PLANE_ERROR")
                msg = str(parsed.get("message") or "Internal control-plane request failed.")
                retryable = bool(parsed.get("retryable", resp.status in (429, 503)))
                raise ControlPlaneError(resp.status, code, msg, retryable=retryable)
            except ControlPlaneError:
                raise
            except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
                last_exc = exc
                healthy = False
                if attempt == 0 and (retry_on_timeout or not isinstance(exc, TimeoutError)):
                    continue
            finally:
                self._release(conn, healthy=healthy)
        raise ControlPlaneError(
            503,
            "CONTROL_PLANE_UNAVAILABLE",
            f"Internal control plane is unavailable ({type(last_exc).__name__}).",
            retryable=True,
        )

    def ping_health(self) -> dict[str, Any]:
        return self._request("GET", "/internal/v1/health", timeout_s=1.5, retry_on_timeout=False)

    def verify_credential(self, proxy_secret: str) -> dict[str, Any]:
        return self._request(
            "POST",
            "/internal/v1/auth/verify",
            proxy_secret=proxy_secret,
            payload={},
            timeout_s=1.5,
            retry_on_timeout=False,
        )

    def get_policy(self, proxy_secret: str) -> dict[str, Any]:
        return self._request("GET", "/internal/v1/policy", proxy_secret=proxy_secret, timeout_s=1.5, retry_on_timeout=False)

    def fetch_ca_material(self, proxy_secret: str, project_id: str) -> dict[str, Any]:
        return self._request("GET", f"/internal/v1/projects/{project_id}/ca-material", proxy_secret=proxy_secret)

    def persist_history(
        self,
        *,
        proxy_secret: str,
        protocol: str,
        method: str,
        scheme: str,
        host: str,
        port: int,
        raw_url: str,
        request_headers: list[tuple[str, str]],
        request_body: bytes,
        request_truncated: bool,
        status_code: int | None,
        mime_type: str | None,
        response_headers: list[tuple[str, str]],
        response_body: bytes,
        response_truncated: bool,
        duration_ms: int,
        tls_version: str | None,
        scope_rule_id: str | None,
        authz_id: str | None,
        lab_override: bool,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "protocol": protocol,
            "method": method,
            "scheme": scheme,
            "host": host,
            "port": int(port),
            "raw_url": raw_url[:8192],
            "request_headers": [{"name": k[:128], "value": v[:16384]} for k, v in request_headers[:256]],
            "request_body_b64": base64.b64encode(request_body).decode("ascii") if request_body else None,
            "request_truncated": bool(request_truncated),
            "status_code": status_code,
            "mime_type": mime_type[:256] if mime_type else None,
            "response_headers": [{"name": k[:128], "value": v[:16384]} for k, v in response_headers[:256]],
            "response_body_b64": base64.b64encode(response_body).decode("ascii") if response_body else None,
            "response_truncated": bool(response_truncated),
            "duration_ms": max(0, int(duration_ms)),
            "tls_version": tls_version[:32] if tls_version else None,
            "scope_rule_id": scope_rule_id,
            "authz_id": authz_id,
            "lab_override": bool(lab_override),
        }
        return self._request("POST", "/internal/v1/history", proxy_secret=proxy_secret, payload=payload)

    def persist_history_begin_batch(
        self,
        *,
        proxy_secret: str,
        items: list[dict[str, Any]],
    ) -> dict[str, Any]:
        return self._request("POST", "/internal/v1/history/begin-batch", proxy_secret=proxy_secret, payload={"items": items})

    def persist_history_complete_batch(
        self,
        *,
        proxy_secret: str,
        items: list[dict[str, Any]],
    ) -> dict[str, Any]:
        return self._request("POST", "/internal/v1/history/complete-batch", proxy_secret=proxy_secret, payload={"items": items})

    def persist_ws_messages_batch(
        self,
        *,
        proxy_secret: str,
        items: list[dict[str, Any]],
    ) -> dict[str, Any]:
        return self._request("POST", "/internal/v1/ws-messages/batch", proxy_secret=proxy_secret, payload={"items": items})

    def submit_audit(
        self,
        *,
        proxy_secret: str,
        action: str,
        target_resource_type: str,
        outcome: str,
        target_resource_id: str | None = None,
        reason_code: str | None = None,
        target_host: str | None = None,
        lab_override: bool = False,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/internal/v1/audit",
            proxy_secret=proxy_secret,
            payload={
                "action": action,
                "target_resource_type": target_resource_type,
                "target_resource_id": target_resource_id,
                "outcome": outcome,
                "reason_code": reason_code,
                "target_host": target_host,
                "lab_override": bool(lab_override),
                "metadata": metadata or {},
            },
        )

    def send_abort_ack(
        self,
        *,
        proxy_secret: str,
        trigger: str,
        aborted_http: int = 0,
        aborted_ws: int = 0,
        aborted_passthrough: int = 0,
        aborted_intercept: int = 0,
        elapsed_ms: int = 0,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/internal/v1/abort-acks",
            proxy_secret=proxy_secret,
            payload={
                "trigger": trigger,
                "aborted_http": aborted_http,
                "aborted_ws": aborted_ws,
                "aborted_passthrough": aborted_passthrough,
                "aborted_intercept": aborted_intercept,
                "elapsed_ms": elapsed_ms,
            },
        )

    def enqueue_intercept_item(
        self,
        *,
        proxy_secret: str,
        item_kind: str,
        method: str | None,
        target_host: str,
        target_port: int,
        scheme: str,
        raw_url: str,
        scope_hash_at_capture: str,
        authz_id: str | None,
        lab_override: bool,
        content_type: str,
        payload_bytes: bytes,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/internal/v1/intercept/items",
            proxy_secret=proxy_secret,
            payload={
                "item_kind": item_kind,
                "method": method,
                "target_host": target_host,
                "target_port": int(target_port),
                "scheme": scheme,
                "raw_url": raw_url[:8192],
                "scope_hash_at_capture": scope_hash_at_capture,
                "authz_id": authz_id,
                "lab_override": bool(lab_override),
                "content_type": content_type,
                "content_encoding": None,
                "payload_b64": base64.b64encode(payload_bytes).decode("ascii"),
            },
        )

    def get_intercept_decision(self, *, proxy_secret: str, item_id: str) -> dict[str, Any]:
        return self._request(
            "GET",
            f"/internal/v1/intercept/items/{item_id}/decision",
            proxy_secret=proxy_secret,
        )
