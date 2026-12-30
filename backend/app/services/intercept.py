"""Project-scoped Intercept service (HTTP request, HTTP response, WebSocket) with egress_guard re-check."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import redis
from egress_guard import (
    AuthorizationError,
    AuthorizationSnapshot,
    CanonicalUrl,
    EgressGuardError,
    FailClosedStateGuard,
    HeaderIntegrityError,
    KillSwitchActiveError,
    PassthroughRule,
    PlatformAddressConfig,
    ProjectPolicySnapshot,
    ScopeViolationError,
    canonicalize_url,
    evaluate_hostname_blocklist,
    evaluate_ip,
    evaluate_scope,
    validate_http_method,
    validate_request_headers,
)
from sqlalchemy import Connection, Engine, text

from app.config import Settings
from app.crypto.envelope import CryptoError, decrypt_field, encrypt_field
from app.db.rls import set_rls_context
from app.schemas.errors import AppError
from app.services.audit import AuditEventInput, AuditWriteError, append_audit_event
from app.services.projects import _load_project_and_role, acquire_project_access_lock
from app.services.redaction import (
    derive_project_redaction_salt,
    redact_http_exchange,
    redact_ws_message,
)
from app.services.scope import load_project_scope_snapshot
from app.services.sessions import ActiveSession, WS_REVOCATION_CHANNEL, utc_now
from app.storage.evidence import get_or_create_project_dek, load_project_dek
from app.storage.history import (
    MAX_HISTORY_BLOB_BYTES,
    MAX_WS_BLOB_BYTES,
    intercept_payload_aad,
)

INTERCEPT_ENVELOPE_CONTENT_TYPE = "application/vnd.breachlab.intercept+json"
INTERCEPT_DROPPED_BODY_HOURS = 24
INTERCEPT_DROPPED_META_DAYS = 7
MAX_INTERCEPT_HEADERS = 256
MAX_HEADER_NAME_LEN = 128
MAX_HEADER_VALUE_LEN = 16_384
SCOPE_EVENTS_CHANNEL = "scope:events"

INTERCEPT_WRITE_ROLES = frozenset({"project_owner", "tester"})
VALID_ITEM_KINDS = frozenset({"http_request", "http_response", "ws_client_to_server", "ws_server_to_client"})
VALID_ITEM_STATUSES = frozenset({"held", "forwarded", "dropped", "expired_dropped", "kill_switch_dropped"})
_TOKEN_ALLOWED_CHARS = frozenset("!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")


class _SnapshotProvider:
    def __init__(self, snapshot: ProjectPolicySnapshot) -> None:
        self._snapshot = snapshot

    def get_project_snapshot(self, project_id: str) -> ProjectPolicySnapshot:
        return self._snapshot


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _audit_or_503(conn: Connection, event: AuditEventInput) -> None:
    try:
        append_audit_event(conn, event)
    except AuditWriteError as exc:
        raise AppError(
            503,
            "AUDIT_UNAVAILABLE",
            "Action aborted because audit logging is unavailable.",
            retryable=True,
        ) from exc


def _publish_nonfatal(rclient: redis.Redis, channel: str, payload: dict[str, Any]) -> None:
    try:
        rclient.publish(channel, json.dumps(payload, separators=(",", ":")))
    except Exception:
        pass


def _require_intercept_access(
    conn: Connection,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    for_write: bool = False,
) -> tuple[Any, str | None]:
    proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
    if actor.platform_role == "auditor":
        raise AppError(403, "FORBIDDEN", "Auditors cannot access proxy intercept.")
    if actor.platform_role != "admin" and project_role not in INTERCEPT_WRITE_ROLES:
        raise AppError(403, "FORBIDDEN", "Viewers cannot access proxy intercept.")
    if for_write and str(proj.status) != "active":
        raise AppError(409, "PROJECT_ARCHIVED", "Intercept cannot be modified on an archived project.")
    set_rls_context(
        conn,
        user_id=actor.user_id,
        project_id=project_id,
        platform_role=actor.platform_role,
        project_role=project_role,
    )
    return proj, project_role


def _is_redis_stopped(rclient: redis.Redis, project_id: uuid.UUID) -> bool:
    try:
        g_raw, p_raw = rclient.mget("global:kill_switch", f"proj:{project_id}:kill_switch")
    except Exception:
        return True
    return g_raw != "0" or p_raw != "0"


def _build_egress_snapshot(
    project_id: uuid.UUID,
    snap: dict[str, Any],
    *,
    redis_stopped: bool,
) -> ProjectPolicySnapshot:
    authzs = tuple(
        AuthorizationSnapshot(
            authorization_id=str(a["authorization_id"]),
            project_id=str(project_id),
            status=str(a["status"]),
            approved_scope_hash=str(a["approved_scope_hash"]),
            effective_scope_hash=str(a["effective_scope_hash"]),
            start_at=_as_utc(a["start_at"]),
            expires_at=_as_utc(a["expires_at"]),
            allowed_modes=frozenset(a["allowed_modes"]),
        )
        for a in (snap.get("authorizations") or ())
    )
    return ProjectPolicySnapshot(
        project_id=str(project_id),
        project_stopped=bool(snap.get("project_stopped", True)) or redis_stopped,
        global_stopped=bool(snap.get("global_stopped", True)) or redis_stopped,
        current_scope_version=int(snap.get("target_scope_version", 0)),
        current_scope_hash=str(snap.get("scope_hash") or ""),
        scope_rules=tuple(snap.get("scope_rules") or ()),
        lab_targets=tuple(snap.get("lab_targets") or ()),
        authorizations=authzs,
        passthrough_rules=tuple(snap.get("passthrough_rules") or ()),
    )


def _matches_passthrough_host_port(host: str, port: int, rules: tuple[PassthroughRule, ...]) -> bool:
    h = host.lower().rstrip(".")
    for r in rules:
        if port not in r.ports:
            continue
        pat = r.host_pattern.lower().rstrip(".")
        if pat.startswith("*."):
            suffix = pat[1:]
            if h.endswith(suffix) and len(h) > len(suffix):
                return True
        elif h == pat:
            return True
    return False


def _decode_b64_strict(value: str | None, *, max_bytes: int, field_name: str) -> bytes:
    if value is None or value == "":
        return b""
    max_b64 = ((max_bytes + 2) // 3) * 4 + 4
    if len(value) > max_b64:
        raise AppError(413, "PAYLOAD_TOO_LARGE", f"{field_name} exceeds the maximum allowed size.")
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise AppError(422, "VALIDATION_ERROR", f"{field_name} must be valid base64.") from exc
    if len(raw) > max_bytes:
        raise AppError(413, "PAYLOAD_TOO_LARGE", f"{field_name} exceeds the maximum allowed size.")
    return raw


def _validate_simple_headers(headers: list[list[str]] | list[tuple[str, str]]) -> list[tuple[str, str]]:
    if len(headers) > MAX_INTERCEPT_HEADERS:
        raise AppError(422, "VALIDATION_ERROR", f"Header count exceeds limit ({MAX_INTERCEPT_HEADERS}).")
    out: list[tuple[str, str]] = []
    for pair in headers:
        if len(pair) != 2:
            raise AppError(422, "VALIDATION_ERROR", "Each header must be a [name, value] pair.")
        k, v = str(pair[0]), str(pair[1])
        if not (1 <= len(k) <= MAX_HEADER_NAME_LEN) or not all(ch in _TOKEN_ALLOWED_CHARS for ch in k):
            raise AppError(400, "HEADER_INTEGRITY_ERROR", "Invalid HTTP header name.")
        if len(v) > MAX_HEADER_VALUE_LEN or any(ord(ch) < 0x20 and ch != "\t" or ord(ch) == 0x7F for ch in v):
            raise AppError(400, "HEADER_INTEGRITY_ERROR", "Invalid HTTP header value.")
        out.append((k, v))
    return out


def parse_intercept_envelope(raw_bytes: bytes, *, expected_kind: str) -> dict[str, Any]:
    """Parse and strictly validate a canonical BreachLab intercept JSON envelope."""
    if expected_kind not in VALID_ITEM_KINDS:
        raise AppError(422, "VALIDATION_ERROR", "Unsupported intercept item kind.")
    try:
        obj = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AppError(422, "VALIDATION_ERROR", "Intercept envelope must be valid UTF-8 JSON.") from exc
    if not isinstance(obj, dict):
        raise AppError(422, "VALIDATION_ERROR", "Intercept envelope must be a JSON object.")
    kind = str(obj.get("kind") or expected_kind)
    if kind != expected_kind:
        raise AppError(422, "VALIDATION_ERROR", "Intercept envelope kind does not match item kind.")

    if expected_kind == "http_request":
        method = str(obj.get("method") or "")
        scheme = str(obj.get("scheme") or "").lower()
        host = str(obj.get("host") or "").strip().lower().rstrip(".")
        port = obj.get("port")
        path = str(obj.get("path") or "/")
        if scheme not in {"http", "https"}:
            raise AppError(400, "INVALID_URL", "HTTP request scheme must be http or https.")
        if not isinstance(port, int) or isinstance(port, bool) or not (1 <= port <= 65535):
            raise AppError(400, "INVALID_URL", "Port must be an integer between 1 and 65535.")
        if not path.startswith("/"):
            raise AppError(400, "INVALID_URL", "Request path must start with '/'.")
        hdrs = _validate_simple_headers(obj.get("headers") or [])
        body = _decode_b64_strict(obj.get("body_b64"), max_bytes=MAX_HISTORY_BLOB_BYTES, field_name="body_b64")
        return {
            "v": 1,
            "kind": "http_request",
            "method": method,
            "scheme": scheme,
            "host": host,
            "port": port,
            "path": path,
            "headers": [[k, v] for k, v in hdrs],
            "body_b64": base64.b64encode(body).decode("ascii") if body else "",
            "truncated": bool(obj.get("truncated", False)),
        }

    if expected_kind == "http_response":
        status_code = obj.get("status_code")
        if not isinstance(status_code, int) or isinstance(status_code, bool) or not (100 <= status_code <= 599):
            raise AppError(422, "VALIDATION_ERROR", "status_code must be between 100 and 599.")
        reason = str(obj.get("reason") or "")[:128]
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in reason):
            raise AppError(400, "HEADER_INTEGRITY_ERROR", "Invalid HTTP status reason phrase.")
        hdrs = _validate_simple_headers(obj.get("headers") or [])
        for k, _v in hdrs:
            if k.lower() == "transfer-encoding":
                raise AppError(400, "HEADER_INTEGRITY_ERROR", "Transfer-Encoding header cannot be injected in intercepted response.")
        body = _decode_b64_strict(obj.get("body_b64"), max_bytes=MAX_HISTORY_BLOB_BYTES, field_name="body_b64")
        return {
            "v": 1,
            "kind": "http_response",
            "status_code": status_code,
            "reason": reason,
            "headers": [[k, v] for k, v in hdrs],
            "body_b64": base64.b64encode(body).decode("ascii") if body else "",
            "truncated": bool(obj.get("truncated", False)),
        }

    opcode = str(obj.get("opcode") or "text")
    if opcode not in {"text", "binary"}:
        raise AppError(422, "VALIDATION_ERROR", "WebSocket opcode must be 'text' or 'binary'.")
    payload = _decode_b64_strict(obj.get("payload_b64"), max_bytes=MAX_WS_BLOB_BYTES, field_name="payload_b64")
    if opcode == "text":
        try:
            payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AppError(422, "VALIDATION_ERROR", "WebSocket text frame payload must be valid UTF-8.") from exc
    return {
        "v": 1,
        "kind": expected_kind,
        "opcode": opcode,
        "payload_b64": base64.b64encode(payload).decode("ascii") if payload else "",
    }


def serialize_envelope(env: dict[str, Any]) -> bytes:
    return json.dumps(env, separators=(",", ":"), sort_keys=True).encode("utf-8")


def redact_envelope_for_storage(
    env: dict[str, Any],
    *,
    fallback_url: str,
    salt: bytes,
    custom_redacted_headers: tuple[str, ...],
) -> tuple[str, str | None, str | None]:
    """Return (url_redacted, redacted_preview, preview_unavailable_reason) without leaking secrets."""
    kind = env["kind"]
    if kind == "http_request":
        raw_url = f"{env['scheme']}://{env['host']}:{env['port']}{env['path']}"
        raw_body = _decode_b64_strict(env.get("body_b64"), max_bytes=MAX_HISTORY_BLOB_BYTES, field_name="body_b64")
        red = redact_http_exchange(
            raw_url=raw_url,
            headers=[(h[0], h[1]) for h in env.get("headers") or ()],
            raw_body=raw_body,
            salt=salt,
            custom_redacted_headers=custom_redacted_headers,
            truncated=bool(env.get("truncated", False)),
            max_bytes=MAX_HISTORY_BLOB_BYTES,
        )
        hdr_summary = ", ".join(f"{k}: {v}" for k, v in red.headers_redacted[:12])
        preview = (f"{env['method']} {red.url_redacted}\n{hdr_summary}\n\n{red.body.preview_redacted or ''}").strip()[:4096]
        reason = None if red.body.safe_to_index else (red.body.reason_code or red.body.parse_status)
        return red.url_redacted[:4096], preview, reason

    if kind == "http_response":
        url_red = redact_http_exchange(
            raw_url=fallback_url,
            headers=(),
            raw_body=b"",
            salt=salt,
            custom_redacted_headers=custom_redacted_headers,
        ).url_redacted
        raw_body = _decode_b64_strict(env.get("body_b64"), max_bytes=MAX_HISTORY_BLOB_BYTES, field_name="body_b64")
        red = redact_http_exchange(
            raw_url=fallback_url,
            headers=[(h[0], h[1]) for h in env.get("headers") or ()],
            raw_body=raw_body,
            salt=salt,
            custom_redacted_headers=custom_redacted_headers,
            truncated=bool(env.get("truncated", False)),
            max_bytes=MAX_HISTORY_BLOB_BYTES,
        )
        hdr_summary = ", ".join(f"{k}: {v}" for k, v in red.headers_redacted[:12])
        preview = (f"HTTP {env['status_code']}\n{hdr_summary}\n\n{red.body.preview_redacted or ''}").strip()[:4096]
        reason = None if red.body.safe_to_index else (red.body.reason_code or red.body.parse_status)
        return url_red[:4096], preview, reason

    url_red = redact_http_exchange(
        raw_url=fallback_url,
        headers=(),
        raw_body=b"",
        salt=salt,
        custom_redacted_headers=custom_redacted_headers,
    ).url_redacted
    raw_ws = _decode_b64_strict(env.get("payload_b64"), max_bytes=MAX_WS_BLOB_BYTES, field_name="payload_b64")
    red_ws = redact_ws_message(
        raw_ws,
        opcode=str(env["opcode"]),
        compressed=False,
        salt=salt,
        max_bytes=MAX_WS_BLOB_BYTES,
    )
    reason = None if red_ws.safe_to_index else (red_ws.reason_code or red_ws.parse_status)
    return url_red[:4096], red_ws.preview_redacted, reason


def validate_intercept_forward_egress(
    *,
    settings: Settings,
    project_id: uuid.UUID,
    item_kind: str,
    envelope: dict[str, Any],
    fallback_scheme: str,
    fallback_host: str,
    fallback_port: int,
    fallback_url: str,
    policy_snap: dict[str, Any],
    redis_stopped: bool,
    now: datetime,
) -> tuple[CanonicalUrl, bool]:
    """Re-validate an intercepted item (edited or original) against egress_guard, scope, authz & kill-switch.

    Note: `backend` is internal-only with no DNS/internet egress. Domain-name DNS pinning and blocked-IP
    resolution are executed again in `mitmproxy` immediately prior to forwarding upstream.
    """
    if not policy_snap.get("exists"):
        raise AppError(404, "NOT_FOUND", "Project not found.")
    eg_snap = _build_egress_snapshot(project_id, policy_snap, redis_stopped=redis_stopped)
    guard = FailClosedStateGuard(_SnapshotProvider(eg_snap))
    try:
        guard.assert_authorized(eg_snap, mode="proxy", now_utc=now)
    except KillSwitchActiveError as exc:
        raise AppError(503, "KILL_SWITCH_ACTIVE", "Stop-All kill switch is active.", retryable=False) from exc
    except AuthorizationError as exc:
        raise AppError(403, exc.error_code, exc.message) from exc

    platform_cfg = PlatformAddressConfig(
        self_hosts=frozenset(h.lower().rstrip(".") for h in settings.platform_self_hosts),
        reserved_cidrs=tuple(settings.platform_reserved_cidrs),
    )

    if item_kind == "http_request":
        raw_url = f"{envelope['scheme']}://{envelope['host']}:{envelope['port']}{envelope['path']}"
        hdrs = [(str(h[0]), str(h[1])) for h in envelope.get("headers") or ()]
        body = _decode_b64_strict(envelope.get("body_b64"), max_bytes=MAX_HISTORY_BLOB_BYTES, field_name="body_b64")
        try:
            validate_http_method(envelope["method"])
            canon = canonicalize_url(raw_url, allow_encoded_traversal=True)
            if _matches_passthrough_host_port(canon.host, canon.port, eg_snap.passthrough_rules):
                raise ScopeViolationError("Host is on the pass-through list and cannot be forwarded via intercept.")
            evaluate_hostname_blocklist(canon.host, platform_cfg)
            validate_request_headers(
                canon,
                hdrs,
                body_length=len(body),
                tls_sni=canon.host if canon.scheme == "https" else None,
            )
            evaluate_scope(canon, eg_snap.scope_rules)
            # If the target host is an IP literal, validate immediately against blocked/lab/platform rules.
            import ipaddress

            host_stripped = canon.host.strip("[]")
            is_literal = False
            try:
                ipaddress.ip_address(host_stripped)
                is_literal = True
            except ValueError:
                pass
            lab_override = False
            if is_literal:
                dec = evaluate_ip(
                    host_stripped,
                    canon.port,
                    project_id=str(project_id),
                    platform_config=platform_cfg,
                    lab_targets=eg_snap.lab_targets,
                    now=now,
                )
                lab_override = bool(dec.lab_override)
            return canon, lab_override
        except AppError:
            raise
        except HeaderIntegrityError as exc:
            raise AppError(400, exc.error_code, exc.message) from exc
        except EgressGuardError as exc:
            raise AppError(exc.http_status, exc.error_code, exc.message) from exc

    # http_response or ws_* frame: verify original target stays in-scope, non-passthrough, and not blocked.
    try:
        canon = canonicalize_url(fallback_url, allow_encoded_traversal=True)
        if _matches_passthrough_host_port(canon.host, canon.port, eg_snap.passthrough_rules):
            raise ScopeViolationError("Host moved to pass-through list.")
        evaluate_hostname_blocklist(canon.host, platform_cfg)
        evaluate_scope(canon, eg_snap.scope_rules)
        return canon, False
    except AppError:
        raise
    except EgressGuardError as exc:
        raise AppError(exc.http_status, exc.error_code, exc.message) from exc


def _format_settings(project_id: uuid.UUID, row: Any | None) -> dict[str, Any]:
    if row is None:
        return {
            "project_id": str(project_id),
            "intercept_http_requests": False,
            "intercept_http_responses": False,
            "intercept_ws_messages": False,
            "queue_soft_cap": 100,
            "queue_hard_cap": 500,
            "hold_timeout_seconds": 120,
            "updated_at": None,
        }
    return {
        "project_id": str(project_id),
        "intercept_http_requests": bool(row.intercept_http_requests),
        "intercept_http_responses": bool(row.intercept_http_responses),
        "intercept_ws_messages": bool(row.intercept_ws_messages),
        "queue_soft_cap": int(row.queue_soft_cap),
        "queue_hard_cap": int(row.queue_hard_cap),
        "hold_timeout_seconds": int(row.hold_timeout_seconds),
        "updated_at": _as_utc(row.updated_at).isoformat() if row.updated_at else None,
    }


def _format_item_summary(row: Any) -> dict[str, Any]:
    return {
        "item_id": str(row.id),
        "project_id": str(row.project_id),
        "user_id": str(row.user_id),
        "item_kind": str(row.item_kind),
        "status": str(row.status),
        "method": str(row.method) if row.method else None,
        "target_host": str(row.target_host),
        "target_port": int(row.target_port),
        "scheme": str(row.scheme),
        "url_redacted": str(row.url_redacted),
        "scope_hash_at_capture": str(row.scope_hash_at_capture).strip(),
        "authz_id": str(row.authz_id) if row.authz_id else None,
        "lab_override": bool(row.lab_override),
        "payload_size_bytes": int(row.payload_size_bytes),
        "redacted_preview": row.redacted_preview,
        "preview_unavailable_reason": row.preview_unavailable_reason,
        "was_modified": bool(row.was_modified),
        "created_at": _as_utc(row.created_at).isoformat(),
        "expires_at": _as_utc(row.expires_at).isoformat(),
        "resolved_at": _as_utc(row.resolved_at).isoformat() if row.resolved_at else None,
        "resolved_by": str(row.resolved_by) if row.resolved_by else None,
    }


def _drop_row_sql(conn: Connection, *, item_id: uuid.UUID, status_value: str, resolved_by: uuid.UUID | None, now: datetime) -> None:
    conn.execute(
        text(
            """
            UPDATE public.intercept_items
               SET status = CAST(:st AS pg_catalog.text),
                   resolved_at = CAST(:now AS pg_catalog.timestamptz),
                   resolved_by = CAST(:rb AS pg_catalog.uuid),
                   body_purge_after = CAST(:bp AS pg_catalog.timestamptz),
                   metadata_purge_after = CAST(:mp AS pg_catalog.timestamptz)
             WHERE id = CAST(:iid AS pg_catalog.uuid)
            """
        ),
        {
            "st": status_value,
            "now": now,
            "rb": str(resolved_by) if resolved_by else None,
            "bp": now + timedelta(hours=INTERCEPT_DROPPED_BODY_HOURS),
            "mp": now + timedelta(days=INTERCEPT_DROPPED_META_DAYS),
            "iid": str(item_id),
        },
    )


def drop_held_items_in_tx(
    conn: Connection,
    *,
    project_id: uuid.UUID | None,
    status_value: str,
    now: datetime,
) -> list[tuple[uuid.UUID, uuid.UUID]]:
    """Mark held intercept items dropped (used transactionally by Stop-All). Returns [(project_id, item_id)]."""
    if status_value not in {"dropped", "kill_switch_dropped", "expired_dropped"}:
        raise ValueError("Invalid drop status.")
    bp = now + timedelta(hours=INTERCEPT_DROPPED_BODY_HOURS)
    mp = now + timedelta(days=INTERCEPT_DROPPED_META_DAYS)
    if project_id is None:
        rows = conn.execute(
            text(
                """
                UPDATE public.intercept_items
                   SET status = CAST(:st AS pg_catalog.text),
                       resolved_at = CAST(:now AS pg_catalog.timestamptz),
                       body_purge_after = CAST(:bp AS pg_catalog.timestamptz),
                       metadata_purge_after = CAST(:mp AS pg_catalog.timestamptz)
                 WHERE status = 'held'
                RETURNING project_id, id
                """
            ),
            {"st": status_value, "now": now, "bp": bp, "mp": mp},
        ).all()
    else:
        rows = conn.execute(
            text(
                """
                UPDATE public.intercept_items
                   SET status = CAST(:st AS pg_catalog.text),
                       resolved_at = CAST(:now AS pg_catalog.timestamptz),
                       body_purge_after = CAST(:bp AS pg_catalog.timestamptz),
                       metadata_purge_after = CAST(:mp AS pg_catalog.timestamptz)
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                   AND status = 'held'
                RETURNING project_id, id
                """
            ),
            {"pid": str(project_id), "st": status_value, "now": now, "bp": bp, "mp": mp},
        ).all()
    return [(r.project_id, r.id) for r in rows]


def get_intercept_settings(engine: Engine, *, actor: ActiveSession, project_id: uuid.UUID) -> dict[str, Any]:
    with engine.begin() as conn:
        _require_intercept_access(conn, actor=actor, project_id=project_id, for_write=False)
        row = conn.execute(
            text(
                "SELECT intercept_http_requests, intercept_http_responses, intercept_ws_messages, "
                "queue_soft_cap, queue_hard_cap, hold_timeout_seconds, updated_at "
                "FROM public.intercept_settings WHERE project_id = CAST(:pid AS pg_catalog.uuid)"
            ),
            {"pid": str(project_id)},
        ).one_or_none()
    return _format_settings(project_id, row)


def update_intercept_settings(
    engine: Engine,
    rclient: redis.Redis,
    *,
    settings: Settings,
    actor: ActiveSession,
    project_id: uuid.UUID,
    intercept_http_requests: bool,
    intercept_http_responses: bool,
    intercept_ws_messages: bool,
    queue_soft_cap: int = 100,
    queue_hard_cap: int = 500,
    hold_timeout_seconds: int = 120,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Update intercept settings; disabling a toggle drains held items only if valid under egress_guard."""
    if not (1 <= queue_soft_cap <= 500) or not (1 <= queue_hard_cap <= 500) or queue_hard_cap < queue_soft_cap:
        raise AppError(422, "VALIDATION_ERROR", "Queue caps must satisfy 1 <= soft_cap <= hard_cap <= 500.")
    if not (10 <= hold_timeout_seconds <= 300):
        raise AppError(422, "VALIDATION_ERROR", "hold_timeout_seconds must be between 10 and 300.")

    current = _as_utc(now or utc_now())
    redis_stopped = _is_redis_stopped(rclient, project_id)
    policy_snap = load_project_scope_snapshot(engine, project_id, now=current)
    drained_events: list[dict[str, Any]] = []
    drained_fwd = 0
    drained_drop = 0

    with engine.begin() as conn:
        acquire_project_access_lock(conn, project_id)
        _proj, project_role = _require_intercept_access(conn, actor=actor, project_id=project_id, for_write=True)
        prev = conn.execute(
            text(
                "SELECT intercept_http_requests, intercept_http_responses, intercept_ws_messages "
                "FROM public.intercept_settings WHERE project_id = CAST(:pid AS pg_catalog.uuid)"
            ),
            {"pid": str(project_id)},
        ).one_or_none()
        row = conn.execute(
            text(
                """
                INSERT INTO public.intercept_settings (
                    project_id, intercept_http_requests, intercept_http_responses, intercept_ws_messages,
                    queue_soft_cap, queue_hard_cap, hold_timeout_seconds, updated_by, updated_at
                )
                VALUES (
                    CAST(:pid AS pg_catalog.uuid), :hr, :hresp, :ws, :sc, :hc, :ht,
                    CAST(:ub AS pg_catalog.uuid), CAST(:now AS pg_catalog.timestamptz)
                )
                ON CONFLICT (project_id) DO UPDATE
                   SET intercept_http_requests = EXCLUDED.intercept_http_requests,
                       intercept_http_responses = EXCLUDED.intercept_http_responses,
                       intercept_ws_messages = EXCLUDED.intercept_ws_messages,
                       queue_soft_cap = EXCLUDED.queue_soft_cap,
                       queue_hard_cap = EXCLUDED.queue_hard_cap,
                       hold_timeout_seconds = EXCLUDED.hold_timeout_seconds,
                       updated_by = EXCLUDED.updated_by,
                       updated_at = EXCLUDED.updated_at
                RETURNING intercept_http_requests, intercept_http_responses, intercept_ws_messages,
                          queue_soft_cap, queue_hard_cap, hold_timeout_seconds, updated_at
                """
            ),
            {
                "pid": str(project_id),
                "hr": bool(intercept_http_requests),
                "hresp": bool(intercept_http_responses),
                "ws": bool(intercept_ws_messages),
                "sc": int(queue_soft_cap),
                "hc": int(queue_hard_cap),
                "ht": int(hold_timeout_seconds),
                "ub": str(actor.user_id),
                "now": current,
            },
        ).one()

        drain_kinds: list[str] = []
        if prev is not None and bool(prev.intercept_http_requests) and not intercept_http_requests:
            drain_kinds.append("http_request")
        if prev is not None and bool(prev.intercept_http_responses) and not intercept_http_responses:
            drain_kinds.append("http_response")
        if prev is not None and bool(prev.intercept_ws_messages) and not intercept_ws_messages:
            drain_kinds.extend(["ws_client_to_server", "ws_server_to_client"])

        if drain_kinds:
            held_rows = conn.execute(
                text(
                    """
                    SELECT id, item_kind, scheme, target_host, target_port, url_redacted,
                           expires_at, key_id, encrypted_payload, payload_sha256
                      FROM public.intercept_items
                     WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                       AND status = 'held'
                       AND item_kind = ANY(CAST(:kinds AS pg_catalog.text[]))
                     ORDER BY created_at ASC, id ASC
                     FOR UPDATE
                    """
                ),
                {"pid": str(project_id), "kinds": drain_kinds},
            ).all()
            for hr in held_rows:
                drop_status: str | None = None
                if _as_utc(hr.expires_at) <= current:
                    drop_status = "expired_dropped"
                elif redis_stopped or bool(policy_snap.get("project_stopped")) or bool(policy_snap.get("global_stopped")):
                    drop_status = "kill_switch_dropped"
                else:
                    try:
                        if hr.encrypted_payload is None or hr.key_id is None or hr.payload_sha256 is None:
                            raise AppError(422, "VALIDATION_ERROR", "Missing held payload.")
                        dek = load_project_dek(conn, settings.kek, project_id, str(hr.key_id))
                        plain = decrypt_field(
                            dek,
                            bytes(hr.encrypted_payload),
                            aad=intercept_payload_aad(
                                project_id=project_id,
                                item_id=hr.id,
                                sha256_hex=str(hr.payload_sha256).strip(),
                            ),
                        )
                        env = parse_intercept_envelope(plain, expected_kind=str(hr.item_kind))
                        raw_u = str(hr.url_redacted or "").split("?", 1)[0]
                        fb_url = raw_u if raw_u.startswith(("http://", "https://", "ws://", "wss://")) else f"{hr.scheme}://{hr.target_host}:{hr.target_port}/"
                        validate_intercept_forward_egress(
                            settings=settings,
                            project_id=project_id,
                            item_kind=str(hr.item_kind),
                            envelope=env,
                            fallback_scheme=str(hr.scheme),
                            fallback_host=str(hr.target_host),
                            fallback_port=int(hr.target_port),
                            fallback_url=fb_url,
                            policy_snap=policy_snap,
                            redis_stopped=redis_stopped,
                            now=current,
                        )
                    except (AppError, CryptoError, ValueError):
                        drop_status = "dropped"

                if drop_status is not None:
                    _drop_row_sql(conn, item_id=hr.id, status_value=drop_status, resolved_by=actor.user_id, now=current)
                    drained_drop += 1
                    _audit_or_503(
                        conn,
                        AuditEventInput(
                            actor_user_id=actor.user_id,
                            actor_role=project_role or actor.platform_role,
                            actor_ip=actor_ip,
                            user_agent=user_agent,
                            session_id_hash=actor.token_hash,
                            project_id=project_id,
                            action="intercept.drain_dropped",
                            target_resource_type="intercept_item",
                            target_resource_id=str(hr.id),
                            outcome="denied",
                            reason_code=drop_status.upper(),
                            metadata={"item_kind": str(hr.item_kind)},
                        ),
                    )
                    drained_events.append(
                        {"type": "intercept_item_resolved", "project_id": str(project_id), "item_id": str(hr.id), "status": drop_status, "decision": "drop"}
                    )
                else:
                    conn.execute(
                        text(
                            "UPDATE public.intercept_items "
                            "SET status = 'forwarded', resolved_at = CAST(:now AS pg_catalog.timestamptz), "
                            "    resolved_by = CAST(:rb AS pg_catalog.uuid) "
                            "WHERE id = CAST(:iid AS pg_catalog.uuid)"
                        ),
                        {"now": current, "rb": str(actor.user_id), "iid": str(hr.id)},
                    )
                    drained_fwd += 1
                    _audit_or_503(
                        conn,
                        AuditEventInput(
                            actor_user_id=actor.user_id,
                            actor_role=project_role or actor.platform_role,
                            actor_ip=actor_ip,
                            user_agent=user_agent,
                            session_id_hash=actor.token_hash,
                            project_id=project_id,
                            action="intercept.drain_forwarded",
                            target_resource_type="intercept_item",
                            target_resource_id=str(hr.id),
                            outcome="allowed",
                            metadata={"item_kind": str(hr.item_kind)},
                        ),
                    )
                    drained_events.append(
                        {"type": "intercept_item_resolved", "project_id": str(project_id), "item_id": str(hr.id), "status": "forwarded", "decision": "forward"}
                    )

        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=project_role or actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="intercept.settings_updated",
                target_resource_type="intercept_settings",
                target_resource_id=str(project_id),
                outcome="success",
                metadata={
                    "intercept_http_requests": bool(intercept_http_requests),
                    "intercept_http_responses": bool(intercept_http_responses),
                    "intercept_ws_messages": bool(intercept_ws_messages),
                    "queue_soft_cap": int(queue_soft_cap),
                    "queue_hard_cap": int(queue_hard_cap),
                    "hold_timeout_seconds": int(hold_timeout_seconds),
                    "drained_forwarded": drained_fwd,
                    "drained_dropped": drained_drop,
                },
            ),
        )

    ev_settings = {
        "type": "intercept_settings_updated",
        "project_id": str(project_id),
        "intercept_http_requests": bool(intercept_http_requests),
        "intercept_http_responses": bool(intercept_http_responses),
        "intercept_ws_messages": bool(intercept_ws_messages),
        "queue_soft_cap": int(queue_soft_cap),
        "queue_hard_cap": int(queue_hard_cap),
        "hold_timeout_seconds": int(hold_timeout_seconds),
    }
    _publish_nonfatal(rclient, SCOPE_EVENTS_CHANNEL, ev_settings)
    _publish_nonfatal(rclient, WS_REVOCATION_CHANNEL, ev_settings)
    for dev in drained_events:
        _publish_nonfatal(rclient, WS_REVOCATION_CHANNEL, dev)

    out = _format_settings(project_id, row)
    out["drained_forwarded"] = drained_fwd
    out["drained_dropped"] = drained_drop
    return out


def list_intercept_items(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    status_filter: str = "held",
    limit: int = 100,
) -> dict[str, Any]:
    if status_filter != "all" and status_filter not in VALID_ITEM_STATUSES:
        raise AppError(422, "VALIDATION_ERROR", "Invalid status filter.")
    bounded = max(1, min(200, int(limit)))
    with engine.begin() as conn:
        _require_intercept_access(conn, actor=actor, project_id=project_id, for_write=False)
        if status_filter == "all":
            rows = conn.execute(
                text(
                    "SELECT id, project_id, user_id, item_kind, status, method, target_host, target_port, scheme, "
                    "url_redacted, scope_hash_at_capture, authz_id, lab_override, payload_size_bytes, "
                    "redacted_preview, preview_unavailable_reason, was_modified, created_at, expires_at, "
                    "resolved_at, resolved_by "
                    "FROM public.intercept_items WHERE project_id = CAST(:pid AS pg_catalog.uuid) "
                    "ORDER BY created_at ASC, id ASC LIMIT :lim"
                ),
                {"pid": str(project_id), "lim": bounded},
            ).all()
        else:
            rows = conn.execute(
                text(
                    "SELECT id, project_id, user_id, item_kind, status, method, target_host, target_port, scheme, "
                    "url_redacted, scope_hash_at_capture, authz_id, lab_override, payload_size_bytes, "
                    "redacted_preview, preview_unavailable_reason, was_modified, created_at, expires_at, "
                    "resolved_at, resolved_by "
                    "FROM public.intercept_items "
                    "WHERE project_id = CAST(:pid AS pg_catalog.uuid) AND status = CAST(:st AS pg_catalog.text) "
                    "ORDER BY created_at ASC, id ASC LIMIT :lim"
                ),
                {"pid": str(project_id), "st": status_filter, "lim": bounded},
            ).all()
    return {"items": [_format_item_summary(r) for r in rows]}


def get_intercept_item(
    engine: Engine,
    *,
    settings: Settings,
    actor: ActiveSession,
    project_id: uuid.UUID,
    item_id: uuid.UUID,
    actor_ip: str | None = None,
    user_agent: str | None = None,
) -> dict[str, Any]:
    with engine.begin() as conn:
        _proj, project_role = _require_intercept_access(conn, actor=actor, project_id=project_id, for_write=False)
        row = conn.execute(
            text(
                "SELECT id, project_id, user_id, item_kind, status, method, target_host, target_port, scheme, "
                "url_redacted, scope_hash_at_capture, authz_id, lab_override, key_id, encrypted_payload, "
                "payload_sha256, payload_size_bytes, redacted_preview, preview_unavailable_reason, was_modified, "
                "created_at, expires_at, resolved_at, resolved_by "
                "FROM public.intercept_items "
                "WHERE id = CAST(:iid AS pg_catalog.uuid) AND project_id = CAST(:pid AS pg_catalog.uuid)"
            ),
            {"iid": str(item_id), "pid": str(project_id)},
        ).one_or_none()
        if row is None:
            raise AppError(404, "NOT_FOUND", "Intercept item not found.")

        payload_envelope: dict[str, Any] | None = None
        if row.encrypted_payload is not None and row.key_id is not None and row.payload_sha256 is not None:
            dek = load_project_dek(conn, settings.kek, project_id, str(row.key_id))
            try:
                plain = decrypt_field(
                    dek,
                    bytes(row.encrypted_payload),
                    aad=intercept_payload_aad(
                        project_id=project_id,
                        item_id=row.id,
                        sha256_hex=str(row.payload_sha256).strip(),
                    ),
                )
            except CryptoError as exc:
                raise AppError(503, "STORAGE_UNAVAILABLE", "Intercept payload integrity verification failed.") from exc
            try:
                payload_envelope = parse_intercept_envelope(plain, expected_kind=str(row.item_kind))
            except AppError:
                payload_envelope = {
                    "v": 1,
                    "kind": str(row.item_kind),
                    "raw_b64": base64.b64encode(plain).decode("ascii"),
                }

        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=project_role or actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="intercept.item_viewed",
                target_resource_type="intercept_item",
                target_resource_id=str(item_id),
                outcome="allowed",
                metadata={"item_kind": str(row.item_kind), "status": str(row.status)},
            ),
        )

    out = _format_item_summary(row)
    out["payload"] = payload_envelope
    return out


def forward_intercept_item(
    engine: Engine,
    rclient: redis.Redis,
    *,
    settings: Settings,
    actor: ActiveSession,
    project_id: uuid.UUID,
    item_id: uuid.UUID,
    edited_payload: dict[str, Any] | None = None,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Atomically forward a held intercept item after strict egress_guard + scope + authz + kill-switch checks."""
    current = _as_utc(now or utc_now())
    redis_stopped = _is_redis_stopped(rclient, project_id)
    policy_snap = load_project_scope_snapshot(engine, project_id, now=current)

    terminal_error: AppError | None = None
    result_summary: dict[str, Any] | None = None
    event_payload: dict[str, Any] | None = None

    with engine.begin() as conn:
        _proj, project_role = _require_intercept_access(conn, actor=actor, project_id=project_id, for_write=True)
        row = conn.execute(
            text(
                "SELECT id, project_id, user_id, item_kind, status, method, target_host, target_port, scheme, "
                "url_redacted, scope_hash_at_capture, authz_id, lab_override, key_id, encrypted_payload, "
                "payload_sha256, payload_size_bytes, redacted_preview, preview_unavailable_reason, was_modified, "
                "created_at, expires_at, resolved_at, resolved_by "
                "FROM public.intercept_items "
                "WHERE id = CAST(:iid AS pg_catalog.uuid) AND project_id = CAST(:pid AS pg_catalog.uuid) "
                "FOR UPDATE"
            ),
            {"iid": str(item_id), "pid": str(project_id)},
        ).one_or_none()
        if row is None:
            raise AppError(404, "NOT_FOUND", "Intercept item not found.")
        if str(row.status) != "held":
            raise AppError(409, "INTERCEPT_ALREADY_RESOLVED", f"Intercept item is already {row.status}.")

        if _as_utc(row.expires_at) <= current:
            _drop_row_sql(conn, item_id=row.id, status_value="expired_dropped", resolved_by=None, now=current)
            event_payload = {"type": "intercept_item_resolved", "project_id": str(project_id), "item_id": str(item_id), "status": "expired_dropped", "decision": "drop"}
            terminal_error = AppError(409, "INTERCEPT_EXPIRED", "Intercept item expired and was dropped fail-closed.")
        elif redis_stopped or bool(policy_snap.get("project_stopped")) or bool(policy_snap.get("global_stopped")):
            _drop_row_sql(conn, item_id=row.id, status_value="kill_switch_dropped", resolved_by=actor.user_id, now=current)
            event_payload = {"type": "intercept_item_resolved", "project_id": str(project_id), "item_id": str(item_id), "status": "kill_switch_dropped", "decision": "drop"}
            terminal_error = AppError(503, "KILL_SWITCH_ACTIVE", "Stop-All is active; intercepted item was dropped.", retryable=False)
        else:
            dek = load_project_dek(conn, settings.kek, project_id, str(row.key_id))
            try:
                orig_plain = decrypt_field(
                    dek,
                    bytes(row.encrypted_payload),
                    aad=intercept_payload_aad(
                        project_id=project_id,
                        item_id=row.id,
                        sha256_hex=str(row.payload_sha256).strip(),
                    ),
                )
            except CryptoError as exc:
                raise AppError(503, "STORAGE_UNAVAILABLE", "Intercept payload integrity verification failed.") from exc

            orig_env = parse_intercept_envelope(orig_plain, expected_kind=str(row.item_kind))
            if edited_payload is not None:
                final_env = parse_intercept_envelope(
                    json.dumps(edited_payload, separators=(",", ":")).encode("utf-8"),
                    expected_kind=str(row.item_kind),
                )
            else:
                final_env = orig_env
            was_modified = serialize_envelope(final_env) != serialize_envelope(orig_env)

            # Re-validate live authz, scope, and egress_guard rules!
            fallback_url = (
                f"{orig_env['scheme']}://{orig_env['host']}:{orig_env['port']}{orig_env['path']}"
                if str(row.item_kind) == "http_request"
                else f"{row.scheme}://{row.target_host}:{row.target_port}/"
            )
            canon, lab_override = validate_intercept_forward_egress(
                settings=settings,
                project_id=project_id,
                item_kind=str(row.item_kind),
                envelope=final_env,
                fallback_scheme=str(row.scheme),
                fallback_host=str(row.target_host),
                fallback_port=int(row.target_port),
                fallback_url=fallback_url,
                policy_snap=policy_snap,
                redis_stopped=redis_stopped,
                now=current,
            )

            enc_bytes = bytes(row.encrypted_payload)
            new_sha = str(row.payload_sha256).strip()
            new_key_id = str(row.key_id)
            new_size = int(row.payload_size_bytes)
            url_red = str(row.url_redacted)
            red_prev = row.redacted_preview
            prev_reason = row.preview_unavailable_reason
            new_method = row.method
            new_scheme = str(row.scheme)
            new_host = str(row.target_host)
            new_port = int(row.target_port)

            if was_modified:
                custom_hdrs = tuple(
                    str(h)
                    for h in (
                        conn.execute(
                            text("SELECT custom_redacted_headers FROM public.projects WHERE id = CAST(:pid AS pg_catalog.uuid)"),
                            {"pid": str(project_id)},
                        ).scalar_one_or_none()
                        or ()
                    )
                )
                salt = derive_project_redaction_salt(settings.audit_hmac_key, project_id)
                url_red, red_prev, prev_reason = redact_envelope_for_storage(
                    final_env,
                    fallback_url=fallback_url,
                    salt=salt,
                    custom_redacted_headers=custom_hdrs,
                )
                final_plain = serialize_envelope(final_env)
                new_sha = hashlib.sha256(final_plain).hexdigest()
                new_key_id, enc_dek = get_or_create_project_dek(conn, settings.kek, project_id)
                enc_bytes = encrypt_field(
                    enc_dek,
                    final_plain,
                    aad=intercept_payload_aad(project_id=project_id, item_id=row.id, sha256_hex=new_sha),
                )
                new_size = len(final_plain)
                if str(row.item_kind) == "http_request":
                    new_method = final_env["method"].upper()
                    new_scheme = canon.scheme
                    new_host = canon.host
                    new_port = canon.port

            updated = conn.execute(
                text(
                    """
                    UPDATE public.intercept_items
                       SET status = 'forwarded',
                           method = CAST(:method AS pg_catalog.text),
                           scheme = CAST(:scheme AS pg_catalog.text),
                           target_host = CAST(:host AS pg_catalog.text),
                           target_port = :port,
                           url_redacted = CAST(:url_red AS pg_catalog.text),
                           lab_override = :lab_ov,
                           key_id = CAST(:kid AS pg_catalog.text),
                           encrypted_payload = CAST(:enc AS pg_catalog.bytea),
                           payload_sha256 = CAST(:sha AS pg_catalog.bpchar),
                           payload_size_bytes = :psize,
                           redacted_preview = CAST(:prev AS pg_catalog.text),
                           preview_unavailable_reason = CAST(:reason AS pg_catalog.text),
                           was_modified = :mod,
                           resolved_at = CAST(:now AS pg_catalog.timestamptz),
                           resolved_by = CAST(:rb AS pg_catalog.uuid)
                     WHERE id = CAST(:iid AS pg_catalog.uuid)
                       AND project_id = CAST(:pid AS pg_catalog.uuid)
                       AND status = 'held'
                    RETURNING id, project_id, user_id, item_kind, status, method, target_host, target_port, scheme,
                              url_redacted, scope_hash_at_capture, authz_id, lab_override, payload_size_bytes,
                              redacted_preview, preview_unavailable_reason, was_modified, created_at, expires_at,
                              resolved_at, resolved_by
                    """
                ),
                {
                    "method": new_method,
                    "scheme": new_scheme,
                    "host": new_host,
                    "port": new_port,
                    "url_red": url_red,
                    "lab_ov": bool(row.lab_override) or bool(lab_override),
                    "kid": new_key_id,
                    "enc": enc_bytes,
                    "sha": new_sha,
                    "psize": new_size,
                    "prev": red_prev,
                    "reason": prev_reason,
                    "mod": bool(was_modified),
                    "now": current,
                    "rb": str(actor.user_id),
                    "iid": str(item_id),
                    "pid": str(project_id),
                },
            ).one()
            _audit_or_503(
                conn,
                AuditEventInput(
                    actor_user_id=actor.user_id,
                    actor_role=project_role or actor.platform_role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=actor.token_hash,
                    project_id=project_id,
                    action="intercept.item_forwarded",
                    target_resource_type="intercept_item",
                    target_resource_id=str(item_id),
                    outcome="allowed",
                    lab_override=bool(row.lab_override) or bool(lab_override),
                    metadata={
                        "item_kind": str(row.item_kind),
                        "was_modified": bool(was_modified),
                        "target_host": new_host,
                        "target_port": new_port,
                    },
                ),
            )
            result_summary = _format_item_summary(updated)
            event_payload = {
                "type": "intercept_item_resolved",
                "project_id": str(project_id),
                "item_id": str(item_id),
                "status": "forwarded",
                "decision": "forward",
            }

    if event_payload is not None:
        _publish_nonfatal(rclient, WS_REVOCATION_CHANNEL, event_payload)
    if terminal_error is not None:
        raise terminal_error
    assert result_summary is not None
    return result_summary


def drop_intercept_item(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    item_id: uuid.UUID,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    current = _as_utc(now or utc_now())
    with engine.begin() as conn:
        _proj, project_role = _require_intercept_access(conn, actor=actor, project_id=project_id, for_write=False)
        row = conn.execute(
            text(
                "SELECT id, status, item_kind, target_host, target_port "
                "FROM public.intercept_items "
                "WHERE id = CAST(:iid AS pg_catalog.uuid) AND project_id = CAST(:pid AS pg_catalog.uuid) "
                "FOR UPDATE"
            ),
            {"iid": str(item_id), "pid": str(project_id)},
        ).one_or_none()
        if row is None:
            raise AppError(404, "NOT_FOUND", "Intercept item not found.")
        if str(row.status) != "held":
            raise AppError(409, "INTERCEPT_ALREADY_RESOLVED", f"Intercept item is already {row.status}.")
        _drop_row_sql(conn, item_id=row.id, status_value="dropped", resolved_by=actor.user_id, now=current)
        updated = conn.execute(
            text(
                "SELECT id, project_id, user_id, item_kind, status, method, target_host, target_port, scheme, "
                "url_redacted, scope_hash_at_capture, authz_id, lab_override, payload_size_bytes, "
                "redacted_preview, preview_unavailable_reason, was_modified, created_at, expires_at, "
                "resolved_at, resolved_by "
                "FROM public.intercept_items WHERE id = CAST(:iid AS pg_catalog.uuid)"
            ),
            {"iid": str(item_id)},
        ).one()
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=project_role or actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="intercept.item_dropped",
                target_resource_type="intercept_item",
                target_resource_id=str(item_id),
                outcome="success",
                metadata={"item_kind": str(row.item_kind), "target_host": str(row.target_host), "target_port": int(row.target_port)},
            ),
        )
    _publish_nonfatal(
        rclient,
        WS_REVOCATION_CHANNEL,
        {"type": "intercept_item_resolved", "project_id": str(project_id), "item_id": str(item_id), "status": "dropped", "decision": "drop"},
    )
    return _format_item_summary(updated)


def drop_all_held_intercept_items(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    current = _as_utc(now or utc_now())
    with engine.begin() as conn:
        _proj, project_role = _require_intercept_access(conn, actor=actor, project_id=project_id, for_write=False)
        dropped = drop_held_items_in_tx(conn, project_id=project_id, status_value="dropped", now=current)
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=project_role or actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="intercept.queue_cleared",
                target_resource_type="intercept_queue",
                target_resource_id=str(project_id),
                outcome="success",
                metadata={"dropped_count": len(dropped)},
            ),
        )
    for pid, iid in dropped:
        _publish_nonfatal(
            rclient,
            WS_REVOCATION_CHANNEL,
            {"type": "intercept_item_resolved", "project_id": str(pid), "item_id": str(iid), "status": "dropped", "decision": "drop"},
        )
    return {"project_id": str(project_id), "dropped_count": len(dropped)}
