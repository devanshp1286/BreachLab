"""Internal control-plane business logic for the isolated proxy listener (Phase 2 Task 5).

Every project-scoped function takes a `VerifiedProxyCredential` derived from PostgreSQL + Redis
by `authenticate_proxy_credential` (never trusting proxy-supplied project_id, user_id, or role).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import redis
from sqlalchemy import Connection, Engine, text

from app.config import Settings
from app.crypto.envelope import CryptoError, decrypt_field, encrypt_field
from app.db.rls import set_rls_context
from app.schemas.errors import AppError
from app.services.audit import AuditEventInput, AuditWriteError, append_audit_event
from app.services.audit_aggregator import AuditNoiseAggregator
from app.services.history import (
    HistoryPostCommitEvents,
    check_and_enforce_capacity_before_write,
    evaluate_capacity_post_write,
    publish_history_post_commit,
)
from app.services.budgets import (
    BCFG_GLOBAL_KEY,
    DEFAULT_GLOBAL_LIMITS,
    DEFAULT_PROJECT_LIMITS,
    GLOBAL_KS_KEY,
    _project_cfg_redis_key,
    _project_ks_redis_key,
    _project_scope_key,
    _row_to_limits,
)
from app.services.intercept import (
    INTERCEPT_ENVELOPE_CONTENT_TYPE,
    parse_intercept_envelope,
    redact_envelope_for_storage,
    validate_intercept_forward_egress,
)
from app.services.project_ca import decrypt_project_ca_material
from app.services.projects import acquire_project_access_lock
from app.services.proxy_credentials import VerifiedProxyCredential, authenticate_proxy_credential
from app.services.redaction import (
    derive_project_redaction_salt,
    redact_body,
    redact_http_exchange,
    redact_ws_message,
)
from app.services.scope import load_project_scope_snapshot
from app.services.sessions import WS_REVOCATION_CHANNEL, utc_now
from app.storage.evidence import get_or_create_project_dek, load_project_dek
from app.storage.history import (
    INLINE_BLOB_MAX_BYTES,
    MAX_HISTORY_BLOB_BYTES,
    MAX_INTERCEPT_PAYLOAD_BYTES,
    MAX_WS_BLOB_BYTES,
    delete_history_blob_if_exists,
    encrypt_inline_history_blob,
    encrypt_inline_ws_blob,
    intercept_payload_aad,
    write_encrypted_history_blob,
    write_encrypted_ws_blob,
    write_packed_history_blobs,
    write_packed_ws_blobs,
)

PROXY_SERVICE_ID = "mitmproxy"
HISTORY_RETENTION_DAYS = 90
INTERCEPT_DROPPED_BODY_HOURS = 24
INTERCEPT_DROPPED_META_DAYS = 7

# Strict allowlist of audit actions the proxy control plane may submit (cannot spoof auth/admin/ca/scope/stop_all).
PROXY_ALLOWED_AUDIT_ACTIONS = frozenset(
    {
        "egress.blocked",
        "egress.dns_rebind_blocked",
        "budget.exceeded",
        "proxy.passthrough_tunneled",
        "proxy.upstream_tls_failed",
        "proxy.ws_frame_blocked",
        "proxy.oversized_blocked",
        "proxy.intercept_timeout_dropped",
        "proxy.history_capacity_blocked",
        "proxy.abort_completed",
    }
)

PROXY_ALLOWED_ABORT_TRIGGERS = frozenset(
    {
        "stop_all_global",
        "stop_all_project",
        "authz_revoked",
        "authz_expired",
        "scope_invalidated",
        "scope_tightened",
        "passthrough_updated",
        "ca_rotated",
        "credential_revoked",
        "project_revoked",
    }
)

_PROXY_AUDIT_AGGREGATOR = AuditNoiseAggregator(window_seconds=60.0)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _decode_b64_bounded(raw_b64: str | None, *, max_bytes: int, field_name: str) -> bytes:
    if raw_b64 is None or raw_b64 == "":
        return b""
    max_b64_chars = ((max_bytes + 2) // 3) * 4 + 4
    if len(raw_b64) > max_b64_chars:
        raise AppError(413, "PAYLOAD_TOO_LARGE", f"{field_name} exceeds the {max_bytes} byte limit.")
    try:
        decoded = base64.b64decode(raw_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise AppError(422, "VALIDATION_ERROR", f"{field_name} must be valid base64.") from exc
    if len(decoded) > max_bytes:
        raise AppError(413, "PAYLOAD_TOO_LARGE", f"{field_name} exceeds the {max_bytes} byte limit.")
    return decoded


def _audit_or_503(
    conn: Connection,
    event: AuditEventInput,
    *,
    hmac_salt: bytes | None = None,
    aggregator: AuditNoiseAggregator | None = None,
    target_host: str | None = None,
) -> Any:
    try:
        return append_audit_event(
            conn,
            event,
            hmac_salt=hmac_salt,
            aggregator=aggregator,
            target_host=target_host,
        )
    except AuditWriteError as exc:
        raise AppError(
            503,
            "AUDIT_UNAVAILABLE",
            "Action aborted because audit logging is unavailable.",
            retryable=True,
        ) from exc


def _check_redis_kill_switch(rclient: redis.Redis, project_id: uuid.UUID) -> tuple[bool, bool]:
    """Read global & project kill switch from Redis; fail closed (503) if Redis fails or keys missing."""
    try:
        g_raw, p_raw = rclient.mget(GLOBAL_KS_KEY, _project_ks_redis_key(project_id))
    except Exception as exc:
        raise AppError(
            503,
            "SERVICE_UNAVAILABLE",
            "Kill-switch state store is temporarily unavailable.",
            retryable=True,
        ) from exc
    if g_raw is None or p_raw is None:
        return (g_raw is None or g_raw != "0"), (p_raw is None or p_raw != "0")
    return (g_raw != "0"), (p_raw != "0")


def _check_db_kill_switch(conn: Connection, project_id: uuid.UUID) -> tuple[bool, bool]:
    pk = _project_scope_key(project_id)
    rows = conn.execute(
        text(
            "SELECT scope_key, stopped FROM public.kill_switch_state "
            "WHERE scope_key IN ('global', CAST(:pk AS pg_catalog.text))"
        ),
        {"pk": pk},
    ).all()
    by_key = {str(r.scope_key): bool(r.stopped) for r in rows}
    return by_key.get("global", False), by_key.get(pk, False)


def _ensure_not_stopped(conn: Connection, rclient: redis.Redis, project_id: uuid.UUID) -> None:
    rg, rp = _check_redis_kill_switch(rclient, project_id)
    dg, dp = _check_db_kill_switch(conn, project_id)
    if rg or rp or dg or dp:
        raise AppError(503, "KILL_SWITCH_ACTIVE", "Stop-All kill switch is active.", retryable=False)


def _bind_cred_rls(conn: Connection, cred: VerifiedProxyCredential) -> None:
    set_rls_context(
        conn,
        user_id=cred.user_id,
        project_id=cred.project_id,
        platform_role=cred.platform_role,
        project_role=cred.project_role,
    )


def _publish_ws_nonfatal(rclient: redis.Redis, payload: dict[str, Any]) -> None:
    try:
        rclient.publish(WS_REVOCATION_CHANNEL, json.dumps(payload, separators=(",", ":")))
    except Exception:
        # Notification failures must not leak payloads or mask committed drops/acks.
        pass


def get_proxy_policy_snapshot(
    engine: Engine,
    rclient: redis.Redis,
    settings: Settings,
    *,
    cred: VerifiedProxyCredential,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Return full fail-closed policy, scope, authz, budgets, intercept & capacity snapshot for cred.project_id."""
    current = _as_utc(now or utc_now())
    redis_g_stopped, redis_p_stopped = _check_redis_kill_switch(rclient, cred.project_id)
    snap = load_project_scope_snapshot(engine, cred.project_id, now=current)
    if not snap.get("exists"):
        raise AppError(404, "NOT_FOUND", "Project not found.")

    with engine.begin() as conn:
        _bind_cred_rls(conn, cred)
        proj_extra = conn.execute(
            text(
                "SELECT custom_redacted_headers, allow_invalid_upstream_tls "
                "FROM public.projects WHERE id = CAST(:pid AS pg_catalog.uuid)"
            ),
            {"pid": str(cred.project_id)},
        ).one_or_none()
        if proj_extra is None:
            raise AppError(404, "NOT_FOUND", "Project not found.")

        b_rows = conn.execute(
            text(
                "SELECT scope_key, rps, rpm, rpd, bytes_per_day, max_http_conn, max_ws_conn "
                "FROM public.budget_configs WHERE scope_key IN ('global', CAST(:pk AS pg_catalog.text))"
            ),
            {"pk": _project_scope_key(cred.project_id)},
        ).all()
        b_map = {str(r.scope_key): _row_to_limits(r) for r in b_rows}

        ic_row = conn.execute(
            text(
                "SELECT intercept_http_requests, intercept_http_responses, intercept_ws_messages, "
                "queue_soft_cap, queue_hard_cap, hold_timeout_seconds "
                "FROM public.intercept_settings WHERE project_id = CAST(:pid AS pg_catalog.uuid)"
            ),
            {"pid": str(cred.project_id)},
        ).one_or_none()

        mr_rows = conn.execute(
            text(
                "SELECT id, name, priority, apply_phase, target_part, match_mode, pattern, replacement, case_sensitive "
                "FROM public.match_replace_rules "
                "WHERE project_id = CAST(:pid AS pg_catalog.uuid) AND enabled = true "
                "ORDER BY priority ASC, id ASC"
            ),
            {"pid": str(cred.project_id)},
        ).all()

        usage_row = conn.execute(
            text(
                "SELECT history_item_count, history_encrypted_bytes, max_history_items, max_history_bytes, capacity_blocked "
                "FROM public.project_storage_usage WHERE project_id = CAST(:pid AS pg_catalog.uuid)"
            ),
            {"pid": str(cred.project_id)},
        ).one_or_none()

        ca_row = conn.execute(
            text(
                "SELECT id, cert_fingerprint_sha256, not_after "
                "FROM public.project_cas WHERE project_id = CAST(:pid AS pg_catalog.uuid) AND status = 'active' LIMIT 1"
            ),
            {"pid": str(cred.project_id)},
        ).one_or_none()

    # Fail closed if Redis budget keys vanished while DB looks healthy.
    try:
        cfg_present = rclient.exists(BCFG_GLOBAL_KEY, _project_cfg_redis_key(cred.project_id))
    except Exception as exc:
        raise AppError(
            503,
            "SERVICE_UNAVAILABLE",
            "Budget state store is temporarily unavailable.",
            retryable=True,
        ) from exc

    g_stopped = bool(snap["global_stopped"]) or redis_g_stopped
    p_stopped = bool(snap["project_stopped"]) or redis_p_stopped

    g_limits = b_map.get("global", DEFAULT_GLOBAL_LIMITS)
    p_limits = b_map.get(_project_scope_key(cred.project_id), DEFAULT_PROJECT_LIMITS)

    return {
        "project_id": str(cred.project_id),
        "user_id": str(cred.user_id),
        "credential_id": str(cred.credential_id),
        "server_time_utc": current.isoformat(),
        "kill_switch": {
            "global_stopped": g_stopped,
            "project_stopped": p_stopped,
            "effective_stopped": g_stopped or p_stopped,
        },
        "allow_invalid_upstream_tls": bool(proj_extra.allow_invalid_upstream_tls),
        "custom_redacted_headers": [str(h) for h in (proj_extra.custom_redacted_headers or ())],
        "target_scope_version": int(snap["target_scope_version"]),
        "scope_hash": str(snap["scope_hash"]),
        "scope_rules": [
            {
                "rule_id": r.rule_id,
                "effect": r.effect,
                "host_pattern": r.host_pattern,
                "scheme": r.scheme,
                "ports": list(r.ports),
                "path_prefix": r.path_prefix,
            }
            for r in snap["scope_rules"]
        ],
        "lab_targets": [
            {
                "entry_id": lt.entry_id,
                "project_id": lt.project_id,
                "cidr": str(lt.cidr),
                "ports": sorted(lt.ports),
                "label": lt.label,
                "expires_at": _as_utc(lt.expires_at).isoformat(),
            }
            for lt in snap["lab_targets"]
        ],
        "passthrough_rules": [
            {
                "rule_id": pt.rule_id,
                "host_pattern": pt.host_pattern,
                "ports": list(pt.ports),
            }
            for pt in snap["passthrough_rules"]
        ],
        "authorizations": [
            {
                "authorization_id": a["authorization_id"],
                "status": a["status"],
                "approved_scope_hash": a["approved_scope_hash"],
                "effective_scope_hash": a["effective_scope_hash"],
                "start_at": _as_utc(a["start_at"]).isoformat(),
                "expires_at": _as_utc(a["expires_at"]).isoformat(),
                "allowed_modes": sorted(a["allowed_modes"]),
            }
            for a in snap["authorizations"]
        ],
        "budgets": {
            "global": g_limits.to_dict(),
            "project": p_limits.to_dict(),
            "redis_hydrated": int(cfg_present) == 2,
        },
        "intercept_settings": {
            "intercept_http_requests": bool(ic_row.intercept_http_requests) if ic_row else False,
            "intercept_http_responses": bool(ic_row.intercept_http_responses) if ic_row else False,
            "intercept_ws_messages": bool(ic_row.intercept_ws_messages) if ic_row else False,
            "queue_soft_cap": int(ic_row.queue_soft_cap) if ic_row else 100,
            "queue_hard_cap": int(ic_row.queue_hard_cap) if ic_row else 500,
            "hold_timeout_seconds": int(ic_row.hold_timeout_seconds) if ic_row else 120,
        },
        "match_replace_rules": [
            {
                "rule_id": str(r.id),
                "name": str(r.name),
                "priority": int(r.priority),
                "apply_phase": str(r.apply_phase),
                "target_part": str(r.target_part),
                "match_mode": str(r.match_mode),
                "pattern": str(r.pattern),
                "replacement": str(r.replacement),
                "case_sensitive": bool(r.case_sensitive),
            }
            for r in mr_rows
        ],
        "history_capacity": {
            "history_item_count": int(usage_row.history_item_count) if usage_row else 0,
            "history_encrypted_bytes": int(usage_row.history_encrypted_bytes) if usage_row else 0,
            "max_history_items": int(usage_row.max_history_items) if usage_row else 500_000,
            "max_history_bytes": int(usage_row.max_history_bytes) if usage_row else 10_737_418_240,
            "capacity_blocked": bool(usage_row.capacity_blocked) if usage_row else False,
        },
        "active_ca": (
            {
                "ca_id": str(ca_row.id),
                "cert_fingerprint_sha256": str(ca_row.cert_fingerprint_sha256).strip(),
                "not_after": _as_utc(ca_row.not_after).isoformat(),
            }
            if ca_row is not None
            else None
        ),
        "platform": {
            "self_hosts": list(settings.platform_self_hosts),
            "reserved_cidrs": [str(c) for c in settings.platform_reserved_cidrs],
        },
    }


def release_project_ca_material(
    engine: Engine,
    rclient: redis.Redis,
    *,
    settings: Settings,
    cred: VerifiedProxyCredential,
    proxy_secret: str,
    requested_project_id: uuid.UUID,
    actor_ip: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Release DEK-decrypted project CA private key ONLY for an active credential of that exact project.

    Audits every release (`ca.key_released`) and denial (`ca.key_release_denied`), failing closed (503)
    on audit, DB, or Redis failure.
    """
    current = _as_utc(now or utc_now())
    if cred.project_id != requested_project_id:
        with engine.begin() as conn:
            _bind_cred_rls(conn, cred)
            _audit_or_503(
                conn,
                AuditEventInput(
                    actor_user_id=cred.user_id,
                    service_id=PROXY_SERVICE_ID,
                    actor_role=cred.project_role or cred.platform_role,
                    actor_ip=actor_ip,
                    session_id_hash=cred.session_token_hash or None,
                    project_id=cred.project_id,
                    action="ca.key_release_denied",
                    target_resource_type="project_ca",
                    target_resource_id=str(requested_project_id),
                    outcome="denied",
                    reason_code="CROSS_PROJECT_DENIED",
                    metadata={"credential_id": str(cred.credential_id)},
                ),
                hmac_salt=settings.audit_hmac_key,
            )
        raise AppError(403, "CROSS_PROJECT_DENIED", "Proxy credential is not authorized for the requested project.")

    with engine.begin() as conn:
        acquire_project_access_lock(conn, cred.project_id)
        # Re-verify credential under project lock (catches concurrent revoke/member removal/rotation).
        fresh_cred = authenticate_proxy_credential(
            conn,
            rclient,
            secret=proxy_secret,
            salt=settings.session_hash_salt,
            now=current,
            lock_for_share=True,
        )
        if fresh_cred.project_id != requested_project_id:
            raise AppError(403, "CROSS_PROJECT_DENIED", "Proxy credential is not authorized for the requested project.")
        _ensure_not_stopped(conn, rclient, fresh_cred.project_id)
        _bind_cred_rls(conn, fresh_cred)
        material = decrypt_project_ca_material(conn, kek=settings.kek, project_id=fresh_cred.project_id, now=current)
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=fresh_cred.user_id,
                service_id=PROXY_SERVICE_ID,
                actor_role=fresh_cred.project_role or fresh_cred.platform_role,
                actor_ip=actor_ip,
                session_id_hash=fresh_cred.session_token_hash or None,
                project_id=fresh_cred.project_id,
                action="ca.key_released",
                target_resource_type="project_ca",
                target_resource_id=str(material["ca_id"]),
                outcome="allowed",
                metadata={
                    "ca_id": str(material["ca_id"]),
                    "credential_id": str(fresh_cred.credential_id),
                    "cert_fingerprint_sha256": str(material["cert_fingerprint_sha256"]),
                    "not_after": str(material["not_after"]),
                },
            ),
            hmac_salt=settings.audit_hmac_key,
        )

    priv_bytes = material["private_key_pem"]
    priv_pem_str = priv_bytes.decode("ascii") if isinstance(priv_bytes, (bytes, bytearray)) else str(priv_bytes)
    return {
        "ca_id": str(material["ca_id"]),
        "project_id": str(material["project_id"]),
        "cert_pem": str(material["cert_pem"]),
        "private_key_pem": priv_pem_str,
        "cert_fingerprint_sha256": str(material["cert_fingerprint_sha256"]),
        "not_after": str(material["not_after"]),
    }


def _check_optional_same_project_fk(
    conn: Connection,
    *,
    table: str,
    row_id: uuid.UUID | None,
    project_id: uuid.UUID,
    label: str,
) -> None:
    if row_id is None:
        return
    if table not in {"scope_rules", "authorizations"}:
        raise ValueError("Unsupported table.")
    found = conn.execute(
        text(f"SELECT 1 FROM public.{table} WHERE id = CAST(:rid AS pg_catalog.uuid) AND project_id = CAST(:pid AS pg_catalog.uuid)"),
        {"rid": str(row_id), "pid": str(project_id)},
    ).scalar_one_or_none()
    if found is None:
        raise AppError(403, "CROSS_PROJECT_DENIED", f"Referenced {label} does not belong to this project.")


def persist_proxy_history(
    engine: Engine,
    settings: Settings,
    *,
    cred: VerifiedProxyCredential,
    protocol: str,
    method: str,
    scheme: str,
    host: str,
    port: int,
    raw_url: str,
    request_headers: list[tuple[str, str]],
    request_body_b64: str | None,
    request_truncated: bool,
    status_code: int | None,
    mime_type: str | None,
    response_headers: list[tuple[str, str]],
    response_body_b64: str | None,
    response_truncated: bool,
    duration_ms: int,
    tls_version: str | None,
    scope_rule_id: uuid.UUID | None,
    authz_id: uuid.UUID | None,
    lab_override: bool,
    now: datetime | None = None,
    rclient: redis.Redis | None = None,
) -> dict[str, Any]:
    """Encrypt raw HTTP traffic to disk, redact before DB indexing, and update capacity counters."""
    current = _as_utc(now or utc_now())
    req_raw = _decode_b64_bounded(request_body_b64, max_bytes=MAX_HISTORY_BLOB_BYTES, field_name="request_body_b64")
    resp_raw = _decode_b64_bounded(response_body_b64, max_bytes=MAX_HISTORY_BLOB_BYTES, field_name="response_body_b64")
    req_sha = hashlib.sha256(req_raw).hexdigest() if req_raw else None
    resp_sha = hashlib.sha256(resp_raw).hexdigest() if resp_raw else None
    est_enc = (len(req_raw) + 31) + (len(resp_raw) + 31)

    req_blob_path: Path | None = None
    resp_blob_path: Path | None = None
    history_id = uuid.uuid4()
    redact_salt = derive_project_redaction_salt(settings.audit_hmac_key, cred.project_id)
    cap_events = HistoryPostCommitEvents()

    try:
        with engine.begin() as conn:
            _bind_cred_rls(conn, cred)
            proj_row = conn.execute(
                text(
                    "SELECT custom_redacted_headers, legal_hold FROM public.projects "
                    "WHERE id = CAST(:pid AS pg_catalog.uuid) AND status = 'active'"
                ),
                {"pid": str(cred.project_id)},
            ).one_or_none()
            if proj_row is None:
                raise AppError(404, "NOT_FOUND", "Project not found.")

            cap_events = check_and_enforce_capacity_before_write(
                conn,
                project_id=cred.project_id,
                incoming_items=1,
                incoming_bytes=est_enc,
                legal_hold=bool(proj_row.legal_hold),
                now=current,
                actor_role=cred.platform_role,
                actor_user_id=cred.user_id,
                service_id=PROXY_SERVICE_ID,
            )
            if not cap_events.blocked_capacity:
                _check_optional_same_project_fk(conn, table="scope_rules", row_id=scope_rule_id, project_id=cred.project_id, label="scope rule")
                _check_optional_same_project_fk(conn, table="authorizations", row_id=authz_id, project_id=cred.project_id, label="authorization")

                custom_hdrs = tuple(str(h) for h in (proj_row.custom_redacted_headers or ()))
                req_red = redact_http_exchange(
                    raw_url=raw_url,
                    headers=request_headers,
                    raw_body=req_raw,
                    salt=redact_salt,
                    custom_redacted_headers=custom_hdrs,
                    truncated=request_truncated,
                    max_bytes=MAX_HISTORY_BLOB_BYTES,
                )
                resp_red = redact_http_exchange(
                    raw_url=raw_url,
                    headers=response_headers,
                    raw_body=resp_raw,
                    salt=redact_salt,
                    custom_redacted_headers=custom_hdrs,
                    truncated=response_truncated,
                    max_bytes=MAX_HISTORY_BLOB_BYTES,
                )

                parse_status = (
                    resp_red.body.parse_status
                    if resp_red.body.parse_status != "parsed"
                    else req_red.body.parse_status
                )
                is_binary = (req_red.body.parse_status == "binary") or (resp_red.body.parse_status == "binary")
                search_text = "\n".join(p for p in (req_red.search_text_redacted, resp_red.search_text_redacted) if p)[:262_144]

                path_red = "/"
                if "://" in req_red.url_redacted:
                    after_scheme = req_red.url_redacted.split("://", 1)[1]
                    slash_idx = after_scheme.find("/")
                    if slash_idx >= 0:
                        path_red = after_scheme[slash_idx:]
                elif req_red.url_redacted.startswith("/"):
                    path_red = req_red.url_redacted

                key_id, dek = get_or_create_project_dek(conn, settings.kek, cred.project_id)
                req_blob_key, req_blob_path, req_enc_bytes = write_encrypted_history_blob(
                    settings.history_storage_dir,
                    project_id=cred.project_id,
                    history_id=history_id,
                    part="request",
                    dek=dek,
                    plaintext=req_raw,
                )
                resp_blob_key, resp_blob_path, resp_enc_bytes = write_encrypted_history_blob(
                    settings.history_storage_dir,
                    project_id=cred.project_id,
                    history_id=history_id,
                    part="response",
                    dek=dek,
                    plaintext=resp_raw,
                )
                total_enc_bytes = req_enc_bytes + resp_enc_bytes
                expires_at = current + timedelta(days=HISTORY_RETENTION_DAYS)

                seq_no = conn.execute(
                    text(
                        """
                        INSERT INTO public.proxy_history (
                            id, project_id, user_id, protocol, method, scheme, host, port,
                            path_redacted, url_redacted, status_code, mime_type, duration_ms,
                            request_bytes, response_bytes, encrypted_bytes, tls_version,
                            request_truncated, response_truncated, is_binary, has_ws,
                            body_parse_status, scope_rule_id, authz_id, lab_override,
                            key_id, request_blob_key, response_blob_key,
                            request_sha256, response_sha256,
                            request_preview_redacted, response_preview_redacted,
                            search_text_redacted, captured_at, expires_at
                        )
                        VALUES (
                            CAST(:id AS pg_catalog.uuid),
                            CAST(:pid AS pg_catalog.uuid),
                            CAST(:uid AS pg_catalog.uuid),
                            CAST(:proto AS pg_catalog.text),
                            CAST(:method AS pg_catalog.text),
                            CAST(:scheme AS pg_catalog.text),
                            CAST(:host AS pg_catalog.text),
                            :port,
                            CAST(:path_red AS pg_catalog.text),
                            CAST(:url_red AS pg_catalog.text),
                            :status_code,
                            CAST(:mime AS pg_catalog.text),
                            :dur,
                            :req_bytes,
                            :resp_bytes,
                            :enc_bytes,
                            CAST(:tls_ver AS pg_catalog.text),
                            :req_trunc,
                            :resp_trunc,
                            :is_bin,
                            :has_ws,
                            CAST(:parse_status AS pg_catalog.text),
                            CAST(:scope_rule_id AS pg_catalog.uuid),
                            CAST(:authz_id AS pg_catalog.uuid),
                            :lab_override,
                            CAST(:key_id AS pg_catalog.text),
                            CAST(:req_bk AS pg_catalog.text),
                            CAST(:resp_bk AS pg_catalog.text),
                            CAST(:req_sha AS pg_catalog.text),
                            CAST(:resp_sha AS pg_catalog.text),
                            CAST(:req_prev AS pg_catalog.text),
                            CAST(:resp_prev AS pg_catalog.text),
                            CAST(:search_txt AS pg_catalog.text),
                            CAST(:captured_at AS pg_catalog.timestamptz),
                            CAST(:expires_at AS pg_catalog.timestamptz)
                        )
                        RETURNING seq_no
                        """
                    ),
                    {
                        "id": str(history_id),
                        "pid": str(cred.project_id),
                        "uid": str(cred.user_id),
                        "proto": protocol,
                        "method": method.upper(),
                        "scheme": scheme.lower(),
                        "host": host.lower().rstrip("."),
                        "port": port,
                        "path_red": path_red[:4096],
                        "url_red": req_red.url_redacted[:4096],
                        "status_code": status_code,
                        "mime": mime_type[:256] if mime_type else None,
                        "dur": max(0, int(duration_ms)),
                        "req_bytes": len(req_raw),
                        "resp_bytes": len(resp_raw),
                        "enc_bytes": total_enc_bytes,
                        "tls_ver": tls_version[:32] if tls_version else None,
                        "req_trunc": bool(request_truncated),
                        "resp_trunc": bool(response_truncated),
                        "is_bin": is_binary,
                        "has_ws": protocol in {"ws", "wss"},
                        "parse_status": parse_status,
                        "scope_rule_id": str(scope_rule_id) if scope_rule_id else None,
                        "authz_id": str(authz_id) if authz_id else None,
                        "lab_override": bool(lab_override),
                        "key_id": key_id,
                        "req_bk": str(req_blob_key),
                        "resp_bk": str(resp_blob_key),
                        "req_sha": hashlib.sha256(req_raw).hexdigest(),
                        "resp_sha": hashlib.sha256(resp_raw).hexdigest(),
                        "req_prev": req_red.body.preview_redacted,
                        "resp_prev": resp_red.body.preview_redacted,
                        "search_txt": search_text,
                        "captured_at": current,
                        "expires_at": expires_at,
                    },
                ).scalar_one()

                conn.execute(
                    text(
                        """
                        INSERT INTO public.project_storage_usage (
                            project_id, history_item_count, history_encrypted_bytes, updated_at
                        )
                        VALUES (
                            CAST(:pid AS pg_catalog.uuid), 1, :eb, CAST(:now AS pg_catalog.timestamptz)
                        )
                        ON CONFLICT (project_id) DO UPDATE
                           SET history_item_count = public.project_storage_usage.history_item_count + 1,
                               history_encrypted_bytes = public.project_storage_usage.history_encrypted_bytes + EXCLUDED.history_encrypted_bytes,
                               updated_at = EXCLUDED.updated_at
                        """
                    ),
                    {"pid": str(cred.project_id), "eb": total_enc_bytes, "now": current},
                )
    except Exception:
        delete_history_blob_if_exists(req_blob_path)
        delete_history_blob_if_exists(resp_blob_path)
        raise

    publish_history_post_commit(engine, rclient, settings, project_id=cred.project_id, events=cap_events)
    if cap_events.blocked_capacity:
        raise AppError(503, "HISTORY_CAPACITY_FULL", "Project history storage is at capacity.", retryable=False)

    return {
        "history_id": str(history_id),
        "seq_no": int(seq_no),
        "project_id": str(cred.project_id),
        "encrypted_bytes": total_enc_bytes,
        "body_parse_status": parse_status,
    }


def _extract_redacted_path(url_redacted: str) -> str:
    if "://" in url_redacted:
        after_scheme = url_redacted.split("://", 1)[1]
        slash_idx = after_scheme.find("/")
        if slash_idx >= 0:
            return after_scheme[slash_idx:][:4096]
        return "/"
    if url_redacted.startswith("/"):
        return url_redacted[:4096]
    return "/"


def _check_batch_same_project_fks(
    conn: Connection,
    *,
    table: str,
    ids: set[uuid.UUID],
    project_id: uuid.UUID,
    label: str,
) -> None:
    if not ids:
        return
    if table not in {"scope_rules", "authorizations"}:
        raise ValueError("Unsupported table.")
    id_strs = [str(i) for i in ids]
    found_count = conn.execute(
        text(
            f"SELECT count(*) FROM public.{table} "
            "WHERE id = ANY(CAST(:ids AS pg_catalog.uuid[])) "
            "AND project_id = CAST(:pid AS pg_catalog.uuid)"
        ),
        {"ids": id_strs, "pid": str(project_id)},
    ).scalar_one()
    if int(found_count) != len(id_strs):
        raise AppError(403, "CROSS_PROJECT_DENIED", f"Referenced {label} does not belong to this project.")


def persist_proxy_history_begin_batch(
    engine: Engine,
    settings: Settings,
    *,
    cred: VerifiedProxyCredential,
    items: list[dict[str, Any]],
    now: datetime | None = None,
    rclient: redis.Redis | None = None,
) -> dict[str, Any]:
    """Durably & idempotently record pre-forward HTTP/WS requests in one batched DB tx + dir fsync."""
    if not items:
        return {"recorded": []}
    if len(items) > 50:
        raise AppError(422, "VALIDATION_ERROR", "History batch exceeds maximum size of 50.")

    current = _as_utc(now or utc_now())
    expires_at = current + timedelta(days=HISTORY_RETENTION_DAYS)
    redact_salt = derive_project_redaction_salt(settings.audit_hmac_key, cred.project_id)
    written_blobs: list[Path] = []
    recorded: list[dict[str, Any]] = []
    inserted_count = 0
    inserted_enc_bytes = 0
    cap_events = HistoryPostCommitEvents()

    try:
        with engine.begin() as conn:
            _bind_cred_rls(conn, cred)
            proj_row = conn.execute(
                text(
                    "SELECT custom_redacted_headers, legal_hold FROM public.projects "
                    "WHERE id = CAST(:pid AS pg_catalog.uuid) AND status = 'active'"
                ),
                {"pid": str(cred.project_id)},
            ).one_or_none()
            if proj_row is None:
                raise AppError(404, "NOT_FOUND", "Project not found.")

            all_hids = [str(it["history_id"]) for it in items]
            existing_rows = conn.execute(
                text(
                    "SELECT id, project_id FROM public.proxy_history "
                    "WHERE id = ANY(CAST(:ids AS pg_catalog.uuid[]))"
                ),
                {"ids": all_hids},
            ).all()
            existing_map = {str(r.id): str(r.project_id) for r in existing_rows}
            for hid_s, owner_pid in existing_map.items():
                if owner_pid != str(cred.project_id):
                    raise AppError(403, "CROSS_PROJECT_DENIED", "History identifier belongs to another project.")

            new_items = [it for it in items if str(it["history_id"]) not in existing_map]
            decoded_new: list[tuple[dict[str, Any], bytes]] = []
            est_enc_bytes = 0
            for it in new_items:
                req_raw = _decode_b64_bounded(
                    it.get("request_body_b64"),
                    max_bytes=MAX_HISTORY_BLOB_BYTES,
                    field_name="request_body_b64",
                )
                decoded_new.append((it, req_raw))
                if req_raw:
                    est_enc_bytes += len(req_raw) + 31

            if new_items:
                cap_events = check_and_enforce_capacity_before_write(
                    conn,
                    project_id=cred.project_id,
                    incoming_items=len(new_items),
                    incoming_bytes=est_enc_bytes,
                    legal_hold=bool(proj_row.legal_hold),
                    now=current,
                    actor_role=cred.platform_role,
                    actor_user_id=cred.user_id,
                    service_id=PROXY_SERVICE_ID,
                )

            if not cap_events.blocked_capacity:
                scope_ids = {it["scope_rule_id"] for it in items if it.get("scope_rule_id") is not None}
                authz_ids = {it["authz_id"] for it in items if it.get("authz_id") is not None}
                _check_batch_same_project_fks(conn, table="scope_rules", ids=scope_ids, project_id=cred.project_id, label="scope rule")
                _check_batch_same_project_fks(conn, table="authorizations", ids=authz_ids, project_id=cred.project_id, label="authorization")

                custom_hdrs = tuple(str(h) for h in (proj_row.custom_redacted_headers or ()))
                key_id, dek = get_or_create_project_dek(conn, settings.kek, cred.project_id)

                for it in items:
                    if str(it["history_id"]) in existing_map:
                        recorded.append({"history_id": str(it["history_id"]), "inserted": False})

                pack_items: list[tuple[str, uuid.UUID, str, bytes]] = []
                inline_rows_b: list[tuple[str, str, str, bytes]] = []
                inline_refs_b: dict[str, tuple[str, int]] = {}
                prepared_begins: list[dict[str, Any]] = []
                for it, req_raw in decoded_new:
                    hid: uuid.UUID = it["history_id"]
                    hid_s = str(hid)
                    req_red = redact_http_exchange(
                        raw_url=it["raw_url"],
                        headers=it["request_headers"],
                        raw_body=req_raw,
                        salt=redact_salt,
                        custom_redacted_headers=custom_hdrs,
                        truncated=bool(it.get("request_truncated", False)),
                        max_bytes=MAX_HISTORY_BLOB_BYTES,
                    )
                    req_sha: str | None = hashlib.sha256(req_raw).hexdigest() if req_raw else None
                    if req_raw:
                        if len(req_raw) <= INLINE_BLOB_MAX_BYTES:
                            ibk, ict = encrypt_inline_history_blob(
                                project_id=cred.project_id, history_id=hid, part="request", dek=dek, plaintext=req_raw
                            )
                            inline_rows_b.append((ibk, hid_s, "request", ict))
                            inline_refs_b[hid_s] = (ibk, len(ict))
                        else:
                            pack_items.append((hid_s, hid, "request", req_raw))
                    prepared_begins.append({"it": it, "hid_s": hid_s, "req_raw": req_raw, "req_red": req_red, "req_sha": req_sha})

                pack_refs, pack_path = write_packed_history_blobs(
                    settings.history_storage_dir,
                    project_id=cred.project_id,
                    dek=dek,
                    items=pack_items,
                )
                if pack_path is not None:
                    written_blobs.append(pack_path)

                inline_by_hid_b = {hid_s: (ibk, ict) for ibk, hid_s, _p, ict in inline_rows_b}
                for pb in prepared_begins:
                    it = pb["it"]
                    hid_s = pb["hid_s"]
                    req_raw = pb["req_raw"]
                    req_red = pb["req_red"]
                    ref = inline_refs_b.get(hid_s) or pack_refs.get(hid_s)
                    req_blob_key: str | None = ref[0] if ref else None
                    req_enc_bytes = ref[1] if ref else 0

                    row_ins = conn.execute(
                        text(
                            """
                            INSERT INTO public.proxy_history (
                                id, project_id, user_id, protocol, method, scheme, host, port,
                                path_redacted, url_redacted, status_code, mime_type, duration_ms,
                                request_bytes, response_bytes, encrypted_bytes, tls_version,
                                request_truncated, response_truncated, is_binary, has_ws,
                                body_parse_status, scope_rule_id, authz_id, lab_override,
                                key_id, request_blob_key, response_blob_key,
                                request_sha256,
                                request_preview_redacted, response_preview_redacted,
                                search_text_redacted, captured_at, expires_at
                            )
                            VALUES (
                                CAST(:id AS pg_catalog.uuid),
                                CAST(:pid AS pg_catalog.uuid),
                                CAST(:uid AS pg_catalog.uuid),
                                CAST(:proto AS pg_catalog.text),
                                CAST(:method AS pg_catalog.text),
                                CAST(:scheme AS pg_catalog.text),
                                CAST(:host AS pg_catalog.text),
                                :port,
                                CAST(:path_red AS pg_catalog.text),
                                CAST(:url_red AS pg_catalog.text),
                                NULL,
                                NULL,
                                0,
                                :req_bytes,
                                0,
                                :enc_bytes,
                                CAST(:tls_ver AS pg_catalog.text),
                                :req_trunc,
                                false,
                                :is_bin,
                                :has_ws,
                                CAST(:parse_status AS pg_catalog.text),
                                CAST(:scope_rule_id AS pg_catalog.uuid),
                                CAST(:authz_id AS pg_catalog.uuid),
                                :lab_override,
                                CAST(:key_id AS pg_catalog.text),
                                CAST(:req_bk AS pg_catalog.text),
                                NULL,
                                CAST(:req_sha AS pg_catalog.text),
                                CAST(:req_prev AS pg_catalog.text),
                                NULL,
                                CAST(:search_txt AS pg_catalog.text),
                                CAST(:captured_at AS pg_catalog.timestamptz),
                                CAST(:expires_at AS pg_catalog.timestamptz)
                            )
                            ON CONFLICT (id) DO NOTHING
                            RETURNING id
                            """
                        ),
                        {
                            "id": hid_s,
                            "pid": str(cred.project_id),
                            "uid": str(cred.user_id),
                            "proto": it["protocol"],
                            "method": it["method"].upper(),
                            "scheme": it["scheme"].lower(),
                            "host": it["host"].lower().rstrip("."),
                            "port": int(it["port"]),
                            "path_red": _extract_redacted_path(req_red.url_redacted),
                            "url_red": req_red.url_redacted[:4096],
                            "req_bytes": len(req_raw),
                            "enc_bytes": req_enc_bytes,
                            "tls_ver": it["tls_version"][:32] if it.get("tls_version") else None,
                            "req_trunc": bool(it.get("request_truncated", False)),
                            "is_bin": req_red.body.parse_status == "binary",
                            "has_ws": it["protocol"] in {"ws", "wss"},
                            "parse_status": req_red.body.parse_status,
                            "scope_rule_id": str(it["scope_rule_id"]) if it.get("scope_rule_id") else None,
                            "authz_id": str(it["authz_id"]) if it.get("authz_id") else None,
                            "lab_override": bool(it.get("lab_override", False)),
                            "key_id": key_id,
                            "req_bk": req_blob_key,
                            "req_sha": pb["req_sha"],
                            "req_prev": req_red.body.preview_redacted,
                            "search_txt": req_red.search_text_redacted[:262_144],
                            "captured_at": current,
                            "expires_at": expires_at,
                        },
                    ).scalar_one_or_none()
                    was_inserted = row_ins is not None
                    if was_inserted:
                        inserted_count += 1
                        inserted_enc_bytes += req_enc_bytes
                        if hid_s in inline_by_hid_b:
                            ibk, ict = inline_by_hid_b[hid_s]
                            conn.execute(
                                text(
                                    "INSERT INTO public.proxy_history_inline_blobs "
                                    "(blob_key, project_id, history_id, part, ciphertext) "
                                    "VALUES (CAST(:bk AS pg_catalog.text), CAST(:pid AS pg_catalog.uuid), "
                                    "CAST(:hid AS pg_catalog.uuid), 'request', CAST(:ct AS pg_catalog.bytea))"
                                ),
                                {"bk": ibk, "pid": str(cred.project_id), "hid": hid_s, "ct": ict},
                            )
                    recorded.append({"history_id": hid_s, "inserted": was_inserted})

                if inserted_count > 0:
                    conn.execute(
                        text(
                            """
                            INSERT INTO public.project_storage_usage (
                                project_id, history_item_count, history_encrypted_bytes, updated_at
                            )
                            VALUES (
                                CAST(:pid AS pg_catalog.uuid), :cnt, :eb, CAST(:now AS pg_catalog.timestamptz)
                            )
                            ON CONFLICT (project_id) DO UPDATE
                               SET history_item_count = public.project_storage_usage.history_item_count + EXCLUDED.history_item_count,
                                   history_encrypted_bytes = public.project_storage_usage.history_encrypted_bytes + EXCLUDED.history_encrypted_bytes,
                                   updated_at = EXCLUDED.updated_at
                            """
                        ),
                        {
                            "pid": str(cred.project_id),
                            "cnt": inserted_count,
                            "eb": inserted_enc_bytes,
                            "now": current,
                        },
                    )
    except Exception:
        for bp in written_blobs:
            delete_history_blob_if_exists(bp)
        raise

    publish_history_post_commit(engine, rclient, settings, project_id=cred.project_id, events=cap_events)
    if cap_events.blocked_capacity:
        raise AppError(503, "HISTORY_CAPACITY_FULL", "Project history storage is at capacity.", retryable=False)

    return {"recorded": recorded}


def persist_proxy_history_complete_batch(
    engine: Engine,
    settings: Settings,
    *,
    cred: VerifiedProxyCredential,
    items: list[dict[str, Any]],
    now: datetime | None = None,
    rclient: redis.Redis | None = None,
) -> dict[str, Any]:
    """Idempotently attach response metadata/body (and optional streamed chunked request body)."""
    if not items:
        return {"completed": []}
    if len(items) > 50:
        raise AppError(422, "VALIDATION_ERROR", "History completion batch exceeds maximum size of 50.")

    current = _as_utc(now or utc_now())
    redact_salt = derive_project_redaction_salt(settings.audit_hmac_key, cred.project_id)
    written_blobs: list[Path] = []
    completed: list[dict[str, Any]] = []
    delta_enc_bytes = 0
    cap_events = HistoryPostCommitEvents()
    proj_legal_hold = False

    try:
        with engine.begin() as conn:
            _bind_cred_rls(conn, cred)
            proj_row = conn.execute(
                text(
                    "SELECT custom_redacted_headers, legal_hold FROM public.projects "
                    "WHERE id = CAST(:pid AS pg_catalog.uuid) AND status = 'active'"
                ),
                {"pid": str(cred.project_id)},
            ).one_or_none()
            if proj_row is None:
                raise AppError(404, "NOT_FOUND", "Project not found.")
            proj_legal_hold = bool(proj_row.legal_hold)

            custom_hdrs = tuple(str(h) for h in (proj_row.custom_redacted_headers or ()))
            _key_id, dek = get_or_create_project_dek(conn, settings.kek, cred.project_id)

            all_hids = [str(it["history_id"]) for it in items]
            existing_rows = conn.execute(
                text(
                    "SELECT id, project_id, status_code, request_blob_key, request_sha256, request_bytes, "
                    "encrypted_bytes, is_binary, body_parse_status, request_preview_redacted, "
                    "search_text_redacted, tls_version, request_truncated "
                    "FROM public.proxy_history "
                    "WHERE id = ANY(CAST(:ids AS pg_catalog.uuid[]))"
                ),
                {"ids": all_hids},
            ).all()
            row_map = {str(r.id): r for r in existing_rows}

        # Encrypt, redact & write >64KB pack file OUTSIDE the DB transaction (<=64KB stored atomically in Postgres).
        pack_items_c: list[tuple[str, uuid.UUID, str, bytes]] = []
        inline_c_map: dict[str, tuple[str, bytes, str, str]] = {}
        prepared_comp: list[dict[str, Any]] = []
        for it in sorted(items, key=lambda x: str(x["history_id"])):
            hid: uuid.UUID = it["history_id"]
            hid_s = str(hid)
            row = row_map.get(hid_s)
            if row is None:
                raise AppError(404, "NOT_FOUND", "History record not found for completion.")
            if str(row.project_id) != str(cred.project_id):
                raise AppError(403, "CROSS_PROJECT_DENIED", "History record belongs to another project.")
            if row.status_code is not None:
                completed.append({"history_id": hid_s, "updated": False})
                continue

            req_bk = row.request_blob_key
            req_sha = str(row.request_sha256).strip() if row.request_sha256 else None
            req_bytes = int(row.request_bytes or 0)
            req_prev = row.request_preview_redacted
            req_trunc = bool(row.request_truncated) or bool(it.get("request_truncated", False))
            req_is_bin = bool(row.is_binary)
            req_parse_status = str(row.body_parse_status or "parsed")
            existing_search = str(row.search_text_redacted or "")
            req_lkey: str | None = None

            if it.get("request_body_b64") and req_bk is None:
                req_raw = _decode_b64_bounded(
                    it.get("request_body_b64"),
                    max_bytes=MAX_HISTORY_BLOB_BYTES,
                    field_name="request_body_b64",
                )
                if req_raw:
                    req_sha = hashlib.sha256(req_raw).hexdigest()
                    req_red = redact_http_exchange(
                        raw_url=it["raw_url"],
                        headers=(),
                        raw_body=req_raw,
                        salt=redact_salt,
                        custom_redacted_headers=custom_hdrs,
                        truncated=req_trunc,
                        max_bytes=MAX_HISTORY_BLOB_BYTES,
                    )
                    req_lkey = f"req:{hid_s}"
                    if len(req_raw) <= INLINE_BLOB_MAX_BYTES:
                        ibk, ict = encrypt_inline_history_blob(
                            project_id=cred.project_id, history_id=hid, part="request", dek=dek, plaintext=req_raw
                        )
                        inline_c_map[req_lkey] = (ibk, ict, hid_s, "request")
                    else:
                        pack_items_c.append((req_lkey, hid, "request", req_raw))
                    req_bytes = len(req_raw)
                    req_prev = req_red.body.preview_redacted
                    req_is_bin = req_is_bin or (req_red.body.parse_status == "binary")
                    if req_red.body.parse_status != "parsed":
                        req_parse_status = req_red.body.parse_status
                    if req_red.search_text_redacted:
                        existing_search = "\n".join(p for p in (existing_search, req_red.search_text_redacted) if p)[:262_144]

            resp_raw = _decode_b64_bounded(
                it.get("response_body_b64"),
                max_bytes=MAX_HISTORY_BLOB_BYTES,
                field_name="response_body_b64",
            )
            resp_sha: str | None = hashlib.sha256(resp_raw).hexdigest() if resp_raw else None
            resp_red = redact_http_exchange(
                raw_url=it["raw_url"],
                headers=it.get("response_headers") or (),
                raw_body=resp_raw,
                salt=redact_salt,
                custom_redacted_headers=custom_hdrs,
                truncated=bool(it.get("response_truncated", False)),
                max_bytes=MAX_HISTORY_BLOB_BYTES,
            )
            resp_lkey: str | None = None
            if resp_raw:
                resp_lkey = f"resp:{hid_s}"
                if len(resp_raw) <= INLINE_BLOB_MAX_BYTES:
                    ibk, ict = encrypt_inline_history_blob(
                        project_id=cred.project_id, history_id=hid, part="response", dek=dek, plaintext=resp_raw
                    )
                    inline_c_map[resp_lkey] = (ibk, ict, hid_s, "response")
                else:
                    pack_items_c.append((resp_lkey, hid, "response", resp_raw))

            prepared_comp.append(
                {
                    "it": it,
                    "hid_s": hid_s,
                    "req_bk": req_bk,
                    "req_sha": req_sha,
                    "req_lkey": req_lkey,
                    "req_bytes": req_bytes,
                    "req_prev": req_prev,
                    "req_trunc": req_trunc,
                    "req_is_bin": req_is_bin,
                    "req_parse_status": req_parse_status,
                    "existing_search": existing_search,
                    "resp_raw": resp_raw,
                    "resp_sha": resp_sha,
                    "resp_red": resp_red,
                    "resp_lkey": resp_lkey,
                }
            )

        pack_refs_c, pack_path_c = write_packed_history_blobs(
            settings.history_storage_dir,
            project_id=cred.project_id,
            dek=dek,
            items=pack_items_c,
        )
        if pack_path_c is not None:
            written_blobs.append(pack_path_c)

        with engine.begin() as conn:
            _bind_cred_rls(conn, cred)
            for pc in prepared_comp:
                it = pc["it"]
                hid_s = pc["hid_s"]
                req_bk = pc["req_bk"]
                item_delta_enc = 0
                item_inlines: list[tuple[str, bytes, str, str]] = []
                if pc["req_lkey"] is not None:
                    if pc["req_lkey"] in inline_c_map:
                        it_in = inline_c_map[pc["req_lkey"]]
                        req_bk = it_in[0]
                        item_delta_enc += len(it_in[1])
                        item_inlines.append(it_in)
                    else:
                        rref = pack_refs_c[pc["req_lkey"]]
                        req_bk = rref[0]
                        item_delta_enc += rref[1]
                resp_bk: str | None = None
                if pc["resp_lkey"] is not None:
                    if pc["resp_lkey"] in inline_c_map:
                        it_in = inline_c_map[pc["resp_lkey"]]
                        resp_bk = it_in[0]
                        item_delta_enc += len(it_in[1])
                        item_inlines.append(it_in)
                    else:
                        sref = pack_refs_c[pc["resp_lkey"]]
                        resp_bk = sref[0]
                        item_delta_enc += sref[1]
                resp_red = pc["resp_red"]
                final_parse = (
                    resp_red.body.parse_status
                    if resp_red.body.parse_status != "parsed"
                    else pc["req_parse_status"]
                )
                final_is_bin = pc["req_is_bin"] or (resp_red.body.parse_status == "binary")
                combined_search = "\n".join(
                    p for p in (pc["existing_search"], resp_red.search_text_redacted) if p
                )[:262_144]

                cur_upd = conn.execute(
                    text(
                        """
                        UPDATE public.proxy_history
                           SET status_code = :status_code,
                               mime_type = CAST(:mime AS pg_catalog.text),
                               duration_ms = :dur,
                               tls_version = COALESCE(CAST(:tls_ver AS pg_catalog.text), tls_version),
                               request_bytes = :req_bytes,
                               request_truncated = :req_trunc,
                               request_blob_key = CAST(:req_bk AS pg_catalog.text),
                               request_sha256 = CAST(:req_sha AS pg_catalog.text),
                               request_preview_redacted = CAST(:req_prev AS pg_catalog.text),
                               response_bytes = :resp_bytes,
                               response_truncated = :resp_trunc,
                               response_blob_key = CAST(:resp_bk AS pg_catalog.text),
                               response_sha256 = CAST(:resp_sha AS pg_catalog.text),
                               response_preview_redacted = CAST(:resp_prev AS pg_catalog.text),
                               encrypted_bytes = encrypted_bytes + :delta_enc,
                               is_binary = :is_bin,
                               body_parse_status = CAST(:parse_status AS pg_catalog.text),
                               search_text_redacted = CAST(:search_txt AS pg_catalog.text)
                         WHERE id = CAST(:id AS pg_catalog.uuid)
                           AND project_id = CAST(:pid AS pg_catalog.uuid)
                           AND status_code IS NULL
                        """
                    ),
                    {
                        "id": hid_s,
                        "pid": str(cred.project_id),
                        "status_code": it.get("status_code"),
                        "mime": it["mime_type"][:256] if it.get("mime_type") else None,
                        "dur": max(0, int(it.get("duration_ms", 0))),
                        "tls_ver": it["tls_version"][:32] if it.get("tls_version") else None,
                        "req_bytes": pc["req_bytes"],
                        "req_trunc": pc["req_trunc"],
                        "req_bk": req_bk,
                        "req_sha": pc["req_sha"],
                        "req_prev": pc["req_prev"],
                        "resp_bytes": len(pc["resp_raw"]),
                        "resp_trunc": bool(it.get("response_truncated", False)),
                        "resp_bk": resp_bk,
                        "resp_sha": pc["resp_sha"],
                        "resp_prev": resp_red.body.preview_redacted,
                        "delta_enc": item_delta_enc,
                        "is_bin": final_is_bin,
                        "parse_status": final_parse,
                        "search_txt": combined_search,
                    },
                )
                if cur_upd.rowcount == 1:
                    for ibk, ict, ihid, ipart in item_inlines:
                        conn.execute(
                            text(
                                "INSERT INTO public.proxy_history_inline_blobs "
                                "(blob_key, project_id, history_id, part, ciphertext) "
                                "VALUES (CAST(:bk AS pg_catalog.text), CAST(:pid AS pg_catalog.uuid), "
                                "CAST(:hid AS pg_catalog.uuid), CAST(:part AS pg_catalog.text), CAST(:ct AS pg_catalog.bytea))"
                            ),
                            {"bk": ibk, "pid": str(cred.project_id), "hid": ihid, "part": ipart, "ct": ict},
                        )
                    delta_enc_bytes += item_delta_enc
                    completed.append({"history_id": hid_s, "updated": True})
                else:
                    completed.append({"history_id": hid_s, "updated": False})

            if delta_enc_bytes > 0:
                conn.execute(
                    text(
                        """
                        INSERT INTO public.project_storage_usage (
                            project_id, history_item_count, history_encrypted_bytes, updated_at
                        )
                        VALUES (
                            CAST(:pid AS pg_catalog.uuid), 0, :eb, CAST(:now AS pg_catalog.timestamptz)
                        )
                        ON CONFLICT (project_id) DO UPDATE
                           SET history_encrypted_bytes = public.project_storage_usage.history_encrypted_bytes + EXCLUDED.history_encrypted_bytes,
                               updated_at = EXCLUDED.updated_at
                        """
                    ),
                    {"pid": str(cred.project_id), "eb": delta_enc_bytes, "now": current},
                )
                cap_events = evaluate_capacity_post_write(
                    conn,
                    project_id=cred.project_id,
                    legal_hold=proj_legal_hold,
                    now=current,
                    actor_role=cred.platform_role,
                    actor_user_id=cred.user_id,
                    service_id=PROXY_SERVICE_ID,
                )
    except Exception:
        for bp in written_blobs:
            delete_history_blob_if_exists(bp)
        raise

    publish_history_post_commit(engine, rclient, settings, project_id=cred.project_id, events=cap_events)
    return {"completed": completed}


def persist_proxy_ws_messages_batch(
    engine: Engine,
    settings: Settings,
    *,
    cred: VerifiedProxyCredential,
    items: list[dict[str, Any]],
    now: datetime | None = None,
    rclient: redis.Redis | None = None,
) -> dict[str, Any]:
    """Durably & idempotently persist a batch of encrypted WebSocket frames strictly under cred.project_id."""
    if not items:
        return {"recorded": []}
    if len(items) > 50:
        raise AppError(422, "VALIDATION_ERROR", "WebSocket batch exceeds maximum size of 50.")

    current = _as_utc(now or utc_now())
    redact_salt = derive_project_redaction_salt(settings.audit_hmac_key, cred.project_id)
    written_blobs: list[Path] = []
    recorded: list[dict[str, Any]] = []
    inserted_count = 0
    inserted_enc_bytes = 0
    cap_events = HistoryPostCommitEvents()

    try:
        with engine.begin() as conn:
            _bind_cred_rls(conn, cred)
            proj_row = conn.execute(
                text(
                    "SELECT legal_hold FROM public.projects "
                    "WHERE id = CAST(:pid AS pg_catalog.uuid) AND status = 'active'"
                ),
                {"pid": str(cred.project_id)},
            ).one_or_none()
            if proj_row is None:
                raise AppError(404, "NOT_FOUND", "Project not found.")

            hids = list({str(it["history_id"]) for it in items})
            found_hids = conn.execute(
                text(
                    "SELECT id FROM public.proxy_history "
                    "WHERE id = ANY(CAST(:hids AS pg_catalog.uuid[])) "
                    "AND project_id = CAST(:pid AS pg_catalog.uuid)"
                ),
                {"hids": hids, "pid": str(cred.project_id)},
            ).all()
            if len(found_hids) != len(hids):
                raise AppError(404, "NOT_FOUND", "One or more history records not found.")

            key_id, dek = get_or_create_project_dek(conn, settings.kek, cred.project_id)
            ws_pack_in: list[tuple[str, uuid.UUID, uuid.UUID, bytes]] = []
            ws_inline_map: dict[str, tuple[str, bytes]] = {}
            ws_prepared: list[dict[str, Any]] = []
            for idx_w, it in enumerate(items):
                hid: uuid.UUID = it["history_id"]
                seq_no = int(it["seq_no"])
                raw_payload = _decode_b64_bounded(
                    it.get("payload_b64"),
                    max_bytes=MAX_WS_BLOB_BYTES,
                    field_name="payload_b64",
                )
                payload_sha = hashlib.sha256(raw_payload).hexdigest() if raw_payload else None
                red_res = redact_ws_message(
                    raw_payload,
                    opcode=it["opcode"],
                    compressed=bool(it.get("compressed", False)),
                    salt=redact_salt,
                    max_bytes=MAX_WS_BLOB_BYTES,
                )
                msg_id = uuid.uuid4()
                lkey: str | None = None
                if raw_payload:
                    lkey = f"ws:{idx_w}"
                    if len(raw_payload) <= INLINE_BLOB_MAX_BYTES:
                        ibk, ict = encrypt_inline_ws_blob(
                            project_id=cred.project_id, history_id=hid, msg_id=msg_id, dek=dek, plaintext=raw_payload
                        )
                        ws_inline_map[lkey] = (ibk, ict)
                    else:
                        ws_pack_in.append((lkey, hid, msg_id, raw_payload))
                ws_prepared.append(
                    {
                        "it": it,
                        "hid": hid,
                        "seq_no": seq_no,
                        "raw_payload": raw_payload,
                        "payload_sha": payload_sha,
                        "red_res": red_res,
                        "msg_id": msg_id,
                        "lkey": lkey,
                    }
                )

            ws_pack_refs, ws_pack_path = write_packed_ws_blobs(
                settings.history_storage_dir,
                project_id=cred.project_id,
                dek=dek,
                items=ws_pack_in,
            )
            if ws_pack_path is not None:
                written_blobs.append(ws_pack_path)

            for wp in ws_prepared:
                it = wp["it"]
                hid = wp["hid"]
                seq_no = wp["seq_no"]
                raw_payload = wp["raw_payload"]
                red_res = wp["red_res"]
                msg_id = wp["msg_id"]
                ws_inl = ws_inline_map.get(wp["lkey"]) if wp["lkey"] is not None else None
                ref = ws_pack_refs.get(wp["lkey"]) if (wp["lkey"] is not None and ws_inl is None) else None
                bk_s: str | None = ws_inl[0] if ws_inl else (ref[0] if ref else None)
                enc_bytes = len(ws_inl[1]) if ws_inl else (ref[1] if ref else 0)

                ins = conn.execute(
                    text(
                        """
                        INSERT INTO public.proxy_ws_messages (
                            id, history_id, project_id, seq_no, direction, opcode,
                            payload_bytes, encrypted_bytes, body_parse_status,
                            key_id, blob_key, payload_sha256, preview_redacted, search_text_redacted, sent_at
                        )
                        VALUES (
                            CAST(:id AS pg_catalog.uuid),
                            CAST(:hid AS pg_catalog.uuid),
                            CAST(:pid AS pg_catalog.uuid),
                            :seq_no,
                            CAST(:dir AS pg_catalog.text),
                            CAST(:op AS pg_catalog.text),
                            :pbytes,
                            :ebytes,
                            CAST(:ps AS pg_catalog.text),
                            CAST(:kid AS pg_catalog.text),
                            CAST(:bk AS pg_catalog.text),
                            CAST(:psha AS pg_catalog.text),
                            CAST(:prev AS pg_catalog.text),
                            CAST(:stxt AS pg_catalog.text),
                            CAST(:sent_at AS pg_catalog.timestamptz)
                        )
                        ON CONFLICT (history_id, seq_no) DO NOTHING
                        RETURNING id
                        """
                    ),
                    {
                        "id": str(msg_id),
                        "hid": str(hid),
                        "pid": str(cred.project_id),
                        "seq_no": seq_no,
                        "dir": it["direction"],
                        "op": it["opcode"],
                        "pbytes": len(raw_payload),
                        "ebytes": enc_bytes,
                        "ps": red_res.parse_status,
                        "kid": key_id,
                        "bk": bk_s,
                        "psha": wp["payload_sha"],
                        "prev": red_res.preview_redacted,
                        "stxt": red_res.search_text_redacted,
                        "sent_at": current,
                    },
                ).scalar_one_or_none()
                if ins is not None:
                    if ws_inl is not None:
                        conn.execute(
                            text(
                                "INSERT INTO public.proxy_history_inline_blobs "
                                "(blob_key, project_id, history_id, part, ciphertext) "
                                "VALUES (CAST(:bk AS pg_catalog.text), CAST(:pid AS pg_catalog.uuid), "
                                "CAST(:hid AS pg_catalog.uuid), 'ws', CAST(:ct AS pg_catalog.bytea))"
                            ),
                            {"bk": ws_inl[0], "pid": str(cred.project_id), "hid": str(hid), "ct": ws_inl[1]},
                        )
                    inserted_count += 1
                    inserted_enc_bytes += enc_bytes
                    recorded.append({"history_id": str(hid), "seq_no": seq_no, "inserted": True})
                else:
                    recorded.append({"history_id": str(hid), "seq_no": seq_no, "inserted": False})

            conn.execute(
                text(
                    "UPDATE public.proxy_history SET has_ws = true "
                    "WHERE id = ANY(CAST(:hids AS pg_catalog.uuid[])) "
                    "AND project_id = CAST(:pid AS pg_catalog.uuid)"
                ),
                {"hids": hids, "pid": str(cred.project_id)},
            )
            if inserted_count > 0:
                conn.execute(
                    text(
                        """
                        INSERT INTO public.project_storage_usage (
                            project_id, ws_message_count, ws_encrypted_bytes, updated_at
                        )
                        VALUES (
                            CAST(:pid AS pg_catalog.uuid), :cnt, :eb, CAST(:now AS pg_catalog.timestamptz)
                        )
                        ON CONFLICT (project_id) DO UPDATE
                           SET ws_message_count = public.project_storage_usage.ws_message_count + EXCLUDED.ws_message_count,
                               ws_encrypted_bytes = public.project_storage_usage.ws_encrypted_bytes + EXCLUDED.ws_encrypted_bytes,
                               updated_at = EXCLUDED.updated_at
                        """
                    ),
                    {"pid": str(cred.project_id), "cnt": inserted_count, "eb": inserted_enc_bytes, "now": current},
                )
                cap_events = evaluate_capacity_post_write(
                    conn,
                    project_id=cred.project_id,
                    legal_hold=bool(proj_row.legal_hold),
                    now=current,
                    actor_role=cred.platform_role,
                    actor_user_id=cred.user_id,
                    service_id=PROXY_SERVICE_ID,
                )
    except Exception:
        for bp in written_blobs:
            delete_history_blob_if_exists(bp)
        raise

    publish_history_post_commit(engine, rclient, settings, project_id=cred.project_id, events=cap_events)
    return {"recorded": recorded}


def persist_proxy_ws_message(
    engine: Engine,
    settings: Settings,
    *,
    cred: VerifiedProxyCredential,
    history_id: uuid.UUID,
    seq_no: int,
    direction: str,
    opcode: str,
    compressed: bool,
    payload_b64: str | None,
    now: datetime | None = None,
    rclient: redis.Redis | None = None,
) -> dict[str, Any]:
    """Persist an encrypted WebSocket message strictly under cred.project_id."""
    current = _as_utc(now or utc_now())
    raw_payload = _decode_b64_bounded(payload_b64, max_bytes=MAX_WS_BLOB_BYTES, field_name="payload_b64")
    payload_sha = hashlib.sha256(raw_payload).hexdigest()
    msg_id = uuid.uuid4()
    blob_path: Path | None = None
    redact_salt = derive_project_redaction_salt(settings.audit_hmac_key, cred.project_id)
    cap_events = HistoryPostCommitEvents()

    try:
        with engine.begin() as conn:
            _bind_cred_rls(conn, cred)
            proj_row = conn.execute(
                text(
                    "SELECT legal_hold FROM public.projects "
                    "WHERE id = CAST(:pid AS pg_catalog.uuid) AND status = 'active'"
                ),
                {"pid": str(cred.project_id)},
            ).one_or_none()
            if proj_row is None:
                raise AppError(404, "NOT_FOUND", "Project not found.")

            cap_events = check_and_enforce_capacity_before_write(
                conn,
                project_id=cred.project_id,
                incoming_items=0,
                incoming_bytes=len(raw_payload) + 31,
                legal_hold=bool(proj_row.legal_hold),
                now=current,
                actor_role=cred.platform_role,
                actor_user_id=cred.user_id,
                service_id=PROXY_SERVICE_ID,
            )
            if not cap_events.blocked_capacity:
                hist_row = conn.execute(
                    text(
                        "SELECT id FROM public.proxy_history "
                        "WHERE id = CAST(:hid AS pg_catalog.uuid) AND project_id = CAST(:pid AS pg_catalog.uuid)"
                    ),
                    {"hid": str(history_id), "pid": str(cred.project_id)},
                ).one_or_none()
                if hist_row is None:
                    raise AppError(404, "NOT_FOUND", "History record not found.")

                red_res = redact_ws_message(
                    raw_payload,
                    opcode=opcode,
                    compressed=compressed,
                    salt=redact_salt,
                    max_bytes=MAX_WS_BLOB_BYTES,
                )
                key_id, dek = get_or_create_project_dek(conn, settings.kek, cred.project_id)
                blob_key, blob_path, enc_bytes = write_encrypted_ws_blob(
                    settings.history_storage_dir,
                    project_id=cred.project_id,
                    history_id=history_id,
                    msg_id=msg_id,
                    dek=dek,
                    plaintext=raw_payload,
                )

                conn.execute(
                    text(
                        """
                        INSERT INTO public.proxy_ws_messages (
                            id, history_id, project_id, seq_no, direction, opcode,
                            payload_bytes, encrypted_bytes, body_parse_status,
                            key_id, blob_key, payload_sha256, preview_redacted, search_text_redacted, sent_at
                        )
                        VALUES (
                            CAST(:id AS pg_catalog.uuid),
                            CAST(:hid AS pg_catalog.uuid),
                            CAST(:pid AS pg_catalog.uuid),
                            :seq_no,
                            CAST(:dir AS pg_catalog.text),
                            CAST(:op AS pg_catalog.text),
                            :pbytes,
                            :ebytes,
                            CAST(:ps AS pg_catalog.text),
                            CAST(:kid AS pg_catalog.text),
                            CAST(:bk AS pg_catalog.text),
                            CAST(:psha AS pg_catalog.text),
                            CAST(:prev AS pg_catalog.text),
                            CAST(:stxt AS pg_catalog.text),
                            CAST(:sent_at AS pg_catalog.timestamptz)
                        )
                        """
                    ),
                    {
                        "id": str(msg_id),
                        "hid": str(history_id),
                        "pid": str(cred.project_id),
                        "seq_no": int(seq_no),
                        "dir": direction,
                        "op": opcode,
                        "pbytes": len(raw_payload),
                        "ebytes": enc_bytes,
                        "ps": red_res.parse_status,
                        "kid": key_id,
                        "bk": str(blob_key),
                        "psha": payload_sha,
                        "prev": red_res.preview_redacted,
                        "stxt": red_res.search_text_redacted,
                        "sent_at": current,
                    },
                )
                conn.execute(
                    text(
                        "UPDATE public.proxy_history SET has_ws = true "
                        "WHERE id = CAST(:hid AS pg_catalog.uuid) AND project_id = CAST(:pid AS pg_catalog.uuid)"
                    ),
                    {"hid": str(history_id), "pid": str(cred.project_id)},
                )
                conn.execute(
                    text(
                        """
                        INSERT INTO public.project_storage_usage (
                            project_id, ws_message_count, ws_encrypted_bytes, updated_at
                        )
                        VALUES (
                            CAST(:pid AS pg_catalog.uuid), 1, :eb, CAST(:now AS pg_catalog.timestamptz)
                        )
                        ON CONFLICT (project_id) DO UPDATE
                           SET ws_message_count = public.project_storage_usage.ws_message_count + 1,
                               ws_encrypted_bytes = public.project_storage_usage.ws_encrypted_bytes + EXCLUDED.ws_encrypted_bytes,
                               updated_at = EXCLUDED.updated_at
                        """
                    ),
                    {"pid": str(cred.project_id), "eb": enc_bytes, "now": current},
                )
    except Exception:
        delete_history_blob_if_exists(blob_path)
        raise

    publish_history_post_commit(engine, rclient, settings, project_id=cred.project_id, events=cap_events)
    if cap_events.blocked_capacity:
        raise AppError(503, "HISTORY_CAPACITY_FULL", "Project history storage is at capacity.", retryable=False)

    return {
        "message_id": str(msg_id),
        "history_id": str(history_id),
        "project_id": str(cred.project_id),
        "seq_no": int(seq_no),
        "encrypted_bytes": enc_bytes,
        "body_parse_status": red_res.parse_status,
    }


def enqueue_intercept_item(
    engine: Engine,
    rclient: redis.Redis,
    settings: Settings,
    *,
    cred: VerifiedProxyCredential,
    item_kind: str,
    method: str | None,
    target_host: str,
    target_port: int,
    scheme: str,
    raw_url: str,
    scope_hash_at_capture: str,
    authz_id: uuid.UUID | None,
    lab_override: bool,
    content_type: str | None,
    content_encoding: str | None,
    payload_b64: str | None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Hold an intercepted HTTP/WS item encrypted in Postgres with queue cap & fail-closed TTL."""
    current = _as_utc(now or utc_now())
    raw_payload = _decode_b64_bounded(payload_b64, max_bytes=MAX_INTERCEPT_PAYLOAD_BYTES, field_name="payload_b64")
    parsed_env: dict[str, Any] | None = None
    if (content_type or "").strip().lower() == INTERCEPT_ENVELOPE_CONTENT_TYPE:
        parsed_env = parse_intercept_envelope(raw_payload, expected_kind=item_kind)
    elif item_kind in {"ws_client_to_server", "ws_server_to_client"} and len(raw_payload) > MAX_WS_BLOB_BYTES:
        raise AppError(413, "PAYLOAD_TOO_LARGE", "WebSocket payload exceeds the 1 MB limit.")

    item_id = uuid.uuid4()
    sha_hex = hashlib.sha256(raw_payload).hexdigest()
    redact_salt = derive_project_redaction_salt(settings.audit_hmac_key, cred.project_id)
    queue_full_cap: int | None = None

    with engine.begin() as conn:
        acquire_project_access_lock(conn, cred.project_id)
        _ensure_not_stopped(conn, rclient, cred.project_id)
        _bind_cred_rls(conn, cred)
        proj_active = conn.execute(
            text("SELECT status FROM public.projects WHERE id = CAST(:pid AS pg_catalog.uuid)"),
            {"pid": str(cred.project_id)},
        ).scalar_one_or_none()
        if str(proj_active or "") != "active":
            raise AppError(409, "PROJECT_ARCHIVED", "Intercept is unavailable for inactive projects.")
        _check_optional_same_project_fk(conn, table="authorizations", row_id=authz_id, project_id=cred.project_id, label="authorization")

        ic_row = conn.execute(
            text(
                "SELECT queue_soft_cap, queue_hard_cap, hold_timeout_seconds "
                "FROM public.intercept_settings WHERE project_id = CAST(:pid AS pg_catalog.uuid)"
            ),
            {"pid": str(cred.project_id)},
        ).one_or_none()
        queue_cap = min(int(ic_row.queue_soft_cap) if ic_row else 100, int(ic_row.queue_hard_cap) if ic_row else 500)
        hold_timeout_s = int(ic_row.hold_timeout_seconds) if ic_row else 120

        held_count = int(
            conn.execute(
                text(
                    "SELECT count(*) FROM public.intercept_items "
                    "WHERE project_id = CAST(:pid AS pg_catalog.uuid) AND status = 'held'"
                ),
                {"pid": str(cred.project_id)},
            ).scalar_one()
        )
        if held_count >= queue_cap:
            queue_full_cap = queue_cap
            _audit_or_503(
                conn,
                AuditEventInput(
                    actor_user_id=cred.user_id,
                    service_id=PROXY_SERVICE_ID,
                    actor_role=cred.project_role or cred.platform_role,
                    session_id_hash=cred.session_token_hash or None,
                    project_id=cred.project_id,
                    action="intercept.queue_full_dropped",
                    target_resource_type="intercept_queue",
                    target_resource_id=str(cred.project_id),
                    outcome="denied",
                    reason_code="INTERCEPT_QUEUE_FULL",
                    metadata={"item_kind": item_kind, "queue_cap": queue_cap, "target_host": target_host.lower().rstrip(".")},
                ),
                hmac_salt=settings.audit_hmac_key,
            )
        else:
            custom_hdrs = tuple(
                str(h)
                for h in (
                    conn.execute(
                        text("SELECT custom_redacted_headers FROM public.projects WHERE id = CAST(:pid AS pg_catalog.uuid)"),
                        {"pid": str(cred.project_id)},
                    ).scalar_one_or_none()
                    or ()
                )
            )
            if parsed_env is not None:
                url_red, red_preview, preview_reason = redact_envelope_for_storage(
                    parsed_env,
                    fallback_url=raw_url,
                    salt=redact_salt,
                    custom_redacted_headers=custom_hdrs,
                )
            else:
                url_red = redact_http_exchange(
                    raw_url=raw_url,
                    headers=(),
                    raw_body=b"",
                    salt=redact_salt,
                    custom_redacted_headers=custom_hdrs,
                ).url_redacted
                body_red = redact_body(
                    raw_payload,
                    content_type=content_type,
                    content_encoding=content_encoding,
                    salt=redact_salt,
                    custom_redacted_headers=custom_hdrs,
                    max_bytes=MAX_INTERCEPT_PAYLOAD_BYTES,
                )
                red_preview = body_red.preview_redacted
                preview_reason = None if body_red.safe_to_index else (body_red.reason_code or body_red.parse_status)

            key_id, dek = get_or_create_project_dek(conn, settings.kek, cred.project_id)
            enc_payload = encrypt_field(
                dek,
                raw_payload,
                aad=intercept_payload_aad(project_id=cred.project_id, item_id=item_id, sha256_hex=sha_hex),
            )
            expires_at = current + timedelta(seconds=hold_timeout_s)

            conn.execute(
                text(
                    """
                    INSERT INTO public.intercept_items (
                        id, project_id, user_id, item_kind, status, method, target_host, target_port,
                        scheme, url_redacted, scope_hash_at_capture, authz_id, lab_override,
                        key_id, encrypted_payload, payload_sha256, payload_size_bytes,
                        redacted_preview, preview_unavailable_reason, created_at, expires_at
                    )
                    VALUES (
                        CAST(:id AS pg_catalog.uuid),
                        CAST(:pid AS pg_catalog.uuid),
                        CAST(:uid AS pg_catalog.uuid),
                        CAST(:kind AS pg_catalog.text),
                        'held',
                        CAST(:method AS pg_catalog.text),
                        CAST(:host AS pg_catalog.text),
                        :port,
                        CAST(:scheme AS pg_catalog.text),
                        CAST(:url_red AS pg_catalog.text),
                        CAST(:sh AS pg_catalog.bpchar),
                        CAST(:aid AS pg_catalog.uuid),
                        :lab_ov,
                        CAST(:kid AS pg_catalog.text),
                        CAST(:enc AS pg_catalog.bytea),
                        CAST(:sha AS pg_catalog.bpchar),
                        :psize,
                        CAST(:prev AS pg_catalog.text),
                        CAST(:reason AS pg_catalog.text),
                        CAST(:now AS pg_catalog.timestamptz),
                        CAST(:exp AS pg_catalog.timestamptz)
                    )
                    """
                ),
                {
                    "id": str(item_id),
                    "pid": str(cred.project_id),
                    "uid": str(cred.user_id),
                    "kind": item_kind,
                    "method": method.upper() if method else None,
                    "host": target_host.lower().rstrip("."),
                    "port": int(target_port),
                    "scheme": scheme.lower(),
                    "url_red": url_red[:4096],
                    "sh": scope_hash_at_capture.strip().lower(),
                    "aid": str(authz_id) if authz_id else None,
                    "lab_ov": bool(lab_override),
                    "kid": key_id,
                    "enc": enc_payload,
                    "sha": sha_hex,
                    "psize": len(raw_payload),
                    "prev": red_preview,
                    "reason": preview_reason,
                    "now": current,
                    "exp": expires_at,
                },
            )

    if queue_full_cap is not None:
        _publish_ws_nonfatal(
            rclient,
            {
                "type": "intercept_queue_full",
                "project_id": str(cred.project_id),
                "queue_cap": queue_full_cap,
            },
        )
        raise AppError(503, "INTERCEPT_QUEUE_FULL", "Intercept queue capacity reached; item dropped.", retryable=True)

    _publish_ws_nonfatal(
        rclient,
        {
            "type": "intercept_item_held",
            "project_id": str(cred.project_id),
            "item_id": str(item_id),
            "item_kind": item_kind,
            "expires_at": expires_at.isoformat(),
        },
    )
    return {
        "item_id": str(item_id),
        "project_id": str(cred.project_id),
        "status": "held",
        "expires_at": expires_at.isoformat(),
    }


def get_intercept_item_decision(
    engine: Engine,
    rclient: redis.Redis,
    settings: Settings,
    *,
    cred: VerifiedProxyCredential,
    item_id: uuid.UUID,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Poll intercept decision for cred.project_id (fail-closed drop on timeout, Stop-All, revoke, or scope change)."""
    current = _as_utc(now or utc_now())
    redis_g_stopped, redis_p_stopped = _check_redis_kill_switch(rclient, cred.project_id)
    policy_snap = load_project_scope_snapshot(engine, cred.project_id, now=current)
    notify_event: dict[str, Any] | None = None
    result: dict[str, Any] | None = None

    with engine.begin() as conn:
        _bind_cred_rls(conn, cred)
        db_g_stopped, db_p_stopped = _check_db_kill_switch(conn, cred.project_id)
        stopped = redis_g_stopped or redis_p_stopped or db_g_stopped or db_p_stopped
        proj_status = conn.execute(
            text("SELECT status FROM public.projects WHERE id = CAST(:pid AS pg_catalog.uuid)"),
            {"pid": str(cred.project_id)},
        ).scalar_one_or_none()

        row = conn.execute(
            text(
                """
                SELECT id, project_id, item_kind, scheme, target_host, target_port, url_redacted, status, expires_at,
                       was_modified, key_id, encrypted_payload, payload_sha256
                  FROM public.intercept_items
                 WHERE id = CAST(:iid AS pg_catalog.uuid)
                   AND project_id = CAST(:pid AS pg_catalog.uuid)
                   FOR UPDATE
                """
            ),
            {"iid": str(item_id), "pid": str(cred.project_id)},
        ).one_or_none()
        if row is None:
            raise AppError(404, "NOT_FOUND", "Intercept item not found.")

        status = str(row.status)
        if status == "held" and stopped:
            status = "kill_switch_dropped"
            conn.execute(
                text(
                    "UPDATE public.intercept_items "
                    "SET status = 'kill_switch_dropped', resolved_at = CAST(:now AS pg_catalog.timestamptz), "
                    "    body_purge_after = CAST(:bp AS pg_catalog.timestamptz), "
                    "    metadata_purge_after = CAST(:mp AS pg_catalog.timestamptz) "
                    "WHERE id = CAST(:iid AS pg_catalog.uuid)"
                ),
                {
                    "now": current,
                    "bp": current + timedelta(hours=INTERCEPT_DROPPED_BODY_HOURS),
                    "mp": current + timedelta(days=INTERCEPT_DROPPED_META_DAYS),
                    "iid": str(item_id),
                },
            )
            notify_event = {"type": "intercept_item_resolved", "project_id": str(cred.project_id), "item_id": str(item_id), "status": status, "decision": "drop"}
            result = {"item_id": str(item_id), "status": status, "decision": "drop", "was_modified": False}
        elif status == "held" and _as_utc(row.expires_at) <= current:
            status = "expired_dropped"
            conn.execute(
                text(
                    "UPDATE public.intercept_items "
                    "SET status = 'expired_dropped', resolved_at = CAST(:now AS pg_catalog.timestamptz), "
                    "    body_purge_after = CAST(:bp AS pg_catalog.timestamptz), "
                    "    metadata_purge_after = CAST(:mp AS pg_catalog.timestamptz) "
                    "WHERE id = CAST(:iid AS pg_catalog.uuid)"
                ),
                {
                    "now": current,
                    "bp": current + timedelta(hours=INTERCEPT_DROPPED_BODY_HOURS),
                    "mp": current + timedelta(days=INTERCEPT_DROPPED_META_DAYS),
                    "iid": str(item_id),
                },
            )
            notify_event = {"type": "intercept_item_resolved", "project_id": str(cred.project_id), "item_id": str(item_id), "status": status, "decision": "drop"}
            result = {"item_id": str(item_id), "status": status, "decision": "drop", "was_modified": False}
        elif status == "held":
            # Verify live project active, authorization active/unexpired, and target still in scope while held.
            still_valid = str(proj_status or "") == "active" and bool(policy_snap.get("exists"))
            if still_valid:
                try:
                    env_check: dict[str, Any] = {}
                    raw_u = str(row.url_redacted or "").split("?", 1)[0]
                    fallback_url = raw_u if raw_u.startswith(("http://", "https://", "ws://", "wss://")) else f"{row.scheme}://{row.target_host}:{row.target_port}/"
                    if row.encrypted_payload is not None and row.key_id is not None and row.payload_sha256 is not None:
                        dek = load_project_dek(conn, settings.kek, cred.project_id, str(row.key_id))
                        plain_chk = decrypt_field(
                            dek,
                            bytes(row.encrypted_payload),
                            aad=intercept_payload_aad(
                                project_id=cred.project_id,
                                item_id=item_id,
                                sha256_hex=str(row.payload_sha256).strip(),
                            ),
                        )
                        try:
                            env_check = parse_intercept_envelope(plain_chk, expected_kind=str(row.item_kind))
                        except AppError:
                            env_check = {}
                    if env_check and str(row.item_kind) == "http_request":
                        validate_intercept_forward_egress(
                            settings=settings,
                            project_id=cred.project_id,
                            item_kind=str(row.item_kind),
                            envelope=env_check,
                            fallback_scheme=str(row.scheme),
                            fallback_host=str(row.target_host),
                            fallback_port=int(row.target_port),
                            fallback_url=fallback_url,
                            policy_snap=policy_snap,
                            redis_stopped=redis_g_stopped or redis_p_stopped,
                            now=current,
                        )
                    else:
                        validate_intercept_forward_egress(
                            settings=settings,
                            project_id=cred.project_id,
                            item_kind="http_response",
                            envelope={},
                            fallback_scheme=str(row.scheme),
                            fallback_host=str(row.target_host),
                            fallback_port=int(row.target_port),
                            fallback_url=fallback_url,
                            policy_snap=policy_snap,
                            redis_stopped=redis_g_stopped or redis_p_stopped,
                            now=current,
                        )
                except (AppError, CryptoError):
                    still_valid = False
            if not still_valid:
                status = "dropped"
                conn.execute(
                    text(
                        "UPDATE public.intercept_items "
                        "SET status = 'dropped', resolved_at = CAST(:now AS pg_catalog.timestamptz), "
                        "    body_purge_after = CAST(:bp AS pg_catalog.timestamptz), "
                        "    metadata_purge_after = CAST(:mp AS pg_catalog.timestamptz) "
                        "WHERE id = CAST(:iid AS pg_catalog.uuid)"
                    ),
                    {
                        "now": current,
                        "bp": current + timedelta(hours=INTERCEPT_DROPPED_BODY_HOURS),
                        "mp": current + timedelta(days=INTERCEPT_DROPPED_META_DAYS),
                        "iid": str(item_id),
                    },
                )
                notify_event = {"type": "intercept_item_resolved", "project_id": str(cred.project_id), "item_id": str(item_id), "status": status, "decision": "drop"}
                result = {"item_id": str(item_id), "status": status, "decision": "drop", "was_modified": False}
            else:
                result = {"item_id": str(item_id), "status": "held", "decision": "hold", "was_modified": False}
        elif status != "forwarded":
            result = {"item_id": str(item_id), "status": status, "decision": "drop", "was_modified": bool(row.was_modified)}
        else:
            payload_b64: str | None = None
            if row.encrypted_payload is not None and row.key_id is not None and row.payload_sha256 is not None:
                dek = load_project_dek(conn, settings.kek, cred.project_id, str(row.key_id))
                try:
                    plain = decrypt_field(
                        dek,
                        bytes(row.encrypted_payload),
                        aad=intercept_payload_aad(
                            project_id=cred.project_id,
                            item_id=item_id,
                            sha256_hex=str(row.payload_sha256).strip(),
                        ),
                    )
                except CryptoError as exc:
                    raise AppError(503, "STORAGE_UNAVAILABLE", "Intercept payload integrity check failed.") from exc
                payload_b64 = base64.b64encode(plain).decode("ascii")
            result = {
                "item_id": str(item_id),
                "status": "forwarded",
                "decision": "forward",
                "was_modified": bool(row.was_modified),
                "payload_b64": payload_b64,
            }

    if notify_event is not None:
        _publish_ws_nonfatal(rclient, notify_event)
    assert result is not None
    return result


def submit_proxy_audit_event(
    engine: Engine,
    settings: Settings,
    *,
    cred: VerifiedProxyCredential,
    action: str,
    target_resource_type: str,
    target_resource_id: str | None,
    outcome: str,
    reason_code: str | None,
    target_host: str | None,
    lab_override: bool,
    metadata: dict[str, Any],
    actor_ip: str | None = None,
) -> dict[str, Any]:
    """Append a strictly allowlisted, redacted proxy audit event attributed to `cred`."""
    if action not in PROXY_ALLOWED_AUDIT_ACTIONS:
        raise AppError(403, "AUDIT_ACTION_FORBIDDEN", "Proxy is not permitted to submit that audit action.")

    with engine.begin() as conn:
        _bind_cred_rls(conn, cred)
        res = _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=cred.user_id,
                service_id=PROXY_SERVICE_ID,
                actor_role=cred.project_role or cred.platform_role,
                actor_ip=actor_ip,
                session_id_hash=cred.session_token_hash or None,
                project_id=cred.project_id,
                action=action,
                target_resource_type=target_resource_type,
                target_resource_id=target_resource_id,
                outcome=outcome,
                reason_code=reason_code,
                lab_override=bool(lab_override),
                metadata=metadata,
            ),
            hmac_salt=settings.audit_hmac_key,
            aggregator=_PROXY_AUDIT_AGGREGATOR,
            target_host=target_host,
        )
    if res is None:
        return {"recorded": True, "aggregated": True, "event_id": None, "seq_no": None}
    return {"recorded": True, "aggregated": False, "event_id": str(res.event_id), "seq_no": res.seq_no}


def record_abort_ack(
    engine: Engine,
    rclient: redis.Redis,
    settings: Settings,
    *,
    cred: VerifiedProxyCredential,
    trigger: str,
    aborted_http: int,
    aborted_ws: int,
    aborted_passthrough: int,
    aborted_intercept: int,
    elapsed_ms: int,
    actor_ip: str | None = None,
) -> dict[str, Any]:
    """Audit and broadcast a proxy abort acknowledgement derived strictly from `cred`."""
    if trigger not in PROXY_ALLOWED_ABORT_TRIGGERS:
        raise AppError(422, "VALIDATION_ERROR", "Unsupported abort trigger.")

    with engine.begin() as conn:
        _bind_cred_rls(conn, cred)
        res = _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=cred.user_id,
                service_id=PROXY_SERVICE_ID,
                actor_role=cred.project_role or cred.platform_role,
                actor_ip=actor_ip,
                session_id_hash=cred.session_token_hash or None,
                project_id=cred.project_id,
                action="stop_all.abort_acknowledged",
                target_resource_type="proxy",
                target_resource_id=str(cred.project_id),
                outcome="success",
                reason_code=trigger.upper(),
                metadata={
                    "trigger": trigger,
                    "aborted_http": int(aborted_http),
                    "aborted_ws": int(aborted_ws),
                    "aborted_passthrough": int(aborted_passthrough),
                    "aborted_intercept": int(aborted_intercept),
                    "elapsed_ms": int(elapsed_ms),
                    "credential_id": str(cred.credential_id),
                },
            ),
            hmac_salt=settings.audit_hmac_key,
        )

    _publish_ws_nonfatal(
        rclient,
        {
            "type": "proxy_abort_acknowledged",
            "project_id": str(cred.project_id),
            "trigger": trigger,
            "aborted_total": int(aborted_http) + int(aborted_ws) + int(aborted_passthrough) + int(aborted_intercept),
            "elapsed_ms": int(elapsed_ms),
        },
    )
    return {
        "acknowledged": True,
        "project_id": str(cred.project_id),
        "event_id": str(res.event_id),
        "seq_no": res.seq_no,
    }
