"""Searchable redacted proxy history, audited reveal, deletion, legal hold, and capacity rules (Phase 2 Task 9)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import redis
from sqlalchemy import Connection, Engine, text

from app.config import Settings
from app.db.rls import set_rls_context
from app.schemas.errors import AppError, ErrorDetail
from app.services.audit import AuditEventInput, AuditWriteError, append_audit_event
from app.services.projects import _load_project_and_role, acquire_project_access_lock
from app.services.redaction import derive_project_redaction_salt, scrub_string_patterns
from app.services.sessions import ActiveSession, WS_REVOCATION_CHANNEL, require_fresh_step_up, utc_now
from app.storage.evidence import load_project_dek
from app.storage.history import (
    cleanup_deleted_history_files,
    decrypt_inline_history_blob,
    decrypt_inline_ws_blob,
    read_encrypted_history_blob,
    read_encrypted_ws_blob,
)

SCOPE_EVENTS_CHANNEL = "scope:events"

DEFAULT_MAX_HISTORY_ITEMS = 500_000
DEFAULT_MAX_HISTORY_BYTES = 10 * 1024 * 1024 * 1024  # 10 GB encrypted
WARN_THRESHOLD_RATIO = 0.80
FIFO_THRESHOLD_RATIO = 0.95
HISTORY_RETENTION_DAYS = 90
REMASK_AFTER_SECONDS = 60
DEFAULT_PAGE_SIZE = 50
MAX_PAGE_SIZE = 200
MAX_NOTES_LEN = 16_384
MAX_TAGS = 20
MAX_TAG_LEN = 32
MAX_SEARCH_QUERY_LEN = 256
FIFO_BATCH_SIZE = 500
FIFO_MAX_BATCHES = 20

HISTORY_READ_ROLES = frozenset({"project_owner", "tester", "viewer"})
HISTORY_WRITE_ROLES = frozenset({"project_owner", "tester"})
BULK_DELETE_ROLES = frozenset({"project_owner"})

VALID_PROTOCOLS = frozenset({"http/1.1", "h2", "ws", "wss"})
VALID_SCHEMES = frozenset({"http", "https", "ws", "wss"})
VALID_REVEAL_PARTS = frozenset({"request", "response", "ws_message"})

_FORBIDDEN_TSQUERY_TOKENS_RE = re.compile(r"(?:[&|!]|<->|<[0-9]+>)")
_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,31}\Z")


@dataclass
class HistoryPostCommitEvents:
    ws_events: list[dict[str, Any]] = field(default_factory=list)
    scope_events: list[dict[str, Any]] = field(default_factory=list)
    blob_keys_to_clean: list[str] = field(default_factory=list)
    blocked_capacity: bool = False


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


def _publish_nonfatal(rclient: redis.Redis | None, channel: str, payload: dict[str, Any]) -> None:
    if rclient is None:
        return
    try:
        rclient.publish(channel, json.dumps(payload, separators=(",", ":")))
    except Exception:
        pass


def publish_history_post_commit(
    engine: Engine,
    rclient: redis.Redis | None,
    settings: Settings,
    *,
    project_id: uuid.UUID,
    events: HistoryPostCommitEvents,
) -> None:
    """Publish Redis events and unlink unreferenced blob files strictly AFTER DB commit."""
    if events.blob_keys_to_clean:
        cleanup_deleted_history_files(
            engine,
            settings.history_storage_dir,
            project_id=project_id,
            blob_keys=events.blob_keys_to_clean,
        )
    for ev in events.scope_events:
        _publish_nonfatal(rclient, SCOPE_EVENTS_CHANNEL, ev)
    for ev in events.ws_events:
        _publish_nonfatal(rclient, WS_REVOCATION_CHANNEL, ev)


def _check_history_read_access(
    conn: Connection, actor: ActiveSession, project_id: uuid.UUID
) -> tuple[Any, str | None]:
    if actor.platform_role == "auditor":
        raise AppError(403, "FORBIDDEN", "Auditors cannot access proxy history.")
    proj_row, proj_role = _load_project_and_role(conn, actor=actor, project_id=project_id)
    if actor.platform_role != "admin" and proj_role not in HISTORY_READ_ROLES:
        raise AppError(403, "FORBIDDEN", "Project history access requires project membership.")
    return proj_row, proj_role


def _check_history_write_access(
    conn: Connection,
    actor: ActiveSession,
    project_id: uuid.UUID,
    *,
    allow_archived: bool = False,
    check_legal_hold_first: bool = False,
) -> tuple[Any, str | None]:
    if actor.platform_role == "auditor":
        raise AppError(403, "FORBIDDEN", "Auditors cannot modify proxy history.")
    proj_row, proj_role = _load_project_and_role(conn, actor=actor, project_id=project_id)
    if actor.platform_role != "admin" and proj_role not in HISTORY_WRITE_ROLES:
        raise AppError(403, "FORBIDDEN", "Insufficient role for this history operation.")
    if check_legal_hold_first and bool(proj_row.legal_hold):
        raise AppError(
            423,
            "LEGAL_HOLD_ACTIVE",
            "Project is under legal hold; history deletion is blocked until the hold is lifted.",
        )
    if not allow_archived and str(proj_row.status) == "archived":
        raise AppError(409, "PROJECT_ARCHIVED", "Archived projects are read-only.")
    return proj_row, proj_role


def _ensure_usage_row(conn: Connection, project_id: uuid.UUID) -> None:
    conn.execute(
        text(
            "INSERT INTO public.project_storage_usage (project_id) "
            "VALUES (CAST(:pid AS pg_catalog.uuid)) "
            "ON CONFLICT (project_id) DO NOTHING"
        ),
        {"pid": str(project_id)},
    )


def _fetch_usage_row(conn: Connection, project_id: uuid.UUID, *, for_update: bool = False) -> Any:
    suffix = " FOR UPDATE" if for_update else ""
    return conn.execute(
        text(
            "SELECT history_item_count, history_encrypted_bytes, ws_message_count, ws_encrypted_bytes, "
            "max_history_items, max_history_bytes, warn_80_emitted_at, capacity_blocked, capacity_blocked_at "
            "FROM public.project_storage_usage "
            f"WHERE project_id = CAST(:pid AS pg_catalog.uuid){suffix}"
        ),
        {"pid": str(project_id)},
    ).one_or_none()


def _fifo_evict_unlocked(
    conn: Connection,
    *,
    project_id: uuid.UUID,
    target_items: int,
    target_bytes: int,
    current_items: int,
    current_h_bytes: int,
    current_ws_count: int,
    current_ws_bytes: int,
    now: datetime,
    actor_role: str,
    actor_user_id: uuid.UUID | None,
    service_id: str | None,
) -> tuple[int, int, int, int, int, int, int, list[str]]:
    """FIFO-delete oldest unpinned, non-Organizer rows until under target_items & target_bytes.

    Caller must hold FOR UPDATE on project_storage_usage and must have verified legal_hold=false.
    Returns (new_items, new_h_bytes, new_ws_count, new_ws_bytes, evicted_h, evicted_ws, freed_bytes, blob_keys).
    """
    evicted_h = 0
    evicted_ws = 0
    freed_h_bytes = 0
    freed_ws_bytes = 0
    blob_keys: list[str] = []

    items = current_items
    h_bytes = current_h_bytes
    ws_count = current_ws_count
    ws_bytes = current_ws_bytes

    for _ in range(FIFO_MAX_BATCHES):
        if items <= target_items and (h_bytes + ws_bytes) <= target_bytes:
            break
        candidates = conn.execute(
            text(
                """
                SELECT id, encrypted_bytes, request_blob_key, response_blob_key
                  FROM public.proxy_history
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                   AND NOT pinned
                   AND NOT organizer_linked
                 ORDER BY captured_at ASC, seq_no ASC
                 LIMIT :lim
                """
            ),
            {"pid": str(project_id), "lim": FIFO_BATCH_SIZE},
        ).all()
        if not candidates:
            break

        # Choose exact prefix needed to drop back under both target_items and target_bytes.
        cand_ids = [str(r.id) for r in candidates]
        ws_by_hid: dict[str, tuple[int, int]] = {}
        ws_rows = conn.execute(
            text(
                "SELECT history_id, count(*)::bigint AS cnt, COALESCE(sum(encrypted_bytes), 0)::bigint AS eb "
                "FROM public.proxy_ws_messages "
                "WHERE project_id = CAST(:pid AS pg_catalog.uuid) "
                "AND history_id = ANY(CAST(:hids AS pg_catalog.uuid[])) "
                "GROUP BY history_id"
            ),
            {"pid": str(project_id), "hids": cand_ids},
        ).all()
        for wr in ws_rows:
            ws_by_hid[str(wr.history_id)] = (int(wr.cnt), int(wr.eb))

        selected_ids: list[str] = []
        batch_h_bytes = 0
        batch_ws_cnt = 0
        batch_ws_bytes = 0
        for row in candidates:
            if items <= target_items and (h_bytes + ws_bytes) <= target_bytes:
                break
            rid = str(row.id)
            rb = int(row.encrypted_bytes or 0)
            wc, wb = ws_by_hid.get(rid, (0, 0))
            selected_ids.append(rid)
            items = max(0, items - 1)
            h_bytes = max(0, h_bytes - rb)
            ws_count = max(0, ws_count - wc)
            ws_bytes = max(0, ws_bytes - wb)
            batch_h_bytes += rb
            batch_ws_cnt += wc
            batch_ws_bytes += wb
            if row.request_blob_key:
                blob_keys.append(str(row.request_blob_key))
            if row.response_blob_key:
                blob_keys.append(str(row.response_blob_key))

        if not selected_ids:
            break

        ws_bk_rows = conn.execute(
            text(
                "SELECT blob_key FROM public.proxy_ws_messages "
                "WHERE project_id = CAST(:pid AS pg_catalog.uuid) "
                "AND history_id = ANY(CAST(:hids AS pg_catalog.uuid[])) "
                "AND blob_key IS NOT NULL"
            ),
            {"pid": str(project_id), "hids": selected_ids},
        ).all()
        for wbr in ws_bk_rows:
            blob_keys.append(str(wbr.blob_key))

        conn.execute(
            text(
                "DELETE FROM public.proxy_history "
                "WHERE project_id = CAST(:pid AS pg_catalog.uuid) "
                "AND id = ANY(CAST(:hids AS pg_catalog.uuid[]))"
            ),
            {"pid": str(project_id), "hids": selected_ids},
        )
        evicted_h += len(selected_ids)
        evicted_ws += batch_ws_cnt
        freed_h_bytes += batch_h_bytes
        freed_ws_bytes += batch_ws_bytes

    if evicted_h > 0:
        conn.execute(
            text(
                """
                UPDATE public.project_storage_usage
                   SET history_item_count = :hic,
                       history_encrypted_bytes = :heb,
                       ws_message_count = :wmc,
                       ws_encrypted_bytes = :web,
                       updated_at = CAST(:now AS pg_catalog.timestamptz)
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                """
            ),
            {
                "pid": str(project_id),
                "hic": items,
                "heb": h_bytes,
                "wmc": ws_count,
                "web": ws_bytes,
                "now": now,
            },
        )
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor_user_id,
                service_id=service_id,
                actor_role=actor_role,
                project_id=project_id,
                action="history.fifo_evicted",
                target_resource_type="project_history",
                target_resource_id=str(project_id),
                outcome="success",
                metadata={
                    "evicted_history_count": evicted_h,
                    "evicted_ws_count": evicted_ws,
                    "freed_encrypted_bytes": freed_h_bytes + freed_ws_bytes,
                },
            ),
        )

    return items, h_bytes, ws_count, ws_bytes, evicted_h, evicted_ws, freed_h_bytes + freed_ws_bytes, blob_keys


def _warn_80_if_needed(
    conn: Connection,
    *,
    project_id: uuid.UUID,
    items: int,
    total_bytes: int,
    max_items: int,
    max_bytes: int,
    warn_80_emitted_at: datetime | None,
    now: datetime,
    actor_role: str,
    actor_user_id: uuid.UUID | None,
    service_id: str | None,
    events: HistoryPostCommitEvents,
) -> None:
    items_ratio = items / max_items if max_items > 0 else 1.0
    bytes_ratio = total_bytes / max_bytes if max_bytes > 0 else 1.0
    if warn_80_emitted_at is None and (items_ratio >= WARN_THRESHOLD_RATIO or bytes_ratio >= WARN_THRESHOLD_RATIO):
        conn.execute(
            text(
                "UPDATE public.project_storage_usage "
                "SET warn_80_emitted_at = CAST(:now AS pg_catalog.timestamptz), "
                "    updated_at = CAST(:now AS pg_catalog.timestamptz) "
                "WHERE project_id = CAST(:pid AS pg_catalog.uuid)"
            ),
            {"pid": str(project_id), "now": now},
        )
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor_user_id,
                service_id=service_id,
                actor_role=actor_role,
                project_id=project_id,
                action="history.capacity_warning",
                target_resource_type="project_history",
                target_resource_id=str(project_id),
                outcome="success",
                metadata={
                    "history_item_count": items,
                    "max_history_items": max_items,
                    "total_encrypted_bytes": total_bytes,
                    "max_history_bytes": max_bytes,
                    "max_pct": round(max(items_ratio, bytes_ratio) * 100.0, 2),
                },
            ),
        )
        events.ws_events.append(
            {
                "type": "history.capacity_warning",
                "project_id": str(project_id),
                "history_item_count": items,
                "max_history_items": max_items,
                "total_encrypted_bytes": total_bytes,
                "max_history_bytes": max_bytes,
                "max_pct": round(max(items_ratio, bytes_ratio) * 100.0, 2),
            }
        )


def _clear_flags_if_recovered(
    conn: Connection,
    *,
    project_id: uuid.UUID,
    items: int,
    total_bytes: int,
    max_items: int,
    max_bytes: int,
    was_blocked: bool,
    warn_80_emitted_at: datetime | None,
    now: datetime,
    actor_role: str,
    actor_user_id: uuid.UUID | None,
    service_id: str | None,
    events: HistoryPostCommitEvents,
) -> bool:
    """Clear capacity_blocked if < 100% and warn_80_emitted_at if < 80%. Returns new blocked state."""
    still_blocked = was_blocked
    if was_blocked and items < max_items and total_bytes < max_bytes:
        conn.execute(
            text(
                "UPDATE public.project_storage_usage "
                "SET capacity_blocked = false, capacity_blocked_at = NULL, "
                "    updated_at = CAST(:now AS pg_catalog.timestamptz) "
                "WHERE project_id = CAST(:pid AS pg_catalog.uuid)"
            ),
            {"pid": str(project_id), "now": now},
        )
        still_blocked = False
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor_user_id,
                service_id=service_id,
                actor_role=actor_role,
                project_id=project_id,
                action="history.capacity_resumed",
                target_resource_type="project_history",
                target_resource_id=str(project_id),
                outcome="success",
                metadata={
                    "history_item_count": items,
                    "max_history_items": max_items,
                    "total_encrypted_bytes": total_bytes,
                    "max_history_bytes": max_bytes,
                },
            ),
        )
        events.scope_events.append(
            {"type": "history_capacity_updated", "project_id": str(project_id), "blocked": False}
        )
        events.ws_events.append(
            {"type": "history.capacity_resumed", "project_id": str(project_id)}
        )

    if warn_80_emitted_at is not None:
        items_ratio = items / max_items if max_items > 0 else 1.0
        bytes_ratio = total_bytes / max_bytes if max_bytes > 0 else 1.0
        if items_ratio < WARN_THRESHOLD_RATIO and bytes_ratio < WARN_THRESHOLD_RATIO:
            conn.execute(
                text(
                    "UPDATE public.project_storage_usage "
                    "SET warn_80_emitted_at = NULL, updated_at = CAST(:now AS pg_catalog.timestamptz) "
                    "WHERE project_id = CAST(:pid AS pg_catalog.uuid)"
                ),
                {"pid": str(project_id), "now": now},
            )
    return still_blocked


def check_and_enforce_capacity_before_write(
    conn: Connection,
    *,
    project_id: uuid.UUID,
    incoming_items: int,
    incoming_bytes: int,
    legal_hold: bool,
    now: datetime,
    actor_role: str,
    actor_user_id: uuid.UUID | None = None,
    service_id: str | None = None,
) -> HistoryPostCommitEvents:
    """Enforce 80% warn, 95% FIFO (paused on legal_hold), and 100% fail-closed block.

    Zero extra writes/locks on the hot path (< 80% and not currently blocked).
    When 100% cannot be relieved, marks capacity_blocked=true, emits non-suppressible
    `history.capture_stopped_capacity`, and sets `events.blocked_capacity=True` so caller
    commits the transaction BEFORE returning 503 HISTORY_CAPACITY_FULL.
    """
    events = HistoryPostCommitEvents()
    usage = _fetch_usage_row(conn, project_id, for_update=False)
    if usage is None:
        # Fresh project with zero rows; check only against defaults.
        if incoming_items > DEFAULT_MAX_HISTORY_ITEMS or incoming_bytes > DEFAULT_MAX_HISTORY_BYTES:
            _ensure_usage_row(conn, project_id)
            usage = _fetch_usage_row(conn, project_id, for_update=True)
        elif (
            incoming_items < DEFAULT_MAX_HISTORY_ITEMS * WARN_THRESHOLD_RATIO
            and incoming_bytes < DEFAULT_MAX_HISTORY_BYTES * WARN_THRESHOLD_RATIO
        ):
            return events
        else:
            _ensure_usage_row(conn, project_id)
            usage = _fetch_usage_row(conn, project_id, for_update=True)

    cur_items = int(usage.history_item_count)
    cur_h_bytes = int(usage.history_encrypted_bytes)
    cur_ws_count = int(usage.ws_message_count)
    cur_ws_bytes = int(usage.ws_encrypted_bytes)
    cur_total_bytes = cur_h_bytes + cur_ws_bytes
    max_items = int(usage.max_history_items)
    max_bytes = int(usage.max_history_bytes)
    was_blocked = bool(usage.capacity_blocked)
    warn_at = usage.warn_80_emitted_at

    proj_items = cur_items + max(0, incoming_items)
    proj_bytes = cur_total_bytes + max(0, incoming_bytes)
    near_threshold = (
        was_blocked
        or proj_items >= max_items * WARN_THRESHOLD_RATIO
        or proj_bytes >= max_bytes * WARN_THRESHOLD_RATIO
    )
    if not near_threshold:
        return events

    # Re-read under FOR UPDATE so parallel writers cannot bypass FIFO or 100% block.
    usage = _fetch_usage_row(conn, project_id, for_update=True)
    if usage is None:
        return events
    cur_items = int(usage.history_item_count)
    cur_h_bytes = int(usage.history_encrypted_bytes)
    cur_ws_count = int(usage.ws_message_count)
    cur_ws_bytes = int(usage.ws_encrypted_bytes)
    cur_total_bytes = cur_h_bytes + cur_ws_bytes
    max_items = int(usage.max_history_items)
    max_bytes = int(usage.max_history_bytes)
    was_blocked = bool(usage.capacity_blocked)
    warn_at = usage.warn_80_emitted_at

    proj_items = cur_items + max(0, incoming_items)
    proj_bytes = cur_total_bytes + max(0, incoming_bytes)

    # 95% FIFO auto-deletion (paused under legal_hold; never touches pinned or organizer_linked).
    fifo_triggered = (
        (proj_items >= max_items * FIFO_THRESHOLD_RATIO)
        or (proj_bytes >= max_bytes * FIFO_THRESHOLD_RATIO)
        or proj_items > max_items
        or proj_bytes > max_bytes
        or was_blocked
    )
    evicted_any = False
    if fifo_triggered and not legal_hold:
        item_floor = max(0, math.ceil(max_items * FIFO_THRESHOLD_RATIO) - 1 - max(0, incoming_items))
        byte_floor = max(0, math.ceil(max_bytes * FIFO_THRESHOLD_RATIO) - 1 - max(0, incoming_bytes))
        cur_items, cur_h_bytes, cur_ws_count, cur_ws_bytes, eh_cnt, _ew, _fb, evicted_keys = _fifo_evict_unlocked(
            conn,
            project_id=project_id,
            target_items=item_floor,
            target_bytes=byte_floor,
            current_items=cur_items,
            current_h_bytes=cur_h_bytes,
            current_ws_count=cur_ws_count,
            current_ws_bytes=cur_ws_bytes,
            now=now,
            actor_role=actor_role,
            actor_user_id=actor_user_id,
            service_id=service_id,
        )
        evicted_any = eh_cnt > 0
        events.blob_keys_to_clean.extend(evicted_keys)
        cur_total_bytes = cur_h_bytes + cur_ws_bytes
        proj_items = cur_items + max(0, incoming_items)
        proj_bytes = cur_total_bytes + max(0, incoming_bytes)

    # Only unblock automatically when FIFO actually evicted rows (never silently clear a manual block).
    if (
        was_blocked
        and evicted_any
        and proj_items <= max_items
        and proj_bytes <= max_bytes
        and cur_items < max_items
        and cur_total_bytes < max_bytes
    ):
        was_blocked = _clear_flags_if_recovered(
            conn,
            project_id=project_id,
            items=cur_items,
            total_bytes=cur_total_bytes,
            max_items=max_items,
            max_bytes=max_bytes,
            was_blocked=was_blocked,
            warn_80_emitted_at=warn_at,
            now=now,
            actor_role=actor_role,
            actor_user_id=actor_user_id,
            service_id=service_id,
            events=events,
        )

    # Emit 80% warning once if crossed.
    _warn_80_if_needed(
        conn,
        project_id=project_id,
        items=proj_items,
        total_bytes=proj_bytes,
        max_items=max_items,
        max_bytes=max_bytes,
        warn_80_emitted_at=warn_at,
        now=now,
        actor_role=actor_role,
        actor_user_id=actor_user_id,
        service_id=service_id,
        events=events,
    )

    # 100% hard block if projected usage still exceeds cap (or already blocked with nothing evicted).
    over_items = (incoming_items > 0 and proj_items > max_items) or (incoming_items == 0 and cur_items >= max_items)
    over_bytes = (incoming_bytes > 0 and proj_bytes > max_bytes) or (incoming_bytes == 0 and cur_total_bytes >= max_bytes)
    if over_items or over_bytes or was_blocked:
        if not was_blocked:
            conn.execute(
                text(
                    "UPDATE public.project_storage_usage "
                    "SET capacity_blocked = true, "
                    "    capacity_blocked_at = COALESCE(capacity_blocked_at, CAST(:now AS pg_catalog.timestamptz)), "
                    "    updated_at = CAST(:now AS pg_catalog.timestamptz) "
                    "WHERE project_id = CAST(:pid AS pg_catalog.uuid)"
                ),
                {"pid": str(project_id), "now": now},
            )
            _audit_or_503(
                conn,
                AuditEventInput(
                    actor_user_id=actor_user_id,
                    service_id=service_id,
                    actor_role=actor_role,
                    project_id=project_id,
                    action="history.capture_stopped_capacity",
                    target_resource_type="project_history",
                    target_resource_id=str(project_id),
                    outcome="denied",
                    reason_code="HISTORY_CAPACITY_FULL",
                    metadata={
                        "history_item_count": cur_items,
                        "max_history_items": max_items,
                        "total_encrypted_bytes": cur_total_bytes,
                        "max_history_bytes": max_bytes,
                        "legal_hold": legal_hold,
                    },
                ),
            )
            events.scope_events.append(
                {"type": "history_capacity_updated", "project_id": str(project_id), "blocked": True}
            )
            events.ws_events.append(
                {
                    "type": "history.capacity_blocked",
                    "project_id": str(project_id),
                    "reason_code": "HISTORY_CAPACITY_FULL",
                    "history_item_count": cur_items,
                    "max_history_items": max_items,
                    "total_encrypted_bytes": cur_total_bytes,
                    "max_history_bytes": max_bytes,
                }
            )
        events.blocked_capacity = True
    return events


def evaluate_capacity_post_write(
    conn: Connection,
    *,
    project_id: uuid.UUID,
    legal_hold: bool,
    now: datetime,
    actor_role: str,
    actor_user_id: uuid.UUID | None = None,
    service_id: str | None = None,
) -> HistoryPostCommitEvents:
    """Post-commit-adjacent check for completion/WS batches that grew encrypted_bytes."""
    events = HistoryPostCommitEvents()
    usage = _fetch_usage_row(conn, project_id, for_update=False)
    if usage is None:
        return events
    cur_items = int(usage.history_item_count)
    total_bytes = int(usage.history_encrypted_bytes) + int(usage.ws_encrypted_bytes)
    max_items = int(usage.max_history_items)
    max_bytes = int(usage.max_history_bytes)
    if (
        not bool(usage.capacity_blocked)
        and cur_items < max_items * WARN_THRESHOLD_RATIO
        and total_bytes < max_bytes * WARN_THRESHOLD_RATIO
    ):
        return events

    usage = _fetch_usage_row(conn, project_id, for_update=True)
    if usage is None:
        return events
    cur_items = int(usage.history_item_count)
    cur_h_bytes = int(usage.history_encrypted_bytes)
    cur_ws_count = int(usage.ws_message_count)
    cur_ws_bytes = int(usage.ws_encrypted_bytes)
    total_bytes = cur_h_bytes + cur_ws_bytes
    max_items = int(usage.max_history_items)
    max_bytes = int(usage.max_history_bytes)
    warn_at = usage.warn_80_emitted_at

    if (cur_items >= max_items * FIFO_THRESHOLD_RATIO or total_bytes >= max_bytes * FIFO_THRESHOLD_RATIO) and not legal_hold:
        item_floor = max(0, math.ceil(max_items * FIFO_THRESHOLD_RATIO) - 1)
        byte_floor = max(0, math.ceil(max_bytes * FIFO_THRESHOLD_RATIO) - 1)
        cur_items, cur_h_bytes, cur_ws_count, cur_ws_bytes, _eh, _ew, _fb, evicted_keys = _fifo_evict_unlocked(
            conn,
            project_id=project_id,
            target_items=item_floor,
            target_bytes=byte_floor,
            current_items=cur_items,
            current_h_bytes=cur_h_bytes,
            current_ws_count=cur_ws_count,
            current_ws_bytes=cur_ws_bytes,
            now=now,
            actor_role=actor_role,
            actor_user_id=actor_user_id,
            service_id=service_id,
        )
        events.blob_keys_to_clean.extend(evicted_keys)
        total_bytes = cur_h_bytes + cur_ws_bytes

    _warn_80_if_needed(
        conn,
        project_id=project_id,
        items=cur_items,
        total_bytes=total_bytes,
        max_items=max_items,
        max_bytes=max_bytes,
        warn_80_emitted_at=warn_at,
        now=now,
        actor_role=actor_role,
        actor_user_id=actor_user_id,
        service_id=service_id,
        events=events,
    )
    if (cur_items >= max_items or total_bytes >= max_bytes) and not bool(usage.capacity_blocked):
        conn.execute(
            text(
                "UPDATE public.project_storage_usage "
                "SET capacity_blocked = true, "
                "    capacity_blocked_at = COALESCE(capacity_blocked_at, CAST(:now AS pg_catalog.timestamptz)), "
                "    updated_at = CAST(:now AS pg_catalog.timestamptz) "
                "WHERE project_id = CAST(:pid AS pg_catalog.uuid)"
            ),
            {"pid": str(project_id), "now": now},
        )
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor_user_id,
                service_id=service_id,
                actor_role=actor_role,
                project_id=project_id,
                action="history.capture_stopped_capacity",
                target_resource_type="project_history",
                target_resource_id=str(project_id),
                outcome="denied",
                reason_code="HISTORY_CAPACITY_FULL",
                metadata={
                    "history_item_count": cur_items,
                    "max_history_items": max_items,
                    "total_encrypted_bytes": total_bytes,
                    "max_history_bytes": max_bytes,
                    "legal_hold": legal_hold,
                },
            ),
        )
        events.scope_events.append(
            {"type": "history_capacity_updated", "project_id": str(project_id), "blocked": True}
        )
        events.ws_events.append(
            {
                "type": "history.capacity_blocked",
                "project_id": str(project_id),
                "reason_code": "HISTORY_CAPACITY_FULL",
                "history_item_count": cur_items,
                "max_history_items": max_items,
                "total_encrypted_bytes": total_bytes,
                "max_history_bytes": max_bytes,
            }
        )
    return events


def get_storage_status(engine: Engine, *, actor: ActiveSession, project_id: uuid.UUID) -> dict[str, Any]:
    with engine.begin() as conn:
        proj_row, _role = _check_history_read_access(conn, actor, project_id)
        usage = _fetch_usage_row(conn, project_id, for_update=False)
        if usage is None:
            hic, heb, wmc, web = 0, 0, 0, 0
            max_items, max_bytes = DEFAULT_MAX_HISTORY_ITEMS, DEFAULT_MAX_HISTORY_BYTES
            warn_at, blocked, blocked_at = None, False, None
        else:
            hic = int(usage.history_item_count)
            heb = int(usage.history_encrypted_bytes)
            wmc = int(usage.ws_message_count)
            web = int(usage.ws_encrypted_bytes)
            max_items = int(usage.max_history_items)
            max_bytes = int(usage.max_history_bytes)
            warn_at = usage.warn_80_emitted_at
            blocked = bool(usage.capacity_blocked)
            blocked_at = usage.capacity_blocked_at
        total_bytes = heb + web
        items_pct = round((hic / max_items) * 100.0, 2) if max_items > 0 else 100.0
        bytes_pct = round((total_bytes / max_bytes) * 100.0, 2) if max_bytes > 0 else 100.0
        return {
            "project_id": str(project_id),
            "history_item_count": hic,
            "history_encrypted_bytes": heb,
            "ws_message_count": wmc,
            "ws_encrypted_bytes": web,
            "total_encrypted_bytes": total_bytes,
            "max_history_items": max_items,
            "max_history_bytes": max_bytes,
            "items_pct": items_pct,
            "bytes_pct": bytes_pct,
            "max_pct": max(items_pct, bytes_pct),
            "warn_80_emitted_at": warn_at.isoformat() if warn_at else None,
            "capacity_blocked": blocked,
            "capacity_blocked_at": blocked_at.isoformat() if blocked_at else None,
            "legal_hold": bool(proj_row.legal_hold),
            "retention_days": HISTORY_RETENTION_DAYS,
        }


def _validate_search_query(raw_q: str | None) -> str | None:
    if raw_q is None:
        return None
    q = raw_q.strip()
    if not q:
        return None
    if len(q) > MAX_SEARCH_QUERY_LEN:
        raise AppError(400, "INVALID_SEARCH_QUERY", f"Search query exceeds {MAX_SEARCH_QUERY_LEN} characters.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in q):
        raise AppError(400, "INVALID_SEARCH_QUERY", "Search query contains invalid control characters.")
    if _FORBIDDEN_TSQUERY_TOKENS_RE.search(q):
        raise AppError(400, "INVALID_SEARCH_QUERY", "Invalid search operator syntax; use spaces, quotes, 'or', or '-term'.")
    if q.count('"') % 2 != 0:
        raise AppError(400, "INVALID_SEARCH_QUERY", "Unbalanced quotation marks in search query.")
    # Reject raw parentheses so malformed boolean grouping returns 400 explicitly.
    if "(" in q or ")" in q:
        raise AppError(400, "INVALID_SEARCH_QUERY", "Parentheses are not supported in search syntax.")
    tokens = q.split()
    if not tokens:
        return None
    if tokens[0].lower() == "or" or tokens[-1].lower() == "or":
        raise AppError(400, "INVALID_SEARCH_QUERY", "Search query cannot begin or end with 'or'.")
    for i, tok in enumerate(tokens):
        if tok == "-" or tok == '""':
            raise AppError(400, "INVALID_SEARCH_QUERY", "Empty term in search query.")
        if i > 0 and tok.lower() == "or" and tokens[i - 1].lower() == "or":
            raise AppError(400, "INVALID_SEARCH_QUERY", "Consecutive 'or' operators are not allowed.")
    return q


def _encode_cursor(captured_at: datetime, seq_no: int) -> str:
    raw = json.dumps({"t": _as_utc(captured_at).isoformat(), "s": int(seq_no)}, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_cursor(cursor: str | None) -> tuple[datetime, int] | None:
    if cursor is None or not cursor.strip():
        return None
    padded = cursor.strip()
    padded += "=" * ((4 - len(padded) % 4) % 4)
    try:
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if not isinstance(data, dict) or set(data.keys()) != {"t", "s"}:
            raise ValueError("bad cursor keys")
        dt = datetime.fromisoformat(str(data["t"]).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            raise ValueError("naive cursor ts")
        seq = int(data["s"])
        if seq < 1:
            raise ValueError("non-positive seq")
        return dt.astimezone(timezone.utc), seq
    except (ValueError, TypeError, binascii.Error, json.JSONDecodeError) as exc:
        raise AppError(400, "INVALID_CURSOR", "Pagination cursor is invalid.") from exc


def _validate_time_bounds(since: datetime | None, until: datetime | None) -> tuple[datetime | None, datetime | None]:
    if since is not None and until is not None:
        if (since.tzinfo is None) != (until.tzinfo is None):
            raise AppError(422, "VALIDATION_ERROR", "since and until must both include or both omit timezone offsets.")
        if since > until:
            raise AppError(422, "VALIDATION_ERROR", "since must be earlier than or equal to until.")
    s_utc = _as_utc(since) if since is not None else None
    u_utc = _as_utc(until) if until is not None else None
    return s_utc, u_utc


def _validate_tags(tags: list[str] | None) -> list[str]:
    if not tags:
        return []
    if len(tags) > MAX_TAGS:
        raise AppError(422, "VALIDATION_ERROR", f"At most {MAX_TAGS} tags are allowed.")
    out: list[str] = []
    seen: set[str] = set()
    for raw in tags:
        t = raw.strip()
        if len(t) < 1 or len(t) > MAX_TAG_LEN or not _TAG_RE.fullmatch(t):
            raise AppError(
                422,
                "VALIDATION_ERROR",
                "Tags must be 1-32 characters (alphanumeric, '.', '_', ':', '-').",
            )
        tl = t.lower()
        if tl not in seen:
            seen.add(tl)
            out.append(tl)
    return out


def _build_filter_sql(
    *,
    project_id: uuid.UUID,
    q: str | None = None,
    method: str | None = None,
    host: str | None = None,
    scheme: str | None = None,
    protocol: str | None = None,
    status_code: int | None = None,
    status_min: int | None = None,
    status_max: int | None = None,
    mime_type: str | None = None,
    has_ws: bool | None = None,
    pinned: bool | None = None,
    lab_override: bool | None = None,
    tags: list[str] | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    exclude_protected: bool = False,
) -> tuple[list[str], dict[str, Any]]:
    clauses: list[str] = ["project_id = CAST(:pid AS pg_catalog.uuid)"]
    params: dict[str, Any] = {"pid": str(project_id)}

    clean_q = _validate_search_query(q)
    if clean_q is not None:
        clauses.append("search_tsv @@ pg_catalog.websearch_to_tsquery('simple'::pg_catalog.regconfig, CAST(:q AS pg_catalog.text))")
        params["q"] = clean_q
    if method is not None and method.strip():
        clauses.append("method = CAST(:method AS pg_catalog.text)")
        params["method"] = method.strip().upper()[:32]
    if host is not None and host.strip():
        clauses.append("host = CAST(:host AS pg_catalog.text)")
        params["host"] = host.strip().lower().rstrip(".")[:253]
    if scheme is not None and scheme.strip():
        sc = scheme.strip().lower()
        if sc not in VALID_SCHEMES:
            raise AppError(422, "VALIDATION_ERROR", "Unsupported scheme filter.")
        clauses.append("scheme = CAST(:scheme AS pg_catalog.text)")
        params["scheme"] = sc
    if protocol is not None and protocol.strip():
        pr = protocol.strip().lower()
        if pr not in VALID_PROTOCOLS:
            raise AppError(422, "VALIDATION_ERROR", "Unsupported protocol filter.")
        clauses.append("protocol = CAST(:protocol AS pg_catalog.text)")
        params["protocol"] = pr
    if status_code is not None:
        if status_code < 100 or status_code > 599:
            raise AppError(422, "VALIDATION_ERROR", "status_code must be between 100 and 599.")
        clauses.append("status_code = :status_code")
        params["status_code"] = status_code
    if status_min is not None:
        if status_min < 100 or status_min > 599:
            raise AppError(422, "VALIDATION_ERROR", "status_min must be between 100 and 599.")
        clauses.append("status_code >= :status_min")
        params["status_min"] = status_min
    if status_max is not None:
        if status_max < 100 or status_max > 599:
            raise AppError(422, "VALIDATION_ERROR", "status_max must be between 100 and 599.")
        clauses.append("status_code <= :status_max")
        params["status_max"] = status_max
    if status_min is not None and status_max is not None and status_min > status_max:
        raise AppError(422, "VALIDATION_ERROR", "status_min must be <= status_max.")
    if mime_type is not None and mime_type.strip():
        clauses.append("lower(coalesce(mime_type, '')) LIKE CAST(:mime_pat AS pg_catalog.text)")
        escaped = mime_type.strip().lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        params["mime_pat"] = f"{escaped}%"
    if has_ws is not None:
        clauses.append("has_ws = :has_ws")
        params["has_ws"] = bool(has_ws)
    if pinned is not None:
        clauses.append("pinned = :pinned")
        params["pinned"] = bool(pinned)
    if lab_override is not None:
        clauses.append("lab_override = :lab_override")
        params["lab_override"] = bool(lab_override)
    clean_tags = _validate_tags(tags)
    if clean_tags:
        clauses.append("tags @> CAST(:tags AS pg_catalog.text[])")
        params["tags"] = clean_tags
    s_utc, u_utc = _validate_time_bounds(since, until)
    if s_utc is not None:
        clauses.append("captured_at >= CAST(:since AS pg_catalog.timestamptz)")
        params["since"] = s_utc
    if u_utc is not None:
        clauses.append("captured_at <= CAST(:until AS pg_catalog.timestamptz)")
        params["until"] = u_utc
    if exclude_protected:
        clauses.append("NOT pinned AND NOT organizer_linked")
    return clauses, params


def _format_history_row(row: Any, *, include_previews: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {
        "history_id": str(row.id),
        "seq_no": int(row.seq_no),
        "project_id": str(row.project_id),
        "user_id": str(row.user_id),
        "protocol": str(row.protocol),
        "method": str(row.method),
        "scheme": str(row.scheme),
        "host": str(row.host),
        "port": int(row.port),
        "path_redacted": str(row.path_redacted),
        "url_redacted": str(row.url_redacted),
        "status_code": int(row.status_code) if row.status_code is not None else None,
        "mime_type": str(row.mime_type) if row.mime_type is not None else None,
        "duration_ms": int(row.duration_ms),
        "request_bytes": int(row.request_bytes),
        "response_bytes": int(row.response_bytes),
        "encrypted_bytes": int(row.encrypted_bytes),
        "tls_version": str(row.tls_version) if row.tls_version is not None else None,
        "request_truncated": bool(row.request_truncated),
        "response_truncated": bool(row.response_truncated),
        "is_binary": bool(row.is_binary),
        "has_ws": bool(row.has_ws),
        "body_parse_status": str(row.body_parse_status),
        "scope_rule_id": str(row.scope_rule_id) if row.scope_rule_id is not None else None,
        "authz_id": str(row.authz_id) if row.authz_id is not None else None,
        "lab_override": bool(row.lab_override),
        "pinned": bool(row.pinned),
        "organizer_linked": bool(row.organizer_linked),
        "notes_redacted": str(row.notes_redacted),
        "tags": [str(t) for t in (row.tags or ())],
        "captured_at": row.captured_at.isoformat(),
        "expires_at": row.expires_at.isoformat() if row.expires_at is not None else None,
    }
    if include_previews:
        out["request_preview_redacted"] = row.request_preview_redacted
        out["response_preview_redacted"] = row.response_preview_redacted
        out["has_request_body"] = bool(row.has_req_body)
        out["has_response_body"] = bool(row.has_resp_body)
    return out


def search_history(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    q: str | None = None,
    method: str | None = None,
    host: str | None = None,
    scheme: str | None = None,
    protocol: str | None = None,
    status_code: int | None = None,
    status_min: int | None = None,
    status_max: int | None = None,
    mime_type: str | None = None,
    has_ws: bool | None = None,
    pinned: bool | None = None,
    lab_override: bool | None = None,
    tags: list[str] | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    cursor: str | None = None,
    limit: int = DEFAULT_PAGE_SIZE,
) -> dict[str, Any]:
    if limit < 1 or limit > MAX_PAGE_SIZE:
        raise AppError(422, "VALIDATION_ERROR", f"limit must be between 1 and {MAX_PAGE_SIZE}.")
    decoded_cursor = _decode_cursor(cursor)
    clauses, params = _build_filter_sql(
        project_id=project_id,
        q=q,
        method=method,
        host=host,
        scheme=scheme,
        protocol=protocol,
        status_code=status_code,
        status_min=status_min,
        status_max=status_max,
        mime_type=mime_type,
        has_ws=has_ws,
        pinned=pinned,
        lab_override=lab_override,
        tags=tags,
        since=since,
        until=until,
    )
    if decoded_cursor is not None:
        clauses.append("(captured_at, seq_no) < (CAST(:c_ts AS pg_catalog.timestamptz), :c_seq)")
        params["c_ts"] = decoded_cursor[0]
        params["c_seq"] = decoded_cursor[1]
    params["lim"] = limit + 1

    where_sql = " AND ".join(clauses)
    with engine.begin() as conn:
        _check_history_read_access(conn, actor, project_id)
        rows = conn.execute(
            text(
                f"""
                SELECT id, seq_no, project_id, user_id, protocol, method, scheme, host, port,
                       path_redacted, url_redacted, status_code, mime_type, duration_ms,
                       request_bytes, response_bytes, encrypted_bytes, tls_version,
                       request_truncated, response_truncated, is_binary, has_ws,
                       body_parse_status, scope_rule_id, authz_id, lab_override,
                       pinned, organizer_linked, notes_redacted, tags,
                       request_preview_redacted, response_preview_redacted,
                       (request_blob_key IS NOT NULL) AS has_req_body,
                       (response_blob_key IS NOT NULL) AS has_resp_body,
                       captured_at, expires_at
                  FROM public.proxy_history
                 WHERE {where_sql}
                 ORDER BY captured_at DESC, seq_no DESC
                 LIMIT :lim
                """
            ),
            params,
        ).all()

    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = _encode_cursor(page[-1].captured_at, int(page[-1].seq_no)) if has_more and page else None
    return {
        "items": [_format_history_row(r, include_previews=True) for r in page],
        "next_cursor": next_cursor,
        "has_more": has_more,
    }


def get_history_item(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    history_id: uuid.UUID,
) -> dict[str, Any]:
    with engine.begin() as conn:
        _check_history_read_access(conn, actor, project_id)
        row = conn.execute(
            text(
                """
                SELECT id, seq_no, project_id, user_id, protocol, method, scheme, host, port,
                       path_redacted, url_redacted, status_code, mime_type, duration_ms,
                       request_bytes, response_bytes, encrypted_bytes, tls_version,
                       request_truncated, response_truncated, is_binary, has_ws,
                       body_parse_status, scope_rule_id, authz_id, lab_override,
                       pinned, organizer_linked, notes_redacted, tags,
                       request_preview_redacted, response_preview_redacted,
                       (request_blob_key IS NOT NULL) AS has_req_body,
                       (response_blob_key IS NOT NULL) AS has_resp_body,
                       captured_at, expires_at
                  FROM public.proxy_history
                 WHERE id = CAST(:hid AS pg_catalog.uuid)
                   AND project_id = CAST(:pid AS pg_catalog.uuid)
                """
            ),
            {"hid": str(history_id), "pid": str(project_id)},
        ).one_or_none()
        if row is None:
            raise AppError(404, "NOT_FOUND", "History record not found.")

        ws_rows = conn.execute(
            text(
                """
                SELECT id, seq_no, direction, opcode, payload_bytes, encrypted_bytes,
                       body_parse_status, preview_redacted, (blob_key IS NOT NULL) AS has_payload, sent_at
                  FROM public.proxy_ws_messages
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                   AND history_id = CAST(:hid AS pg_catalog.uuid)
                 ORDER BY seq_no ASC
                 LIMIT 500
                """
            ),
            {"pid": str(project_id), "hid": str(history_id)},
        ).all()

    data = _format_history_row(row, include_previews=True)
    data["ws_messages"] = [
        {
            "message_id": str(wr.id),
            "seq_no": int(wr.seq_no),
            "direction": str(wr.direction),
            "opcode": str(wr.opcode),
            "payload_bytes": int(wr.payload_bytes),
            "encrypted_bytes": int(wr.encrypted_bytes),
            "body_parse_status": str(wr.body_parse_status),
            "preview_redacted": wr.preview_redacted,
            "has_payload": bool(wr.has_payload),
            "sent_at": wr.sent_at.isoformat(),
        }
        for wr in ws_rows
    ]
    return data


def update_history_item(
    engine: Engine,
    settings: Settings,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    history_id: uuid.UUID,
    pinned: bool | None = None,
    notes: str | None = None,
    tags: list[str] | None = None,
    actor_ip: str | None = None,
    user_agent: str | None = None,
) -> dict[str, Any]:
    if pinned is None and notes is None and tags is None:
        raise AppError(422, "VALIDATION_ERROR", "At least one field (pinned, notes, tags) must be provided.")
    clean_tags = _validate_tags(tags) if tags is not None else None
    clean_notes: str | None = None
    if notes is not None:
        if len(notes) > MAX_NOTES_LEN:
            raise AppError(422, "VALIDATION_ERROR", f"Notes must be <= {MAX_NOTES_LEN} characters.")
        salt = derive_project_redaction_salt(settings.audit_hmac_key, project_id)
        clean_notes, _cnt = scrub_string_patterns(notes, salt)

    with engine.begin() as conn:
        _check_history_write_access(conn, actor, project_id)
        cur = conn.execute(
            text(
                "SELECT id, pinned, notes_redacted, tags FROM public.proxy_history "
                "WHERE id = CAST(:hid AS pg_catalog.uuid) AND project_id = CAST(:pid AS pg_catalog.uuid) FOR UPDATE"
            ),
            {"hid": str(history_id), "pid": str(project_id)},
        ).one_or_none()
        if cur is None:
            raise AppError(404, "NOT_FOUND", "History record not found.")

        new_pinned = bool(cur.pinned) if pinned is None else bool(pinned)
        new_notes = str(cur.notes_redacted) if clean_notes is None else clean_notes
        new_tags = list(cur.tags or ()) if clean_tags is None else clean_tags
        conn.execute(
            text(
                "UPDATE public.proxy_history "
                "SET pinned = :pinned, notes_redacted = CAST(:notes AS pg_catalog.text), "
                "    tags = CAST(:tags AS pg_catalog.text[]) "
                "WHERE id = CAST(:hid AS pg_catalog.uuid) AND project_id = CAST(:pid AS pg_catalog.uuid)"
            ),
            {"pinned": new_pinned, "notes": new_notes, "tags": new_tags, "hid": str(history_id), "pid": str(project_id)},
        )
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="history.item_updated",
                target_resource_type="proxy_history",
                target_resource_id=str(history_id),
                outcome="success",
                metadata={"pinned": new_pinned, "tag_count": len(new_tags), "notes_updated": clean_notes is not None},
            ),
        )
    return get_history_item(engine, actor=actor, project_id=project_id, history_id=history_id)


def _decode_utf8_preview_or_none(raw: bytes) -> str | None:
    if not raw:
        return ""
    if b"\x00" in raw:
        return None
    try:
        text_val = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text_val


def reveal_history_item(
    engine: Engine,
    settings: Settings,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    history_id: uuid.UUID,
    part: str,
    ws_message_id: uuid.UUID | None = None,
    actor_ip: str | None = None,
    user_agent: str | None = None,
) -> dict[str, Any]:
    """Decrypt a single history/WS payload for privileged roles with mandatory audit logging."""
    if part not in VALID_REVEAL_PARTS:
        raise AppError(422, "VALIDATION_ERROR", "part must be 'request', 'response', or 'ws_message'.")
    if part == "ws_message" and ws_message_id is None:
        raise AppError(422, "VALIDATION_ERROR", "ws_message_id is required when part='ws_message'.")

    now = utc_now()
    with engine.begin() as conn:
        # Strict RBAC: Admin, Project Owner, Tester only (NEVER Viewer or Auditor).
        _check_history_write_access(conn, actor, project_id, allow_archived=True)

        if part in {"request", "response"}:
            row = conn.execute(
                text(
                    "SELECT id, key_id, request_blob_key, response_blob_key, request_sha256, response_sha256, "
                    "       request_truncated, response_truncated "
                    "  FROM public.proxy_history "
                    " WHERE id = CAST(:hid AS pg_catalog.uuid) AND project_id = CAST(:pid AS pg_catalog.uuid)"
                ),
                {"hid": str(history_id), "pid": str(project_id)},
            ).one_or_none()
            if row is None:
                raise AppError(404, "NOT_FOUND", "History record not found.")

            blob_key = row.request_blob_key if part == "request" else row.response_blob_key
            sha_hex = (row.request_sha256 if part == "request" else row.response_sha256)
            truncated = bool(row.request_truncated) if part == "request" else bool(row.response_truncated)

            if not blob_key:
                plaintext = b""
                sha_out = hashlib.sha256(b"").hexdigest()
            else:
                if not sha_hex:
                    raise AppError(503, "STORAGE_UNAVAILABLE", "History blob integrity metadata is missing.", retryable=False)
                dek = load_project_dek(conn, settings.kek, project_id, str(row.key_id))
                if str(blob_key).startswith("inline:"):
                    plaintext = decrypt_inline_history_blob(
                        conn,
                        project_id=project_id,
                        history_id=history_id,
                        part=part,
                        blob_key=str(blob_key),
                        sha256_hex=str(sha_hex).strip().lower(),
                        dek=dek,
                    )
                else:
                    plaintext = read_encrypted_history_blob(
                        settings.history_storage_dir,
                        project_id=project_id,
                        history_id=history_id,
                        part=part,
                        blob_key=str(blob_key),
                        sha256_hex=str(sha_hex).strip().lower(),
                        dek=dek,
                    )
                sha_out = str(sha_hex).strip().lower()
            target_res_id = str(history_id)
        else:
            wrow = conn.execute(
                text(
                    "SELECT id, history_id, key_id, blob_key, payload_sha256, opcode "
                    "  FROM public.proxy_ws_messages "
                    " WHERE id = CAST(:mid AS pg_catalog.uuid) "
                    "   AND history_id = CAST(:hid AS pg_catalog.uuid) "
                    "   AND project_id = CAST(:pid AS pg_catalog.uuid)"
                ),
                {"mid": str(ws_message_id), "hid": str(history_id), "pid": str(project_id)},
            ).one_or_none()
            if wrow is None:
                raise AppError(404, "NOT_FOUND", "WebSocket message not found.")
            truncated = False
            if not wrow.blob_key:
                plaintext = b""
                sha_out = hashlib.sha256(b"").hexdigest()
            else:
                if not wrow.payload_sha256:
                    raise AppError(503, "STORAGE_UNAVAILABLE", "WebSocket blob integrity metadata is missing.", retryable=False)
                dek = load_project_dek(conn, settings.kek, project_id, str(wrow.key_id))
                if str(wrow.blob_key).startswith("inline:"):
                    plaintext = decrypt_inline_ws_blob(
                        conn,
                        project_id=project_id,
                        history_id=history_id,
                        msg_id=wrow.id,
                        blob_key=str(wrow.blob_key),
                        sha256_hex=str(wrow.payload_sha256).strip().lower(),
                        dek=dek,
                    )
                else:
                    plaintext = read_encrypted_ws_blob(
                        settings.history_storage_dir,
                        project_id=project_id,
                        history_id=history_id,
                        msg_id=wrow.id,
                        blob_key=str(wrow.blob_key),
                        sha256_hex=str(wrow.payload_sha256).strip().lower(),
                        dek=dek,
                    )
                sha_out = str(wrow.payload_sha256).strip().lower()
            target_res_id = str(ws_message_id)

        # Mandatory non-suppressible audit event; if audit write fails, transaction rolls back and returns 503.
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="history.unredacted_viewed",
                target_resource_type="proxy_history" if part != "ws_message" else "proxy_ws_message",
                target_resource_id=target_res_id,
                outcome="allowed",
                metadata={"part": part, "history_id": str(history_id), "byte_length": len(plaintext)},
            ),
        )

    remask_at = now + timedelta(seconds=REMASK_AFTER_SECONDS)
    return {
        "history_id": str(history_id),
        "ws_message_id": str(ws_message_id) if ws_message_id else None,
        "part": part,
        "is_empty": len(plaintext) == 0,
        "truncated": truncated,
        "byte_length": len(plaintext),
        "sha256": sha_out,
        "content_b64": base64.b64encode(plaintext).decode("ascii") if plaintext else "",
        "content_utf8": _decode_utf8_preview_or_none(plaintext),
        "remask_after_seconds": REMASK_AFTER_SECONDS,
        "remask_at": remask_at.isoformat(),
    }


def _collect_and_delete_history_ids(
    conn: Connection,
    *,
    project_id: uuid.UUID,
    history_ids: list[str],
    now: datetime,
    actor_role: str,
    actor_user_id: uuid.UUID | None,
    service_id: str | None,
    events: HistoryPostCommitEvents,
) -> tuple[int, int, int]:
    """Delete given proxy_history IDs inside caller's tx, update storage usage & unblocking flags."""
    if not history_ids:
        return 0, 0, 0
    rows = conn.execute(
        text(
            "SELECT id, encrypted_bytes, request_blob_key, response_blob_key "
            "  FROM public.proxy_history "
            " WHERE project_id = CAST(:pid AS pg_catalog.uuid) "
            "   AND id = ANY(CAST(:hids AS pg_catalog.uuid[]))"
        ),
        {"pid": str(project_id), "hids": history_ids},
    ).all()
    if not rows:
        return 0, 0, 0

    found_ids = [str(r.id) for r in rows]
    h_bytes = sum(int(r.encrypted_bytes or 0) for r in rows)
    for r in rows:
        if r.request_blob_key:
            events.blob_keys_to_clean.append(str(r.request_blob_key))
        if r.response_blob_key:
            events.blob_keys_to_clean.append(str(r.response_blob_key))

    ws_agg = conn.execute(
        text(
            "SELECT count(*)::bigint AS cnt, COALESCE(sum(encrypted_bytes), 0)::bigint AS eb "
            "  FROM public.proxy_ws_messages "
            " WHERE project_id = CAST(:pid AS pg_catalog.uuid) "
            "   AND history_id = ANY(CAST(:hids AS pg_catalog.uuid[]))"
        ),
        {"pid": str(project_id), "hids": found_ids},
    ).one()
    ws_cnt = int(ws_agg.cnt)
    ws_bytes = int(ws_agg.eb)

    ws_bks = conn.execute(
        text(
            "SELECT blob_key FROM public.proxy_ws_messages "
            " WHERE project_id = CAST(:pid AS pg_catalog.uuid) "
            "   AND history_id = ANY(CAST(:hids AS pg_catalog.uuid[])) "
            "   AND blob_key IS NOT NULL"
        ),
        {"pid": str(project_id), "hids": found_ids},
    ).all()
    for wr in ws_bks:
        events.blob_keys_to_clean.append(str(wr.blob_key))

    conn.execute(
        text(
            "DELETE FROM public.proxy_history "
            " WHERE project_id = CAST(:pid AS pg_catalog.uuid) "
            "   AND id = ANY(CAST(:hids AS pg_catalog.uuid[]))"
        ),
        {"pid": str(project_id), "hids": found_ids},
    )

    usage = _fetch_usage_row(conn, project_id, for_update=True)
    if usage is not None:
        new_hic = max(0, int(usage.history_item_count) - len(found_ids))
        new_heb = max(0, int(usage.history_encrypted_bytes) - h_bytes)
        new_wmc = max(0, int(usage.ws_message_count) - ws_cnt)
        new_web = max(0, int(usage.ws_encrypted_bytes) - ws_bytes)
        conn.execute(
            text(
                """
                UPDATE public.project_storage_usage
                   SET history_item_count = :hic,
                       history_encrypted_bytes = :heb,
                       ws_message_count = :wmc,
                       ws_encrypted_bytes = :web,
                       updated_at = CAST(:now AS pg_catalog.timestamptz)
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                """
            ),
            {"pid": str(project_id), "hic": new_hic, "heb": new_heb, "wmc": new_wmc, "web": new_web, "now": now},
        )
        _clear_flags_if_recovered(
            conn,
            project_id=project_id,
            items=new_hic,
            total_bytes=new_heb + new_web,
            max_items=int(usage.max_history_items),
            max_bytes=int(usage.max_history_bytes),
            was_blocked=bool(usage.capacity_blocked),
            warn_80_emitted_at=usage.warn_80_emitted_at,
            now=now,
            actor_role=actor_role,
            actor_user_id=actor_user_id,
            service_id=service_id,
            events=events,
        )
    return len(found_ids), ws_cnt, h_bytes + ws_bytes


def delete_history_item(
    engine: Engine,
    rclient: redis.Redis | None,
    settings: Settings,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    history_id: uuid.UUID,
    reason: str = "manual_delete",
    actor_ip: str | None = None,
    user_agent: str | None = None,
) -> dict[str, Any]:
    clean_reason = reason.strip()[:256] or "manual_delete"
    now = utc_now()
    events = HistoryPostCommitEvents()
    with engine.begin() as conn:
        acquire_project_access_lock(conn, project_id)
        _check_history_write_access(conn, actor, project_id, check_legal_hold_first=True)
        exists = conn.execute(
            text(
                "SELECT id FROM public.proxy_history "
                "WHERE id = CAST(:hid AS pg_catalog.uuid) AND project_id = CAST(:pid AS pg_catalog.uuid)"
            ),
            {"hid": str(history_id), "pid": str(project_id)},
        ).one_or_none()
        if exists is None:
            raise AppError(404, "NOT_FOUND", "History record not found.")

        del_h, del_ws, freed = _collect_and_delete_history_ids(
            conn,
            project_id=project_id,
            history_ids=[str(history_id)],
            now=now,
            actor_role=actor.platform_role,
            actor_user_id=actor.user_id,
            service_id=None,
            events=events,
        )
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="deletion.completed",
                target_resource_type="proxy_history",
                target_resource_id=str(history_id),
                outcome="success",
                metadata={
                    "scope": "single_history_item",
                    "deleted_history_count": del_h,
                    "deleted_ws_count": del_ws,
                    "freed_encrypted_bytes": freed,
                    "reason": clean_reason,
                },
            ),
        )
        events.ws_events.append(
            {"type": "history.items_deleted", "project_id": str(project_id), "deleted_history_count": del_h}
        )

    publish_history_post_commit(engine, rclient, settings, project_id=project_id, events=events)
    return {
        "deleted_history_count": del_h,
        "deleted_ws_count": del_ws,
        "freed_encrypted_bytes": freed,
    }


def bulk_delete_history(
    engine: Engine,
    rclient: redis.Redis | None,
    settings: Settings,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    confirm_count: int,
    reason: str = "bulk_delete",
    include_protected: bool = False,
    q: str | None = None,
    method: str | None = None,
    host: str | None = None,
    scheme: str | None = None,
    protocol: str | None = None,
    status_code: int | None = None,
    status_min: int | None = None,
    status_max: int | None = None,
    mime_type: str | None = None,
    has_ws: bool | None = None,
    pinned: bool | None = None,
    lab_override: bool | None = None,
    tags: list[str] | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    actor_ip: str | None = None,
    user_agent: str | None = None,
) -> dict[str, Any]:
    require_fresh_step_up(actor)
    if confirm_count < 0:
        raise AppError(422, "VALIDATION_ERROR", "confirm_count must be >= 0.")
    clean_reason = reason.strip()[:256] or "bulk_delete"
    clauses, params = _build_filter_sql(
        project_id=project_id,
        q=q,
        method=method,
        host=host,
        scheme=scheme,
        protocol=protocol,
        status_code=status_code,
        status_min=status_min,
        status_max=status_max,
        mime_type=mime_type,
        has_ws=has_ws,
        pinned=pinned,
        lab_override=lab_override,
        tags=tags,
        since=since,
        until=until,
        exclude_protected=not include_protected,
    )
    where_sql = " AND ".join(clauses)
    now = utc_now()
    events = HistoryPostCommitEvents()

    with engine.begin() as conn:
        acquire_project_access_lock(conn, project_id)
        if actor.platform_role == "auditor":
            raise AppError(403, "FORBIDDEN", "Auditors cannot delete proxy history.")
        proj_row, proj_role = _load_project_and_role(conn, actor=actor, project_id=project_id)
        if actor.platform_role != "admin" and proj_role not in BULK_DELETE_ROLES:
            raise AppError(403, "FORBIDDEN", "Bulk history deletion requires Admin or Project Owner.")
        if bool(proj_row.legal_hold):
            raise AppError(
                423,
                "LEGAL_HOLD_ACTIVE",
                "Project is under legal hold; bulk history deletion is blocked until the hold is lifted.",
            )
        if str(proj_row.status) == "archived":
            raise AppError(409, "PROJECT_ARCHIVED", "Archived projects are read-only.")

        rows = conn.execute(
            text(f"SELECT id FROM public.proxy_history WHERE {where_sql} ORDER BY captured_at ASC, seq_no ASC"),
            params,
        ).all()
        matched_ids = [str(r.id) for r in rows]
        if len(matched_ids) != confirm_count:
            raise AppError(
                422,
                "CONFIRMATION_MISMATCH",
                "Typed confirm_count does not match the number of records selected for deletion.",
                details=[
                    ErrorDetail(
                        field="confirm_count",
                        code="CONFIRMATION_MISMATCH",
                        message=f"Matched {len(matched_ids)} record(s), received confirm_count={confirm_count}.",
                    )
                ],
            )

        del_h, del_ws, freed = _collect_and_delete_history_ids(
            conn,
            project_id=project_id,
            history_ids=matched_ids,
            now=now,
            actor_role=actor.platform_role,
            actor_user_id=actor.user_id,
            service_id=None,
            events=events,
        )
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="deletion.completed",
                target_resource_type="project_history",
                target_resource_id=str(project_id),
                outcome="success",
                metadata={
                    "scope": "bulk_history",
                    "deleted_history_count": del_h,
                    "deleted_ws_count": del_ws,
                    "freed_encrypted_bytes": freed,
                    "include_protected": bool(include_protected),
                    "reason": clean_reason,
                },
            ),
        )
        if del_h > 0:
            events.ws_events.append(
                {"type": "history.items_deleted", "project_id": str(project_id), "deleted_history_count": del_h}
            )

    publish_history_post_commit(engine, rclient, settings, project_id=project_id, events=events)
    return {
        "deleted_history_count": del_h,
        "deleted_ws_count": del_ws,
        "freed_encrypted_bytes": freed,
    }
