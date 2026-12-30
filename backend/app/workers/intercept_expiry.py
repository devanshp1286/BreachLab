"""Intercept hold-timeout fail-closed expiry sweep worker (Phase 2 Task 7)."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta

import redis
from sqlalchemy import Engine, text

from app.db.rls import set_rls_context
from app.services.audit import AuditEventInput, append_audit_event
from app.services.intercept import INTERCEPT_DROPPED_BODY_HOURS, INTERCEPT_DROPPED_META_DAYS
from app.services.sessions import WS_REVOCATION_CHANNEL, utc_now

logger = logging.getLogger("breachlab.worker.intercept_expiry")


def sweep_expired_intercept_items(
    engine: Engine,
    rclient: redis.Redis,
    *,
    now: datetime | None = None,
) -> int:
    """Drop held intercept items past expires_at fail-closed (never auto-forward)."""
    current = now or utc_now()
    bp = current + timedelta(hours=INTERCEPT_DROPPED_BODY_HOURS)
    mp = current + timedelta(days=INTERCEPT_DROPPED_META_DAYS)
    dropped: list[dict[str, str]] = []
    with engine.begin() as conn:
        set_rls_context(conn, platform_role="admin")
        rows = conn.execute(
            text(
                """
                UPDATE public.intercept_items
                   SET status = 'expired_dropped',
                       resolved_at = CAST(:now AS pg_catalog.timestamptz),
                       body_purge_after = CAST(:bp AS pg_catalog.timestamptz),
                       metadata_purge_after = CAST(:mp AS pg_catalog.timestamptz)
                 WHERE status = 'held'
                   AND expires_at <= CAST(:now AS pg_catalog.timestamptz)
                RETURNING id, project_id, item_kind
                """
            ),
            {"now": current, "bp": bp, "mp": mp},
        ).all()
        for row in rows:
            append_audit_event(
                conn,
                AuditEventInput(
                    actor_role="system_worker",
                    project_id=row.project_id,
                    action="intercept.item_expired_dropped",
                    target_resource_type="intercept_item",
                    target_resource_id=str(row.id),
                    outcome="success",
                    reason_code="INTERCEPT_EXPIRED",
                    metadata={"item_kind": str(row.item_kind), "expired_at": current.isoformat()},
                ),
            )
            dropped.append(
                {
                    "type": "intercept_item_resolved",
                    "project_id": str(row.project_id),
                    "item_id": str(row.id),
                    "status": "expired_dropped",
                    "decision": "drop",
                }
            )
    for ev in dropped:
        try:
            rclient.publish(WS_REVOCATION_CHANNEL, json.dumps(ev, separators=(",", ":")))
        except Exception:
            logger.warning("Failed to publish intercept expiry event for item=%s.", ev["item_id"])
    return len(dropped)
