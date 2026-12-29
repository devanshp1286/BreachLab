"""Authorization expiry sweep job (Task 11): marks expired records and closes live WS rooms."""

from __future__ import annotations

import json
import logging
from datetime import datetime

import redis
from sqlalchemy import Engine, text

from app.db.rls import set_rls_context
from app.services.audit import AuditEventInput, append_audit_event
from app.services.sessions import WS_REVOCATION_CHANNEL, utc_now

logger = logging.getLogger("breachlab.worker.authz_expiry")
AUTHZ_EVENTS_CHANNEL = "authz:events"


def sweep_expired_authorizations(
    engine: Engine,
    rclient: redis.Redis,
    *,
    now: datetime | None = None,
) -> int:
    """Transition active/pending authorizations with expires_at <= now_utc to 'expired'.

    Emits non-suppressible `authz.expired` audit events and publishes `authz_expired`
    so live WebSocket rooms terminate within <= 5 s (zero grace period).
    """
    current = now or utc_now()
    expired_events: list[dict[str, str]] = []
    with engine.begin() as conn:
        set_rls_context(conn, platform_role="admin")
        rows = conn.execute(
            text(
                """
                UPDATE public.authorizations
                   SET status = 'expired',
                       invalidated_at = CAST(:now AS pg_catalog.timestamptz),
                       invalidation_reason = 'AUTHZ_EXPIRED'
                 WHERE status IN ('active', 'pending')
                   AND expires_at <= CAST(:now AS pg_catalog.timestamptz)
                RETURNING id, project_id, status
                """
            ),
            {"now": current},
        ).all()
        for row in rows:
            aid = str(row.id)
            pid = str(row.project_id)
            append_audit_event(
                conn,
                AuditEventInput(
                    actor_role="system_worker",
                    project_id=row.project_id,
                    action="authz.expired",
                    target_resource_type="authorization",
                    target_resource_id=aid,
                    outcome="success",
                    reason_code="AUTHZ_EXPIRED",
                    metadata={"expired_at": current.isoformat()},
                ),
            )
            expired_events.append(
                {
                    "type": "authz_expired",
                    "project_id": pid,
                    "authorization_id": aid,
                }
            )

    for ev in expired_events:
        raw = json.dumps(ev, separators=(",", ":"))
        try:
            rclient.publish(AUTHZ_EVENTS_CHANNEL, raw)
            rclient.publish(WS_REVOCATION_CHANNEL, raw)
        except Exception:
            logger.warning("Failed to publish authz_expired event for authz=%s.", ev["authorization_id"])

    if expired_events:
        logger.info("Expired %d authorization record(s).", len(expired_events))
    return len(expired_events)
