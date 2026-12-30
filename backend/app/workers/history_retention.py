"""Daily history & dropped-intercept retention purge worker (Phase 2 Task 9)."""

from __future__ import annotations

import logging
import uuid
from datetime import datetime, timedelta

import redis
from sqlalchemy import Engine, text

from app.config import Settings
from app.db.rls import set_rls_context
from app.services.audit import AuditEventInput, append_audit_event
from app.services.history import (
    HISTORY_RETENTION_DAYS,
    HistoryPostCommitEvents,
    _collect_and_delete_history_ids,
    publish_history_post_commit,
)
from app.services.sessions import utc_now

logger = logging.getLogger("breachlab.worker.history_retention")

RETENTION_BATCH_SIZE = 1000
RETENTION_MAX_BATCHES_PER_PROJECT = 50


def run_history_retention_purge(
    engine: Engine,
    rclient: redis.Redis | None,
    settings: Settings,
    *,
    now: datetime | None = None,
) -> dict[str, int]:
    """Purge expired proxy history (90 d) and dropped/expired intercept payloads (24 h) / metadata (7 d).

    Projects with `legal_hold = true` are skipped completely so no retention purge runs on held projects.
    """
    current = now or utc_now()
    fallback_cutoff = current - timedelta(days=HISTORY_RETENTION_DAYS)

    totals = {
        "projects_scanned": 0,
        "skipped_legal_hold": 0,
        "deleted_history_count": 0,
        "deleted_ws_count": 0,
        "freed_encrypted_bytes": 0,
        "nulled_intercept_bodies": 0,
        "deleted_intercept_metadata": 0,
    }

    with engine.begin() as conn:
        set_rls_context(conn, platform_role="admin")
        projects = conn.execute(
            text("SELECT id, legal_hold FROM public.projects ORDER BY id ASC")
        ).all()

    for proj in projects:
        totals["projects_scanned"] += 1
        pid: uuid.UUID = proj.id
        if bool(proj.legal_hold):
            totals["skipped_legal_hold"] += 1
            continue

        events = HistoryPostCommitEvents()
        del_h_total = 0
        del_ws_total = 0
        freed_total = 0
        nulled_bodies = 0
        del_meta = 0

        with engine.begin() as conn:
            set_rls_context(conn, platform_role="admin")
            # Re-check legal_hold inside the project transaction to prevent racing holds.
            held = conn.execute(
                text("SELECT legal_hold FROM public.projects WHERE id = CAST(:pid AS pg_catalog.uuid) FOR SHARE"),
                {"pid": str(pid)},
            ).scalar_one_or_none()
            if held is None or bool(held):
                if bool(held):
                    totals["skipped_legal_hold"] += 1
                continue

            for _ in range(RETENTION_MAX_BATCHES_PER_PROJECT):
                exp_rows = conn.execute(
                    text(
                        """
                        SELECT id FROM public.proxy_history
                         WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                           AND (
                               (expires_at IS NOT NULL AND expires_at <= CAST(:now AS pg_catalog.timestamptz))
                               OR (expires_at IS NULL AND captured_at <= CAST(:cutoff AS pg_catalog.timestamptz))
                           )
                         ORDER BY captured_at ASC, seq_no ASC
                         LIMIT :lim
                        """
                    ),
                    {"pid": str(pid), "now": current, "cutoff": fallback_cutoff, "lim": RETENTION_BATCH_SIZE},
                ).all()
                if not exp_rows:
                    break
                dh, dw, fb = _collect_and_delete_history_ids(
                    conn,
                    project_id=pid,
                    history_ids=[str(r.id) for r in exp_rows],
                    now=current,
                    actor_role="system_worker",
                    actor_user_id=None,
                    service_id="retention_worker",
                    events=events,
                )
                del_h_total += dh
                del_ws_total += dw
                freed_total += fb

            # Null dropped/expired intercept encrypted payloads after 24 h.
            nulled_res = conn.execute(
                text(
                    """
                    UPDATE public.intercept_items
                       SET encrypted_payload = NULL,
                           payload_sha256 = NULL,
                           key_id = NULL
                     WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                       AND status IN ('dropped', 'expired_dropped', 'kill_switch_dropped')
                       AND encrypted_payload IS NOT NULL
                       AND body_purge_after IS NOT NULL
                       AND body_purge_after <= CAST(:now AS pg_catalog.timestamptz)
                    """
                ),
                {"pid": str(pid), "now": current},
            )
            nulled_bodies = int(nulled_res.rowcount or 0)

            # Delete dropped/expired intercept metadata after 7 d.
            del_meta_res = conn.execute(
                text(
                    """
                    DELETE FROM public.intercept_items
                     WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                       AND status IN ('dropped', 'expired_dropped', 'kill_switch_dropped')
                       AND metadata_purge_after IS NOT NULL
                       AND metadata_purge_after <= CAST(:now AS pg_catalog.timestamptz)
                    """
                ),
                {"pid": str(pid), "now": current},
            )
            del_meta = int(del_meta_res.rowcount or 0)

            if del_h_total > 0 or nulled_bodies > 0 or del_meta > 0:
                append_audit_event(
                    conn,
                    AuditEventInput(
                        actor_role="system_worker",
                        service_id="retention_worker",
                        project_id=pid,
                        action="retention.purge_completed",
                        target_resource_type="project_history",
                        target_resource_id=str(pid),
                        outcome="success",
                        metadata={
                            "deleted_history_count": del_h_total,
                            "deleted_ws_count": del_ws_total,
                            "freed_encrypted_bytes": freed_total,
                            "nulled_intercept_bodies": nulled_bodies,
                            "deleted_intercept_metadata": del_meta,
                        },
                    ),
                )

        if del_h_total > 0 or events.scope_events or events.ws_events:
            publish_history_post_commit(engine, rclient, settings, project_id=pid, events=events)

        totals["deleted_history_count"] += del_h_total
        totals["deleted_ws_count"] += del_ws_total
        totals["freed_encrypted_bytes"] += freed_total
        totals["nulled_intercept_bodies"] += nulled_bodies
        totals["deleted_intercept_metadata"] += del_meta

    return totals
