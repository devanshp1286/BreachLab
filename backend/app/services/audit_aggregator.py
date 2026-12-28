"""Anti-DoS 60-second noise aggregator for high-volume audit events (SPEC.md 6.5)."""

from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable

# ONLY high-volume block/limit noise events may be aggregated.
# Security-critical mutations are NEVER aggregated or dropped.
AGGREGATABLE_ACTIONS = frozenset({"egress.blocked", "budget.exceeded"})
DEFAULT_WINDOW_SECONDS = 60.0


@dataclass(frozen=True, slots=True)
class AggregatedRecord:
    action: str
    project_id: uuid.UUID | None
    target_host: str | None
    reason_code: str | None
    actor_user_id: uuid.UUID | None
    service_id: str | None
    actor_role: str
    actor_ip: str | None
    user_agent: str | None
    session_id_hash: str | None
    target_resource_type: str
    target_resource_id: str | None
    outcome: str
    lab_override: bool
    suppressed_count: int
    metadata: dict[str, Any]


@dataclass(slots=True)
class _Bucket:
    window_start: float
    last_seen: float
    suppressed_count: int
    template: dict[str, Any]


class AuditNoiseAggregator:
    """Thread-safe 60 s window aggregator keyed by (project_id, target_host, action, reason_code)."""

    def __init__(
        self,
        *,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive.")
        self._window_seconds = window_seconds
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._buckets: dict[tuple[str, str, str, str], _Bucket] = {}

    def _bucket_key(
        self,
        *,
        project_id: uuid.UUID | None,
        target_host: str | None,
        action: str,
        reason_code: str | None,
    ) -> tuple[str, str, str, str]:
        return (
            str(project_id) if project_id is not None else "global",
            (target_host or "").lower(),
            action,
            reason_code or "",
        )

    def _materialize(self, key: tuple[str, str, str, str], bucket: _Bucket) -> AggregatedRecord:
        t = bucket.template
        meta = dict(t["metadata"])
        meta["aggregated_window_seconds"] = self._window_seconds
        return AggregatedRecord(
            action=t["action"],
            project_id=t["project_id"],
            target_host=key[1] or None,
            reason_code=t["reason_code"],
            actor_user_id=t["actor_user_id"],
            service_id=t["service_id"],
            actor_role=t["actor_role"],
            actor_ip=t["actor_ip"],
            user_agent=t["user_agent"],
            session_id_hash=t["session_id_hash"],
            target_resource_type=t["target_resource_type"],
            target_resource_id=t["target_resource_id"],
            outcome=t["outcome"],
            lab_override=t["lab_override"],
            suppressed_count=bucket.suppressed_count,
            metadata=meta,
        )

    def record(
        self,
        *,
        action: str,
        project_id: uuid.UUID | None,
        target_host: str | None,
        reason_code: str | None,
        actor_user_id: uuid.UUID | None,
        service_id: str | None,
        actor_role: str,
        actor_ip: str | None,
        user_agent: str | None,
        session_id_hash: str | None,
        target_resource_type: str,
        target_resource_id: str | None,
        outcome: str,
        lab_override: bool,
        metadata: dict[str, Any],
    ) -> tuple[bool, list[AggregatedRecord]]:
        """Decide whether to emit immediately and return any flushed summary records.

        Returns (emit_immediately, flushed_summaries). Non-aggregatable actions always
        return (True, []).
        """
        if action not in AGGREGATABLE_ACTIONS:
            return True, []

        now = self._clock()
        key = self._bucket_key(
            project_id=project_id,
            target_host=target_host,
            action=action,
            reason_code=reason_code,
        )
        flushed: list[AggregatedRecord] = []

        with self._lock:
            existing = self._buckets.get(key)
            if existing is None:
                self._buckets[key] = _Bucket(
                    window_start=now,
                    last_seen=now,
                    suppressed_count=0,
                    template={
                        "action": action,
                        "project_id": project_id,
                        "reason_code": reason_code,
                        "actor_user_id": actor_user_id,
                        "service_id": service_id,
                        "actor_role": actor_role,
                        "actor_ip": actor_ip,
                        "user_agent": user_agent,
                        "session_id_hash": session_id_hash,
                        "target_resource_type": target_resource_type,
                        "target_resource_id": target_resource_id,
                        "outcome": outcome,
                        "lab_override": lab_override,
                        "metadata": dict(metadata),
                    },
                )
                return True, flushed

            if now - existing.window_start >= self._window_seconds:
                if existing.suppressed_count > 0:
                    flushed.append(self._materialize(key, existing))
                self._buckets[key] = _Bucket(
                    window_start=now,
                    last_seen=now,
                    suppressed_count=0,
                    template={
                        "action": action,
                        "project_id": project_id,
                        "reason_code": reason_code,
                        "actor_user_id": actor_user_id,
                        "service_id": service_id,
                        "actor_role": actor_role,
                        "actor_ip": actor_ip,
                        "user_agent": user_agent,
                        "session_id_hash": session_id_hash,
                        "target_resource_type": target_resource_type,
                        "target_resource_id": target_resource_id,
                        "outcome": outcome,
                        "lab_override": lab_override,
                        "metadata": dict(metadata),
                    },
                )
                return True, flushed

            existing.suppressed_count += 1
            existing.last_seen = now
            return False, flushed

    def flush_expired(self) -> list[AggregatedRecord]:
        """Flush buckets whose 60 s window has elapsed and contain suppressed events."""
        now = self._clock()
        flushed: list[AggregatedRecord] = []
        with self._lock:
            expired_keys = [
                k for k, b in self._buckets.items() if now - b.window_start >= self._window_seconds
            ]
            for key in expired_keys:
                bucket = self._buckets.pop(key)
                if bucket.suppressed_count > 0:
                    flushed.append(self._materialize(key, bucket))
        return flushed

    def flush_all(self) -> list[AggregatedRecord]:
        """Flush all pending summary buckets (e.g. on clean shutdown)."""
        flushed: list[AggregatedRecord] = []
        with self._lock:
            for key, bucket in self._buckets.items():
                if bucket.suppressed_count > 0:
                    flushed.append(self._materialize(key, bucket))
            self._buckets.clear()
        return flushed
