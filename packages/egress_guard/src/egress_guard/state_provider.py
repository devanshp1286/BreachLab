"""Fail-closed state provider interface (no DB, Redis, or network imports)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol

from egress_guard.errors import (
    AuthorizationError,
    BudgetExceededError,
    KillSwitchActiveError,
    StateUnavailableError,
)
from egress_guard.ip_policy import LabTargetEntry
from egress_guard.scope_eval import ScopeRule


@dataclass(frozen=True, slots=True)
class AuthorizationSnapshot:
    authorization_id: str
    project_id: str
    status: str
    approved_scope_hash: str
    effective_scope_hash: str
    start_at: datetime
    expires_at: datetime
    allowed_modes: frozenset[str]


@dataclass(frozen=True, slots=True)
class BudgetReservation:
    allowed: bool
    scope: str | None = None
    retry_after_seconds: int | None = None


@dataclass(frozen=True, slots=True)
class PassthroughRule:
    rule_id: str
    host_pattern: str
    ports: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class ConcurrencyLease:
    lease_id: str
    project_id: str
    target_hp: tuple[str, int]
    kind: str  # "http" | "ws"


class ConcurrencyHook(Protocol):
    """Optional cross-process (e.g., Redis) atomic concurrency lease hook."""

    def acquire_slot(
        self,
        *,
        project_id: str,
        user_id: str,
        target_hp: tuple[str, int],
        kind: str,
    ) -> ConcurrencyLease:
        """Acquire a concurrency slot or raise EgressGuardError (429/503)."""

    def release_slot(self, lease: ConcurrencyLease) -> None:
        """Release a previously acquired concurrency lease (idempotent)."""


@dataclass(frozen=True, slots=True)
class ProjectPolicySnapshot:
    project_id: str
    project_stopped: bool
    global_stopped: bool
    current_scope_version: int
    current_scope_hash: str
    scope_rules: tuple[ScopeRule, ...]
    lab_targets: tuple[LabTargetEntry, ...]
    authorizations: tuple[AuthorizationSnapshot, ...]
    passthrough_rules: tuple[PassthroughRule, ...] = ()


class StateProvider(Protocol):
    def is_stopped(self, project_id: str) -> bool:
        """Return True if global or project kill switch is active."""

    def get_policy_snapshot(self, project_id: str) -> ProjectPolicySnapshot:
        """Return authoritative policy snapshot for `project_id`."""

    def reserve_budget(
        self,
        project_id: str,
        user_id: str,
        host: str,
        port: int,
        byte_count: int,
    ) -> BudgetReservation:
        """Atomically reserve request/byte budget; return allowed=False when exhausted."""


class DefaultFailClosedStateProvider:
    """Default unconfigured provider that always blocks fail-closed."""

    def is_stopped(self, project_id: str) -> bool:
        return True

    def get_policy_snapshot(self, project_id: str) -> ProjectPolicySnapshot:
        raise StateUnavailableError("No policy state provider configured.")

    def reserve_budget(
        self,
        project_id: str,
        user_id: str,
        host: str,
        port: int,
        byte_count: int,
    ) -> BudgetReservation:
        raise StateUnavailableError("No budget state provider configured.")


class FailClosedStateGuard:
    """Wraps a StateProvider ensuring any error, None, mismatch, or expiry fails closed."""

    def __init__(self, provider: StateProvider | None = None) -> None:
        self._provider: StateProvider = provider if provider is not None else DefaultFailClosedStateProvider()

    def assert_not_stopped(self, project_id: str) -> None:
        try:
            stopped = self._provider.is_stopped(project_id)
        except KillSwitchActiveError:
            raise
        except Exception as exc:
            raise StateUnavailableError("Unable to read kill-switch state; blocking request.") from exc
        if not isinstance(stopped, bool):
            raise StateUnavailableError("Malformed kill-switch state; blocking request.")
        if stopped:
            raise KillSwitchActiveError()

    def load_snapshot(self, project_id: str) -> ProjectPolicySnapshot:
        try:
            snap = self._provider.get_policy_snapshot(project_id)
        except (KillSwitchActiveError, StateUnavailableError):
            raise
        except Exception as exc:
            raise StateUnavailableError("Unable to read project policy snapshot; blocking request.") from exc
        if not isinstance(snap, ProjectPolicySnapshot):
            raise StateUnavailableError("Malformed policy snapshot; blocking request.")
        if snap.project_id != project_id:
            raise StateUnavailableError("Policy snapshot project mismatch; blocking request.")
        if not isinstance(snap.global_stopped, bool) or not isinstance(snap.project_stopped, bool):
            raise StateUnavailableError("Malformed kill-switch flags in policy snapshot; blocking request.")
        if snap.global_stopped or snap.project_stopped:
            raise KillSwitchActiveError()
        return snap

    def assert_authorized(
        self,
        snapshot: ProjectPolicySnapshot,
        *,
        mode: str,
        now_utc: datetime | None = None,
    ) -> AuthorizationSnapshot:
        current = now_utc or datetime.now(timezone.utc)
        if not snapshot.authorizations:
            raise AuthorizationError("AUTHZ_MISSING", "No authorization record exists for this project.")

        saw_expired = False
        saw_revoked = False
        saw_invalidated = False
        saw_scope_mismatch = False
        saw_mode_denied = False

        for authz in snapshot.authorizations:
            if authz.project_id != snapshot.project_id:
                continue
            if authz.status == "revoked":
                saw_revoked = True
                continue
            if authz.status == "invalidated_scope_change":
                saw_invalidated = True
                continue
            if authz.status == "expired":
                saw_expired = True
                continue
            if authz.status != "active":
                continue
            if current < authz.start_at or current >= authz.expires_at:
                saw_expired = True
                continue
            if authz.effective_scope_hash.strip().lower() != snapshot.current_scope_hash.strip().lower():
                saw_scope_mismatch = True
                continue
            if mode not in authz.allowed_modes:
                saw_mode_denied = True
                continue
            return authz

        if saw_scope_mismatch:
            raise AuthorizationError("AUTHZ_SCOPE_MISMATCH", "Authorization scope hash does not match current project scope.")
        if saw_invalidated:
            raise AuthorizationError("AUTHZ_INVALIDATED", "Authorization was invalidated by a scope change.")
        if saw_revoked:
            raise AuthorizationError("AUTHZ_REVOKED", "Authorization record has been revoked.")
        if saw_expired:
            raise AuthorizationError("AUTHZ_EXPIRED", "Authorization record is expired or not yet active.")
        if saw_mode_denied:
            raise AuthorizationError("AUTHZ_MODE_DENIED", f"Authorization does not permit mode '{mode}'.")
        raise AuthorizationError("AUTHZ_MISSING", "No active authorization record permits this request.")

    def reserve_budget(
        self,
        project_id: str,
        user_id: str,
        host: str,
        port: int,
        byte_count: int,
    ) -> BudgetReservation:
        if byte_count < 0:
            raise StateUnavailableError("Negative byte count rejected fail-closed.")
        try:
            res = self._provider.reserve_budget(project_id, user_id, host, port, byte_count)
        except (BudgetExceededError, StateUnavailableError):
            raise
        except Exception as exc:
            raise StateUnavailableError("Unable to reserve budget; blocking request.") from exc
        if not isinstance(res, BudgetReservation) or not isinstance(res.allowed, bool):
            raise StateUnavailableError("Malformed budget reservation; blocking request.")
        if not res.allowed:
            raise BudgetExceededError(
                f"Request blocked by {res.scope or 'platform'} budget limit.",
                retry_after_seconds=max(1, int(res.retry_after_seconds or 1)),
            )
        return res
