"""Target scope, deterministic subset classifier integration, lab targets, and pass-through service.

Reuses packages/egress_guard directly for ALL URL/host/CIDR/path canonicalization,
IP/metadata/platform policy enforcement, scope compilation/hashing, subset classification,
and pass-through validation (no duplicate parser).
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import redis
from sqlalchemy import Connection, Engine, text

from app.config import Settings
from app.db.rls import set_rls_context
from app.schemas.errors import AppError
from app.services.audit import AuditEventInput, AuditWriteError, append_audit_event
from app.services.kill_switch import GLOBAL_SCOPE_KEY, _project_scope_key
from app.services.projects import _load_project_and_role, acquire_project_access_lock
from app.services.sessions import ActiveSession, WS_REVOCATION_CHANNEL, require_fresh_step_up, utc_now

from egress_guard import (
    BlockedAddressError,
    EgressGuardError,
    LabTargetEntry,
    PassthroughRule,
    PlatformAddressConfig,
    ScopeRule,
    ScopeViolationError,
    classify_scope_change,
    compile_passthrough_rule,
    compile_scope_rule,
    compute_scope_hash,
    evaluate_hostname_blocklist,
    validate_lab_target_entry,
)

MAX_SCOPE_RULES = 200
MAX_PASSTHROUGH_RULES = 100
DEFAULT_LAB_TARGET_DAYS = 30
SCOPE_EVENTS_CHANNEL = "scope:events"
_MEMBER_READ_PROJECT_ROLES = frozenset({"project_owner", "tester", "viewer"})


def _platform_config_from_settings(settings: Settings) -> PlatformAddressConfig:
    return PlatformAddressConfig(
        self_hosts=frozenset(settings.platform_self_hosts),
        reserved_cidrs=tuple(settings.platform_reserved_cidrs),
    )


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


def _audit_lab_rejection(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    reason_code: str,
    raw_cidr: str,
    ports: list[int],
    actor_ip: str | None,
    user_agent: str | None,
    target_id: uuid.UUID | None = None,
) -> None:
    try:
        with engine.begin() as audit_conn:
            set_rls_context(
                audit_conn,
                user_id=actor.user_id,
                project_id=project_id,
                platform_role=actor.platform_role,
            )
            append_audit_event(
                audit_conn,
                AuditEventInput(
                    actor_user_id=actor.user_id,
                    actor_role=actor.platform_role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=actor.token_hash,
                    project_id=project_id,
                    action="lab_target.rejected",
                    target_resource_type="lab_target",
                    target_resource_id=str(target_id) if target_id is not None else None,
                    outcome="denied",
                    reason_code=reason_code,
                    lab_override=True,
                    metadata={
                        "cidr": str(raw_cidr)[:128],
                        "ports": ports[:32],
                    },
                ),
            )
    except AuditWriteError as exc:
        raise AppError(
            503,
            "AUDIT_UNAVAILABLE",
            "Lab target rejection could not be audited.",
            retryable=True,
        ) from exc


def _publish_scope_event(
    rclient: redis.Redis,
    *,
    project_id: uuid.UUID,
    payload: dict[str, Any],
    scope_version: int | None = None,
    scope_hash: str | None = None,
    passthrough_hash: str | None = None,
) -> None:
    raw = json.dumps(payload, separators=(",", ":"))
    try:
        if scope_version is not None:
            rclient.set(f"proj:{project_id}:scope_version", str(scope_version))
        if scope_hash is not None:
            rclient.set(f"proj:{project_id}:scope_hash", scope_hash)
        if passthrough_hash is not None:
            rclient.set(f"proj:{project_id}:passthrough_hash", passthrough_hash)
        rclient.publish(SCOPE_EVENTS_CHANNEL, raw)
        rclient.publish(WS_REVOCATION_CHANNEL, raw)
    except Exception as exc:
        raise AppError(
            503,
            "SERVICE_UNAVAILABLE",
            "Scope update broadcast channel is temporarily unavailable.",
            retryable=True,
        ) from exc


def _clean_text(raw: str | None, *, field: str, min_len: int = 1, max_len: int = 500) -> str:
    if not isinstance(raw, str):
        raise AppError(422, "VALIDATION_ERROR", f"{field} must be a string.")
    cleaned = raw.strip()
    if len(cleaned) < min_len or len(cleaned) > max_len:
        raise AppError(422, "VALIDATION_ERROR", f"{field} must be between {min_len} and {max_len} characters.")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise AppError(422, "VALIDATION_ERROR", f"{field} contains forbidden control characters.")
    return cleaned


def _require_aware_utc(dt: datetime, *, field: str, error_code: str = "LAB_TARGET_INVALID") -> datetime:
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise AppError(
            422,
            error_code,
            f"'{field}' must include an explicit timezone offset (e.g. 'Z' or '+00:00').",
        )
    return dt.astimezone(timezone.utc)


def _require_member_read(actor: ActiveSession, project_role: str | None) -> None:
    if actor.platform_role == "admin":
        return
    if actor.platform_role == "auditor":
        raise AppError(403, "FORBIDDEN", "Auditors cannot access project scope or pass-through configuration.")
    if project_role not in _MEMBER_READ_PROJECT_ROLES:
        raise AppError(403, "FORBIDDEN", "Project membership is required.")


def _require_scope_writer(actor: ActiveSession, project_role: str | None) -> None:
    if actor.platform_role == "admin":
        return
    if project_role == "project_owner":
        return
    raise AppError(403, "FORBIDDEN", "Only Administrators or the Project Owner can modify scope or pass-through rules.")


def _db_rows_to_scope_rules(rows: list[Any]) -> list[ScopeRule]:
    out: list[ScopeRule] = []
    for r in rows:
        scheme = None if str(r.scheme) == "any" else str(r.scheme)
        ports = tuple(int(p) for p in (r.ports or ()))
        out.append(
            ScopeRule(
                rule_id=str(r.id),
                effect=str(r.rule_type),  # type: ignore[arg-type]
                host_pattern=str(r.host_pattern),
                scheme=scheme,
                ports=ports,
                path_prefix=str(r.path_prefix),
            )
        )
    return out


def _db_rows_to_lab_entries(rows: list[Any], *, project_id: uuid.UUID) -> list[LabTargetEntry]:
    out: list[LabTargetEntry] = []
    for r in rows:
        # Use validate-free construction via ipaddress only through egress_guard? Reuse compile_scope_rule!
        compiled = compile_scope_rule(
            ScopeRule(
                rule_id=str(r.id),
                effect="include",
                host_pattern=str(r.cidr),
                ports=tuple(int(p) for p in r.ports),
            )
        )
        assert compiled.network is not None
        exp = r.expires_at
        exp_utc = exp.astimezone(timezone.utc) if exp.tzinfo is not None else exp.replace(tzinfo=timezone.utc)
        out.append(
            LabTargetEntry(
                entry_id=str(r.id),
                project_id=str(project_id),
                cidr=compiled.network,
                ports=frozenset(int(p) for p in r.ports),
                label=str(r.label),
                expires_at=exp_utc,
            )
        )
    return out


def _format_scope_rule_row(r: Any) -> dict[str, Any]:
    return {
        "rule_id": str(r.id),
        "rule_type": str(r.rule_type),
        "scheme": str(r.scheme),
        "host_pattern": str(r.host_pattern),
        "is_wildcard": bool(r.is_wildcard),
        "cidr": str(r.cidr) if r.cidr is not None else None,
        "ports": [int(p) for p in (r.ports or ())],
        "path_prefix": str(r.path_prefix),
        "created_by": str(r.created_by),
        "created_at": r.created_at.isoformat(),
    }


def _format_lab_target_row(r: Any, *, now: datetime) -> dict[str, Any]:
    exp = r.expires_at
    exp_utc = exp.astimezone(timezone.utc) if exp.tzinfo is not None else exp.replace(tzinfo=timezone.utc)
    stored_status = str(r.status)
    effective_status = "expired" if (stored_status == "active" and exp_utc <= now) else stored_status
    return {
        "target_id": str(r.id),
        "project_id": str(r.project_id),
        "label": str(r.label),
        "cidr": str(r.cidr),
        "ports": sorted(int(p) for p in r.ports),
        "justification": str(r.justification),
        "expires_at": exp_utc.isoformat(),
        "status": stored_status,
        "effective_status": effective_status,
        "lab_override": True,
        "created_by": str(r.created_by),
        "created_at": r.created_at.isoformat(),
        "revoked_at": r.revoked_at.isoformat() if r.revoked_at is not None else None,
    }


def _format_passthrough_row(r: Any) -> dict[str, Any]:
    return {
        "rule_id": str(r.id),
        "host_pattern": str(r.host_pattern),
        "is_wildcard": bool(r.is_wildcard),
        "ports": sorted(int(p) for p in r.ports),
        "justification": str(r.justification),
        "created_by": str(r.created_by),
        "created_at": r.created_at.isoformat(),
    }


def _compute_passthrough_hash(rules: list[dict[str, Any]]) -> str:
    items = sorted(
        [{"host_pattern": r["host_pattern"], "ports": sorted(r["ports"])} for r in rules],
        key=lambda d: json.dumps(d, sort_keys=True, separators=(",", ":")),
    )
    return hashlib.sha256(json.dumps(items, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def _load_scope_rows(conn: Connection, project_id: uuid.UUID) -> list[Any]:
    return list(
        conn.execute(
            text(
                """
                SELECT id, rule_type, scheme, host_pattern, is_wildcard, cidr, ports, path_prefix, created_by, created_at
                  FROM public.scope_rules
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                 ORDER BY rule_type ASC, host_pattern ASC, path_prefix ASC, scheme ASC, id ASC
                """
            ),
            {"pid": str(project_id)},
        ).all()
    )


def _load_active_lab_rows(conn: Connection, project_id: uuid.UUID, *, now: datetime) -> list[Any]:
    return list(
        conn.execute(
            text(
                """
                SELECT id, project_id, label, cidr, ports, justification, expires_at, status, created_by, created_at, revoked_at
                  FROM public.lab_targets
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                   AND status = 'active'
                   AND expires_at > CAST(:now AS pg_catalog.timestamptz)
                 ORDER BY cidr ASC, id ASC
                """
            ),
            {"pid": str(project_id), "now": now},
        ).all()
    )


def _load_all_lab_rows(conn: Connection, project_id: uuid.UUID) -> list[Any]:
    return list(
        conn.execute(
            text(
                """
                SELECT id, project_id, label, cidr, ports, justification, expires_at, status, created_by, created_at, revoked_at
                  FROM public.lab_targets
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                 ORDER BY created_at DESC, id ASC
                """
            ),
            {"pid": str(project_id)},
        ).all()
    )


def _load_passthrough_rows(conn: Connection, project_id: uuid.UUID) -> list[Any]:
    return list(
        conn.execute(
            text(
                """
                SELECT id, host_pattern, is_wildcard, ports, justification, created_by, created_at
                  FROM public.passthrough_rules
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                 ORDER BY host_pattern ASC, id ASC
                """
            ),
            {"pid": str(project_id)},
        ).all()
    )


def _compile_candidate_scope_rules(raw_rules: list[dict[str, Any]]) -> list[tuple[str, Any]]:
    """Validate and compile candidate rules strictly via egress_guard (zero duplicate parsing)."""
    if len(raw_rules) > MAX_SCOPE_RULES:
        raise AppError(422, "VALIDATION_ERROR", f"Maximum of {MAX_SCOPE_RULES} scope rules per project exceeded.")

    compiled_pairs: list[tuple[str, Any]] = []
    seen_canonical: set[str] = set()
    for idx, item in enumerate(raw_rules):
        rule_type = item.get("rule_type")
        if rule_type not in {"include", "exclude"}:
            raise AppError(422, "VALIDATION_ERROR", f"Rule {idx}: rule_type must be 'include' or 'exclude'.")
        raw_scheme = item.get("scheme")
        if raw_scheme is None:
            scheme: str | None = None
        elif isinstance(raw_scheme, str) and raw_scheme.lower() == "any":
            scheme = None
        elif isinstance(raw_scheme, str):
            scheme = raw_scheme.lower()
        else:
            raise AppError(422, "VALIDATION_ERROR", f"Rule {idx}: scheme must be a string.")
        raw_ports = item.get("ports")
        if raw_ports is None:
            ports_tuple: tuple[int, ...] = ()
        else:
            if not isinstance(raw_ports, list):
                raise AppError(422, "VALIDATION_ERROR", f"Rule {idx}: ports must be a list of integers.")
            ports_tuple = tuple(raw_ports)
        raw_host = item.get("host_pattern")
        raw_path = item.get("path_prefix") if item.get("path_prefix") is not None else "/"
        if not isinstance(raw_host, str) or not isinstance(raw_path, str):
            raise AppError(422, "VALIDATION_ERROR", f"Rule {idx}: host_pattern and path_prefix must be strings.")

        rule_id = str(uuid.uuid4())
        try:
            compiled = compile_scope_rule(
                ScopeRule(
                    rule_id=rule_id,
                    effect=rule_type,
                    host_pattern=raw_host,
                    scheme=scheme,
                    ports=ports_tuple,
                    path_prefix=raw_path,
                )
            )
        except (ScopeViolationError, EgressGuardError) as exc:
            raise AppError(422, "VALIDATION_ERROR", f"Rule {idx}: {exc.message}") from exc

        canon_key = json.dumps(
            {
                "effect": compiled.effect,
                "kind": compiled.kind,
                "pattern": compiled.normalized_pattern,
                "scheme": compiled.scheme,
                "ports": list(compiled.ports),
                "path_prefix": compiled.path_prefix,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        if canon_key in seen_canonical:
            continue
        seen_canonical.add(canon_key)
        compiled_pairs.append((rule_id, compiled))
    return compiled_pairs


def _apply_scope_classification(
    conn: Connection,
    *,
    project_id: uuid.UUID,
    actor: ActiveSession,
    old_version: int,
    new_version: int,
    cls_result: Any,
    now: datetime,
    actor_ip: str | None,
    user_agent: str | None,
    lab_override: bool = False,
) -> tuple[int, int]:
    """Update project version/hash and active authorizations based on subset classification.

    Returns (invalidated_authz_count, updated_authz_count).
    """
    conn.execute(
        text(
            """
            UPDATE public.projects
               SET target_scope_version = CAST(:ver AS pg_catalog.int4),
                   scope_hash = CAST(:sh AS pg_catalog.bpchar)
             WHERE id = CAST(:pid AS pg_catalog.uuid)
            """
        ),
        {"ver": new_version, "sh": cls_result.new_scope_hash, "pid": str(project_id)},
    )

    invalidated_count = 0
    updated_count = 0
    if cls_result.invalidates_authorizations:
        reason = f"SCOPE_{cls_result.classification.upper()}"
        rows = conn.execute(
            text(
                """
                UPDATE public.authorizations
                   SET status = 'invalidated_scope_change',
                       invalidated_at = CAST(:now AS pg_catalog.timestamptz),
                       invalidation_reason = CAST(:reason AS pg_catalog.text)
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                   AND status = 'active'
                RETURNING id
                """
            ),
            {"now": now, "reason": reason, "pid": str(project_id)},
        ).all()
        invalidated_count = len(rows)
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="scope.widened",
                target_resource_type="project_scope",
                target_resource_id=str(project_id),
                outcome="success",
                reason_code=reason,
                lab_override=lab_override,
                metadata={
                    "classification": cls_result.classification,
                    "ambiguous": cls_result.classification == "ambiguous",
                    "old_version": old_version,
                    "new_version": new_version,
                    "old_scope_hash": cls_result.old_scope_hash,
                    "new_scope_hash": cls_result.new_scope_hash,
                    "reasons": list(cls_result.reasons),
                    "diff": cls_result.to_diff_dict(),
                    "invalidated_authz_count": invalidated_count,
                },
            ),
        )
        for row in rows:
            _audit_or_503(
                conn,
                AuditEventInput(
                    actor_user_id=actor.user_id,
                    actor_role=actor.platform_role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=actor.token_hash,
                    project_id=project_id,
                    action="authz.invalidated_scope_change",
                    target_resource_type="authorization",
                    target_resource_id=str(row.id),
                    outcome="success",
                    reason_code=reason,
                    lab_override=lab_override,
                    metadata={
                        "old_scope_hash": cls_result.old_scope_hash,
                        "new_scope_hash": cls_result.new_scope_hash,
                        "classification": cls_result.classification,
                    },
                ),
            )
    else:
        rows = conn.execute(
            text(
                """
                UPDATE public.authorizations
                   SET effective_scope_version = CAST(:ver AS pg_catalog.int4),
                       effective_scope_hash = CAST(:sh AS pg_catalog.bpchar)
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                   AND status = 'active'
                RETURNING id
                """
            ),
            {"ver": new_version, "sh": cls_result.new_scope_hash, "pid": str(project_id)},
        ).all()
        updated_count = len(rows)
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="scope.tightened",
                target_resource_type="project_scope",
                target_resource_id=str(project_id),
                outcome="success",
                reason_code="SCOPE_TIGHTENED",
                lab_override=lab_override,
                metadata={
                    "classification": cls_result.classification,
                    "old_version": old_version,
                    "new_version": new_version,
                    "old_scope_hash": cls_result.old_scope_hash,
                    "new_scope_hash": cls_result.new_scope_hash,
                    "reasons": list(cls_result.reasons),
                    "diff": cls_result.to_diff_dict(),
                    "updated_authz_count": updated_count,
                },
            ),
        )
    return invalidated_count, updated_count


def _count_active_authorizations(conn: Connection, project_id: uuid.UUID) -> int:
    return int(
        conn.execute(
            text(
                """
                SELECT count(*)
                  FROM public.authorizations
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                   AND status = 'active'
                """
            ),
            {"pid": str(project_id)},
        ).scalar_one()
    )


def get_project_scope(engine: Engine, *, actor: ActiveSession, project_id: uuid.UUID) -> dict[str, Any]:
    now = utc_now()
    with engine.begin() as conn:
        proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        _require_member_read(actor, project_role)
        rules_rows = _load_scope_rows(conn, project_id)
        lab_rows = _load_active_lab_rows(conn, project_id, now=now)
    return {
        "project_id": str(project_id),
        "target_scope_version": int(proj.target_scope_version),
        "scope_hash": str(proj.scope_hash).strip(),
        "rules": [_format_scope_rule_row(r) for r in rules_rows],
        "active_lab_targets": [_format_lab_target_row(r, now=now) for r in lab_rows],
    }


def preview_project_scope_diff(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    raw_rules: list[dict[str, Any]],
) -> dict[str, Any]:
    now = utc_now()
    with engine.begin() as conn:
        proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        _require_scope_writer(actor, project_role)
        old_rows = _load_scope_rows(conn, project_id)
        lab_rows = _load_active_lab_rows(conn, project_id, now=now)
        active_authz_count = _count_active_authorizations(conn, project_id)

    compiled_pairs = _compile_candidate_scope_rules(raw_rules)
    new_compiled = [c for _, c in compiled_pairs]

    old_rules = _db_rows_to_scope_rules(old_rows)
    active_labs = _db_rows_to_lab_entries(lab_rows, project_id=project_id)
    cls_result = classify_scope_change(old_rules, new_compiled, active_labs, active_labs)
    cur_ver = int(proj.target_scope_version)
    return {
        "project_id": str(project_id),
        "current_version": cur_ver,
        "candidate_version": cur_ver if cls_result.classification == "unchanged" else cur_ver + 1,
        "classification": cls_result.classification,
        "invalidates_authorizations": cls_result.invalidates_authorizations,
        "affected_active_authorizations": active_authz_count if cls_result.invalidates_authorizations else 0,
        "old_scope_hash": cls_result.old_scope_hash,
        "new_scope_hash": cls_result.new_scope_hash,
        "reasons": list(cls_result.reasons),
        "diff": cls_result.to_diff_dict(),
    }


def update_project_scope(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    expected_version: int,
    raw_rules: list[dict[str, Any]],
    actor_ip: str | None = None,
    user_agent: str | None = None,
) -> dict[str, Any]:
    if expected_version < 0:
        raise AppError(422, "VALIDATION_ERROR", "expected_version must be >= 0.")
    now = utc_now()
    with engine.begin() as conn:
        acquire_project_access_lock(conn, project_id)
        proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=True)
        _require_scope_writer(actor, project_role)
        cur_version = int(proj.target_scope_version)
        if cur_version != expected_version:
            raise AppError(
                409,
                "SCOPE_VERSION_CONFLICT",
                f"Scope version conflict: expected {expected_version}, current is {cur_version}.",
            )

        compiled_pairs = _compile_candidate_scope_rules(raw_rules)
        new_compiled = [c for _, c in compiled_pairs]

        old_rows = _load_scope_rows(conn, project_id)
        lab_rows = _load_active_lab_rows(conn, project_id, now=now)
        old_rules = _db_rows_to_scope_rules(old_rows)
        active_labs = _db_rows_to_lab_entries(lab_rows, project_id=project_id)
        cls_result = classify_scope_change(old_rules, new_compiled, active_labs, active_labs)

        if cls_result.classification == "unchanged":
            # Ensure initial EMPTY_SCOPE_HASH aligns cleanly if project never had scope computed.
            if str(proj.scope_hash).strip() != cls_result.new_scope_hash:
                conn.execute(
                    text("UPDATE public.projects SET scope_hash = CAST(:sh AS pg_catalog.bpchar) WHERE id = CAST(:pid AS pg_catalog.uuid)"),
                    {"sh": cls_result.new_scope_hash, "pid": str(project_id)},
                )
            return {
                "project_id": str(project_id),
                "target_scope_version": cur_version,
                "scope_hash": cls_result.new_scope_hash,
                "classification": "unchanged",
                "invalidates_authorizations": False,
                "invalidated_authz_count": 0,
                "updated_authz_count": 0,
                "diff": cls_result.to_diff_dict(),
                "reasons": [],
                "rules": [_format_scope_rule_row(r) for r in old_rows],
            }

        conn.execute(
            text("DELETE FROM public.scope_rules WHERE project_id = CAST(:pid AS pg_catalog.uuid)"),
            {"pid": str(project_id)},
        )
        for rule_id, compiled in compiled_pairs:
            scheme_db = "any" if compiled.scheme is None else compiled.scheme
            conn.execute(
                text(
                    """
                    INSERT INTO public.scope_rules (
                        id, project_id, rule_type, scheme, host_pattern, is_wildcard,
                        cidr, ports, path_prefix, created_by
                    ) VALUES (
                        CAST(:id AS pg_catalog.uuid),
                        CAST(:pid AS pg_catalog.uuid),
                        CAST(:rt AS pg_catalog.text),
                        CAST(:scheme AS pg_catalog.text),
                        CAST(:hp AS pg_catalog.text),
                        CAST(:wc AS pg_catalog.bool),
                        CAST(:cidr AS pg_catalog.cidr),
                        CAST(:ports AS pg_catalog.int4[]),
                        CAST(:pp AS pg_catalog.text),
                        CAST(:uid AS pg_catalog.uuid)
                    )
                    """
                ),
                {
                    "id": rule_id,
                    "pid": str(project_id),
                    "rt": compiled.effect,
                    "scheme": scheme_db,
                    "hp": compiled.normalized_pattern,
                    "wc": compiled.kind == "wildcard_subdomain",
                    "cidr": str(compiled.network) if compiled.kind == "ip_cidr" and compiled.network is not None else None,
                    "ports": list(compiled.ports),
                    "pp": compiled.path_prefix,
                    "uid": str(actor.user_id),
                },
            )

        new_version = cur_version + 1
        invalidated_count, updated_count = _apply_scope_classification(
            conn,
            project_id=project_id,
            actor=actor,
            old_version=cur_version,
            new_version=new_version,
            cls_result=cls_result,
            now=now,
            actor_ip=actor_ip,
            user_agent=user_agent,
        )
        new_rows = _load_scope_rows(conn, project_id)
        event_type = "scope_invalidated" if cls_result.invalidates_authorizations else "scope_tightened"
        _publish_scope_event(
            rclient,
            project_id=project_id,
            scope_version=new_version,
            scope_hash=cls_result.new_scope_hash,
            payload={
                "type": event_type,
                "project_id": str(project_id),
                "classification": cls_result.classification,
                "scope_version": new_version,
                "scope_hash": cls_result.new_scope_hash,
                "reasons": list(cls_result.reasons),
            },
        )

    return {
        "project_id": str(project_id),
        "target_scope_version": new_version,
        "scope_hash": cls_result.new_scope_hash,
        "classification": cls_result.classification,
        "invalidates_authorizations": cls_result.invalidates_authorizations,
        "invalidated_authz_count": invalidated_count,
        "updated_authz_count": updated_count,
        "reasons": list(cls_result.reasons),
        "diff": cls_result.to_diff_dict(),
        "rules": [_format_scope_rule_row(r) for r in new_rows],
    }


def list_admin_lab_targets(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID | None = None,
) -> list[dict[str, Any]]:
    if actor.platform_role != "admin":
        raise AppError(403, "FORBIDDEN", "Administrator access is required.")
    now = utc_now()
    with engine.begin() as conn:
        set_rls_context(conn, user_id=actor.user_id, platform_role=actor.platform_role)
        if project_id is not None:
            rows = conn.execute(
                text(
                    """
                    SELECT lt.id, lt.project_id, lt.label, lt.cidr, lt.ports, lt.justification,
                           lt.expires_at, lt.status, lt.created_by, lt.created_at, lt.revoked_at
                      FROM public.lab_targets lt
                      JOIN public.projects p ON p.id = lt.project_id
                     WHERE p.status <> 'soft_deleted'
                       AND lt.project_id = CAST(:pid AS pg_catalog.uuid)
                     ORDER BY lt.created_at DESC, lt.id ASC
                    """
                ),
                {"pid": str(project_id)},
            ).all()
        else:
            rows = conn.execute(
                text(
                    """
                    SELECT lt.id, lt.project_id, lt.label, lt.cidr, lt.ports, lt.justification,
                           lt.expires_at, lt.status, lt.created_by, lt.created_at, lt.revoked_at
                      FROM public.lab_targets lt
                      JOIN public.projects p ON p.id = lt.project_id
                     WHERE p.status <> 'soft_deleted'
                     ORDER BY lt.created_at DESC, lt.id ASC
                    """
                )
            ).all()
    return [_format_lab_target_row(r, now=now) for r in rows]


def list_project_lab_targets(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
) -> list[dict[str, Any]]:
    now = utc_now()
    with engine.begin() as conn:
        _proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        _require_member_read(actor, project_role)
        rows = _load_all_lab_rows(conn, project_id)
    return [_format_lab_target_row(r, now=now) for r in rows]


def _validate_lab_or_audit_reject(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    raw_cidr: str,
    ports: list[int],
    expires_at: datetime,
    now: datetime,
    platform_cfg: PlatformAddressConfig,
    actor_ip: str | None,
    user_agent: str | None,
    target_id: uuid.UUID | None = None,
) -> tuple[Any, frozenset[int]]:
    try:
        return validate_lab_target_entry(
            raw_cidr,
            ports,
            expires_at=expires_at,
            now=now,
            platform_config=platform_cfg,
        )
    except BlockedAddressError as exc:
        http_status = 403 if exc.error_code == "LAB_TARGET_FORBIDDEN" else 422
        _audit_lab_rejection(
            engine,
            actor=actor,
            project_id=project_id,
            reason_code=exc.error_code,
            raw_cidr=raw_cidr,
            ports=ports,
            actor_ip=actor_ip,
            user_agent=user_agent,
            target_id=target_id,
        )
        raise AppError(http_status, exc.error_code, exc.message) from exc


def create_lab_target(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    settings: Settings,
    project_id: uuid.UUID,
    label: str,
    raw_cidr: str,
    ports: list[int],
    justification: str,
    expires_at: datetime | None = None,
    expected_scope_version: int | None = None,
    actor_ip: str | None = None,
    user_agent: str | None = None,
) -> dict[str, Any]:
    if actor.platform_role != "admin":
        raise AppError(403, "FORBIDDEN", "Administrator access is required.")
    require_fresh_step_up(actor)
    clean_label = _clean_text(label, field="label", min_len=1, max_len=120)
    clean_justification = _clean_text(justification, field="justification", min_len=1, max_len=500)
    now = utc_now()
    platform_cfg = _platform_config_from_settings(settings)

    # Confirm project exists (404) before validating/auditing lab target input.
    with engine.begin() as check_conn:
        _load_project_and_role(check_conn, actor=actor, project_id=project_id, for_update=False)

    if expires_at is None:
        exp_utc = now + timedelta(days=DEFAULT_LAB_TARGET_DAYS)
    else:
        try:
            exp_utc = _require_aware_utc(expires_at, field="expires_at", error_code="LAB_TARGET_INVALID")
        except AppError:
            _audit_lab_rejection(
                engine,
                actor=actor,
                project_id=project_id,
                reason_code="LAB_TARGET_INVALID",
                raw_cidr=raw_cidr,
                ports=ports,
                actor_ip=actor_ip,
                user_agent=user_agent,
            )
            raise

    net, port_set = _validate_lab_or_audit_reject(
        engine,
        actor=actor,
        project_id=project_id,
        raw_cidr=raw_cidr,
        ports=ports,
        expires_at=exp_utc,
        now=now,
        platform_cfg=platform_cfg,
        actor_ip=actor_ip,
        user_agent=user_agent,
    )
    entry_id = uuid.uuid4()
    new_entry = LabTargetEntry(
        entry_id=str(entry_id),
        project_id=str(project_id),
        cidr=net,
        ports=port_set,
        label=clean_label,
        expires_at=exp_utc,
    )

    with engine.begin() as conn:
        acquire_project_access_lock(conn, project_id)
        proj, _ = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=True)
        cur_version = int(proj.target_scope_version)
        if expected_scope_version is not None and cur_version != expected_scope_version:
            raise AppError(
                409,
                "SCOPE_VERSION_CONFLICT",
                f"Scope version conflict: expected {expected_scope_version}, current is {cur_version}.",
            )
        scope_rows = _load_scope_rows(conn, project_id)
        old_lab_rows = _load_active_lab_rows(conn, project_id, now=now)
        scope_rules = _db_rows_to_scope_rules(scope_rows)
        old_labs = _db_rows_to_lab_entries(old_lab_rows, project_id=project_id)
        new_labs = [*old_labs, new_entry]

        inserted = conn.execute(
            text(
                """
                INSERT INTO public.lab_targets (
                    id, project_id, label, cidr, ports, justification, expires_at, status, created_by
                ) VALUES (
                    CAST(:id AS pg_catalog.uuid),
                    CAST(:pid AS pg_catalog.uuid),
                    CAST(:label AS pg_catalog.text),
                    CAST(:cidr AS pg_catalog.cidr),
                    CAST(:ports AS pg_catalog.int4[]),
                    CAST(:just AS pg_catalog.text),
                    CAST(:exp AS pg_catalog.timestamptz),
                    'active',
                    CAST(:uid AS pg_catalog.uuid)
                )
                RETURNING id, project_id, label, cidr, ports, justification, expires_at, status, created_by, created_at, revoked_at
                """
            ),
            {
                "id": str(entry_id),
                "pid": str(project_id),
                "label": clean_label,
                "cidr": str(net),
                "ports": sorted(port_set),
                "just": clean_justification,
                "exp": exp_utc,
                "uid": str(actor.user_id),
            },
        ).one()

        cls_result = classify_scope_change(scope_rules, scope_rules, old_labs, new_labs)
        new_version = cur_version + 1
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="lab_target.created",
                target_resource_type="lab_target",
                target_resource_id=str(entry_id),
                outcome="success",
                reason_code="LAB_OVERRIDE",
                lab_override=True,
                metadata={
                    "label": clean_label,
                    "cidr": str(net),
                    "ports": sorted(port_set),
                    "expires_at": exp_utc.isoformat(),
                    "justification": clean_justification,
                    "classification": cls_result.classification,
                },
            ),
        )
        invalidated_count, updated_count = _apply_scope_classification(
            conn,
            project_id=project_id,
            actor=actor,
            old_version=cur_version,
            new_version=new_version,
            cls_result=cls_result,
            now=now,
            actor_ip=actor_ip,
            user_agent=user_agent,
            lab_override=True,
        )
        event_type = "scope_invalidated" if cls_result.invalidates_authorizations else "scope_tightened"
        _publish_scope_event(
            rclient,
            project_id=project_id,
            scope_version=new_version,
            scope_hash=cls_result.new_scope_hash,
            payload={
                "type": event_type,
                "project_id": str(project_id),
                "classification": cls_result.classification,
                "scope_version": new_version,
                "scope_hash": cls_result.new_scope_hash,
                "lab_target_id": str(entry_id),
            },
        )

    data = _format_lab_target_row(inserted, now=now)
    data["target_scope_version"] = new_version
    data["scope_hash"] = cls_result.new_scope_hash
    data["classification"] = cls_result.classification
    data["invalidated_authz_count"] = invalidated_count
    data["updated_authz_count"] = updated_count
    return data


def update_lab_target(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    settings: Settings,
    project_id: uuid.UUID,
    target_id: uuid.UUID,
    label: str | None = None,
    raw_cidr: str | None = None,
    ports: list[int] | None = None,
    justification: str | None = None,
    expires_at: datetime | None = None,
    expected_scope_version: int | None = None,
    actor_ip: str | None = None,
    user_agent: str | None = None,
) -> dict[str, Any]:
    if actor.platform_role != "admin":
        raise AppError(403, "FORBIDDEN", "Administrator access is required.")
    require_fresh_step_up(actor)
    now = utc_now()
    platform_cfg = _platform_config_from_settings(settings)

    # First read existing entry to merge fields and ensure cross-project target_id returns 404.
    with engine.begin() as pre_conn:
        _load_project_and_role(pre_conn, actor=actor, project_id=project_id, for_update=False)
        existing_pre = pre_conn.execute(
            text(
                """
                SELECT id, project_id, label, cidr, ports, justification, expires_at, status
                  FROM public.lab_targets
                 WHERE id = CAST(:tid AS pg_catalog.uuid)
                   AND project_id = CAST(:pid AS pg_catalog.uuid)
                """
            ),
            {"tid": str(target_id), "pid": str(project_id)},
        ).one_or_none()
        if existing_pre is None:
            raise AppError(404, "NOT_FOUND", "Lab target not found.")
        if str(existing_pre.status) != "active":
            raise AppError(409, "CONFLICT", "Cannot modify a revoked or expired lab target.")

    cand_label = _clean_text(label, field="label", min_len=1, max_len=120) if label is not None else str(existing_pre.label)
    cand_just = (
        _clean_text(justification, field="justification", min_len=1, max_len=500)
        if justification is not None
        else str(existing_pre.justification)
    )
    cand_cidr = raw_cidr if raw_cidr is not None else str(existing_pre.cidr)
    cand_ports = ports if ports is not None else [int(p) for p in existing_pre.ports]
    if expires_at is not None:
        try:
            cand_exp = _require_aware_utc(expires_at, field="expires_at", error_code="LAB_TARGET_INVALID")
        except AppError:
            _audit_lab_rejection(
                engine,
                actor=actor,
                project_id=project_id,
                reason_code="LAB_TARGET_INVALID",
                raw_cidr=cand_cidr,
                ports=cand_ports,
                actor_ip=actor_ip,
                user_agent=user_agent,
                target_id=target_id,
            )
            raise
    else:
        ex_exp = existing_pre.expires_at
        cand_exp = ex_exp.astimezone(timezone.utc) if ex_exp.tzinfo is not None else ex_exp.replace(tzinfo=timezone.utc)

    net, port_set = _validate_lab_or_audit_reject(
        engine,
        actor=actor,
        project_id=project_id,
        raw_cidr=cand_cidr,
        ports=cand_ports,
        expires_at=cand_exp,
        now=now,
        platform_cfg=platform_cfg,
        actor_ip=actor_ip,
        user_agent=user_agent,
        target_id=target_id,
    )

    with engine.begin() as conn:
        acquire_project_access_lock(conn, project_id)
        proj, _ = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=True)
        cur_version = int(proj.target_scope_version)
        if expected_scope_version is not None and cur_version != expected_scope_version:
            raise AppError(
                409,
                "SCOPE_VERSION_CONFLICT",
                f"Scope version conflict: expected {expected_scope_version}, current is {cur_version}.",
            )
        cur_row = conn.execute(
            text(
                """
                SELECT id, project_id, label, cidr, ports, justification, expires_at, status, created_by, created_at, revoked_at
                  FROM public.lab_targets
                 WHERE id = CAST(:tid AS pg_catalog.uuid)
                   AND project_id = CAST(:pid AS pg_catalog.uuid)
                   FOR UPDATE
                """
            ),
            {"tid": str(target_id), "pid": str(project_id)},
        ).one_or_none()
        if cur_row is None:
            raise AppError(404, "NOT_FOUND", "Lab target not found.")
        if str(cur_row.status) != "active":
            raise AppError(409, "CONFLICT", "Cannot modify a revoked or expired lab target.")

        scope_rows = _load_scope_rows(conn, project_id)
        old_lab_rows = _load_active_lab_rows(conn, project_id, now=now)
        scope_rules = _db_rows_to_scope_rules(scope_rows)
        old_labs = _db_rows_to_lab_entries(old_lab_rows, project_id=project_id)

        updated_entry = LabTargetEntry(
            entry_id=str(target_id),
            project_id=str(project_id),
            cidr=net,
            ports=port_set,
            label=cand_label,
            expires_at=cand_exp,
        )
        new_labs = [updated_entry if lt.entry_id == str(target_id) else lt for lt in old_labs]
        if not any(lt.entry_id == str(target_id) for lt in new_labs):
            new_labs.append(updated_entry)

        updated_row = conn.execute(
            text(
                """
                UPDATE public.lab_targets
                   SET label = CAST(:label AS pg_catalog.text),
                       cidr = CAST(:cidr AS pg_catalog.cidr),
                       ports = CAST(:ports AS pg_catalog.int4[]),
                       justification = CAST(:just AS pg_catalog.text),
                       expires_at = CAST(:exp AS pg_catalog.timestamptz)
                 WHERE id = CAST(:tid AS pg_catalog.uuid)
                   AND project_id = CAST(:pid AS pg_catalog.uuid)
                RETURNING id, project_id, label, cidr, ports, justification, expires_at, status, created_by, created_at, revoked_at
                """
            ),
            {
                "label": cand_label,
                "cidr": str(net),
                "ports": sorted(port_set),
                "just": cand_just,
                "exp": cand_exp,
                "tid": str(target_id),
                "pid": str(project_id),
            },
        ).one()

        cls_result = classify_scope_change(scope_rules, scope_rules, old_labs, new_labs)
        if cls_result.classification == "unchanged":
            _audit_or_503(
                conn,
                AuditEventInput(
                    actor_user_id=actor.user_id,
                    actor_role=actor.platform_role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=actor.token_hash,
                    project_id=project_id,
                    action="lab_target.updated",
                    target_resource_type="lab_target",
                    target_resource_id=str(target_id),
                    outcome="success",
                    reason_code="LAB_OVERRIDE",
                    lab_override=True,
                    metadata={"label": cand_label, "classification": "unchanged"},
                ),
            )
            data = _format_lab_target_row(updated_row, now=now)
            data["target_scope_version"] = cur_version
            data["scope_hash"] = cls_result.new_scope_hash
            data["classification"] = "unchanged"
            data["invalidated_authz_count"] = 0
            data["updated_authz_count"] = 0
            return data

        new_version = cur_version + 1
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="lab_target.updated",
                target_resource_type="lab_target",
                target_resource_id=str(target_id),
                outcome="success",
                reason_code="LAB_OVERRIDE",
                lab_override=True,
                metadata={
                    "label": cand_label,
                    "cidr": str(net),
                    "ports": sorted(port_set),
                    "expires_at": cand_exp.isoformat(),
                    "classification": cls_result.classification,
                },
            ),
        )
        invalidated_count, updated_count = _apply_scope_classification(
            conn,
            project_id=project_id,
            actor=actor,
            old_version=cur_version,
            new_version=new_version,
            cls_result=cls_result,
            now=now,
            actor_ip=actor_ip,
            user_agent=user_agent,
            lab_override=True,
        )
        event_type = "scope_invalidated" if cls_result.invalidates_authorizations else "scope_tightened"
        _publish_scope_event(
            rclient,
            project_id=project_id,
            scope_version=new_version,
            scope_hash=cls_result.new_scope_hash,
            payload={
                "type": event_type,
                "project_id": str(project_id),
                "classification": cls_result.classification,
                "scope_version": new_version,
                "scope_hash": cls_result.new_scope_hash,
                "lab_target_id": str(target_id),
            },
        )

    data = _format_lab_target_row(updated_row, now=now)
    data["target_scope_version"] = new_version
    data["scope_hash"] = cls_result.new_scope_hash
    data["classification"] = cls_result.classification
    data["invalidated_authz_count"] = invalidated_count
    data["updated_authz_count"] = updated_count
    return data


def revoke_lab_target(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    target_id: uuid.UUID,
    expected_scope_version: int | None = None,
    actor_ip: str | None = None,
    user_agent: str | None = None,
) -> dict[str, Any]:
    if actor.platform_role != "admin":
        raise AppError(403, "FORBIDDEN", "Administrator access is required.")
    require_fresh_step_up(actor)
    now = utc_now()

    with engine.begin() as conn:
        acquire_project_access_lock(conn, project_id)
        proj, _ = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=True)
        cur_version = int(proj.target_scope_version)
        if expected_scope_version is not None and cur_version != expected_scope_version:
            raise AppError(
                409,
                "SCOPE_VERSION_CONFLICT",
                f"Scope version conflict: expected {expected_scope_version}, current is {cur_version}.",
            )
        cur_row = conn.execute(
            text(
                """
                SELECT id, project_id, label, cidr, ports, justification, expires_at, status, created_by, created_at, revoked_at
                  FROM public.lab_targets
                 WHERE id = CAST(:tid AS pg_catalog.uuid)
                   AND project_id = CAST(:pid AS pg_catalog.uuid)
                   FOR UPDATE
                """
            ),
            {"tid": str(target_id), "pid": str(project_id)},
        ).one_or_none()
        if cur_row is None:
            raise AppError(404, "NOT_FOUND", "Lab target not found.")
        if str(cur_row.status) == "revoked":
            raise AppError(409, "CONFLICT", "Lab target is already revoked.")

        scope_rows = _load_scope_rows(conn, project_id)
        old_lab_rows = _load_active_lab_rows(conn, project_id, now=now)
        scope_rules = _db_rows_to_scope_rules(scope_rows)
        old_labs = _db_rows_to_lab_entries(old_lab_rows, project_id=project_id)
        new_labs = [lt for lt in old_labs if lt.entry_id != str(target_id)]

        revoked_row = conn.execute(
            text(
                """
                UPDATE public.lab_targets
                   SET status = 'revoked',
                       revoked_at = CAST(:now AS pg_catalog.timestamptz)
                 WHERE id = CAST(:tid AS pg_catalog.uuid)
                   AND project_id = CAST(:pid AS pg_catalog.uuid)
                RETURNING id, project_id, label, cidr, ports, justification, expires_at, status, created_by, created_at, revoked_at
                """
            ),
            {"now": now, "tid": str(target_id), "pid": str(project_id)},
        ).one()

        cls_result = classify_scope_change(scope_rules, scope_rules, old_labs, new_labs)
        new_version = cur_version + 1
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="lab_target.revoked",
                target_resource_type="lab_target",
                target_resource_id=str(target_id),
                outcome="success",
                reason_code="LAB_OVERRIDE",
                lab_override=True,
                metadata={
                    "label": str(cur_row.label),
                    "cidr": str(cur_row.cidr),
                    "ports": sorted(int(p) for p in cur_row.ports),
                },
            ),
        )
        invalidated_count, updated_count = _apply_scope_classification(
            conn,
            project_id=project_id,
            actor=actor,
            old_version=cur_version,
            new_version=new_version,
            cls_result=cls_result,
            now=now,
            actor_ip=actor_ip,
            user_agent=user_agent,
            lab_override=True,
        )
        _publish_scope_event(
            rclient,
            project_id=project_id,
            scope_version=new_version,
            scope_hash=cls_result.new_scope_hash,
            payload={
                "type": "scope_tightened",
                "project_id": str(project_id),
                "classification": cls_result.classification,
                "scope_version": new_version,
                "scope_hash": cls_result.new_scope_hash,
                "revoked_lab_target_id": str(target_id),
            },
        )

    data = _format_lab_target_row(revoked_row, now=now)
    data["target_scope_version"] = new_version
    data["scope_hash"] = cls_result.new_scope_hash
    data["classification"] = cls_result.classification
    data["invalidated_authz_count"] = invalidated_count
    data["updated_authz_count"] = updated_count
    return data


def get_project_passthrough(engine: Engine, *, actor: ActiveSession, project_id: uuid.UUID) -> dict[str, Any]:
    with engine.begin() as conn:
        _proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        _require_member_read(actor, project_role)
        rows = _load_passthrough_rows(conn, project_id)
    rules = [_format_passthrough_row(r) for r in rows]
    return {
        "project_id": str(project_id),
        "passthrough_hash": _compute_passthrough_hash(rules),
        "rules": rules,
    }


def update_project_passthrough(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    settings: Settings,
    project_id: uuid.UUID,
    raw_rules: list[dict[str, Any]],
    actor_ip: str | None = None,
    user_agent: str | None = None,
) -> dict[str, Any]:
    if len(raw_rules) > MAX_PASSTHROUGH_RULES:
        raise AppError(422, "VALIDATION_ERROR", f"Maximum of {MAX_PASSTHROUGH_RULES} pass-through rules per project exceeded.")

    platform_cfg = _platform_config_from_settings(settings)

    # First enforce project existence (404) & RBAC (403) & fresh step-up (403 STEP_UP_REQUIRED).
    with engine.begin() as pre_conn:
        _proj, project_role = _load_project_and_role(pre_conn, actor=actor, project_id=project_id, for_update=False)
        _require_scope_writer(actor, project_role)
    require_fresh_step_up(actor)

    compiled_items: list[tuple[str, Any, str]] = []
    seen_keys: set[tuple[bool, str, tuple[int, ...]]] = set()
    for idx, item in enumerate(raw_rules):
        raw_host = item.get("host_pattern")
        raw_ports = item.get("ports")
        raw_just = item.get("justification")
        if not isinstance(raw_host, str) or not isinstance(raw_ports, list):
            raise AppError(422, "VALIDATION_ERROR", f"Pass-through rule {idx}: invalid host_pattern or ports.")
        clean_just = _clean_text(raw_just, field="justification", min_len=1, max_len=500)
        rule_id = str(uuid.uuid4())
        try:
            compiled = compile_passthrough_rule(
                PassthroughRule(rule_id=rule_id, host_pattern=raw_host, ports=tuple(raw_ports))
            )
        except (ScopeViolationError, EgressGuardError) as exc:
            raise AppError(422, "VALIDATION_ERROR", f"Pass-through rule {idx}: {exc.message}") from exc
        try:
            evaluate_hostname_blocklist(compiled.domain, platform_config=platform_cfg)
        except BlockedAddressError as exc:
            raise AppError(403, exc.error_code, exc.message) from exc

        dedup_key = (compiled.is_wildcard, compiled.domain, tuple(sorted(compiled.ports)))
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)
        compiled_items.append((rule_id, compiled, clean_just))

    with engine.begin() as conn:
        acquire_project_access_lock(conn, project_id)
        _proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=True)
        _require_scope_writer(actor, project_role)
        old_rows = _load_passthrough_rows(conn, project_id)
        old_summary = sorted(
            [
                {"host_pattern": str(r.host_pattern), "ports": sorted(int(p) for p in r.ports)}
                for r in old_rows
            ],
            key=lambda d: json.dumps(d, sort_keys=True, separators=(",", ":")),
        )

        conn.execute(
            text("DELETE FROM public.passthrough_rules WHERE project_id = CAST(:pid AS pg_catalog.uuid)"),
            {"pid": str(project_id)},
        )
        for rule_id, compiled, clean_just in compiled_items:
            stored_pattern = f"*.{compiled.domain}" if compiled.is_wildcard else compiled.domain
            conn.execute(
                text(
                    """
                    INSERT INTO public.passthrough_rules (
                        id, project_id, host_pattern, is_wildcard, ports, justification, created_by
                    ) VALUES (
                        CAST(:id AS pg_catalog.uuid),
                        CAST(:pid AS pg_catalog.uuid),
                        CAST(:hp AS pg_catalog.text),
                        CAST(:wc AS pg_catalog.bool),
                        CAST(:ports AS pg_catalog.int4[]),
                        CAST(:just AS pg_catalog.text),
                        CAST(:uid AS pg_catalog.uuid)
                    )
                    """
                ),
                {
                    "id": rule_id,
                    "pid": str(project_id),
                    "hp": stored_pattern,
                    "wc": compiled.is_wildcard,
                    "ports": sorted(compiled.ports),
                    "just": clean_just,
                    "uid": str(actor.user_id),
                },
            )

        new_rows = _load_passthrough_rows(conn, project_id)
        new_formatted = [_format_passthrough_row(r) for r in new_rows]
        new_summary = sorted(
            [{"host_pattern": r["host_pattern"], "ports": r["ports"]} for r in new_formatted],
            key=lambda d: json.dumps(d, sort_keys=True, separators=(",", ":")),
        )
        pt_hash = _compute_passthrough_hash(new_formatted)

        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="passthrough.updated",
                target_resource_type="passthrough_rules",
                target_resource_id=str(project_id),
                outcome="success",
                reason_code="PASSTHROUGH_UPDATED",
                metadata={
                    "old_count": len(old_summary),
                    "new_count": len(new_summary),
                    "passthrough_hash": pt_hash,
                    "before": old_summary,
                    "after": new_summary,
                },
            ),
        )
        _publish_scope_event(
            rclient,
            project_id=project_id,
            passthrough_hash=pt_hash,
            payload={
                "type": "passthrough_updated",
                "project_id": str(project_id),
                "passthrough_hash": pt_hash,
            },
        )

    return {
        "project_id": str(project_id),
        "passthrough_hash": pt_hash,
        "rules": new_formatted,
    }


def load_project_scope_snapshot(
    engine: Engine,
    project_id: uuid.UUID,
    *,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Load canonical scope, active lab targets, pass-through rules, and stop state for egress_guard."""
    current = now or utc_now()
    with engine.begin() as conn:
        set_rls_context(conn, platform_role="admin", project_id=project_id)
        proj = conn.execute(
            text(
                """
                SELECT id, status, target_scope_version, scope_hash
                  FROM public.projects
                 WHERE id = CAST(:pid AS pg_catalog.uuid)
                   AND status <> 'soft_deleted'
                """
            ),
            {"pid": str(project_id)},
        ).one_or_none()
        if proj is None:
            return {
                "exists": False,
                "project_stopped": True,
                "global_stopped": True,
                "target_scope_version": 0,
                "scope_hash": "",
                "scope_rules": (),
                "lab_targets": (),
                "passthrough_rules": (),
                "passthrough_hosts": (),
                "authorizations": (),
            }
        scope_rows = _load_scope_rows(conn, project_id)
        lab_rows = _load_active_lab_rows(conn, project_id, now=current)
        pt_rows = _load_passthrough_rows(conn, project_id)
        authz_rows = conn.execute(
            text(
                """
                SELECT id, status, approved_scope_hash, effective_scope_hash, start_at, expires_at, allowed_modes
                  FROM public.authorizations
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                   AND status = 'active'
                """
            ),
            {"pid": str(project_id)},
        ).all()
        ks_rows = conn.execute(
            text(
                """
                SELECT scope_key, stopped
                  FROM public.kill_switch_state
                 WHERE scope_key IN (:gk, :pk)
                """
            ),
            {"gk": GLOBAL_SCOPE_KEY, "pk": _project_scope_key(project_id)},
        ).all()
    ks_map = {str(r.scope_key): bool(r.stopped) for r in ks_rows}
    scope_rules = tuple(_db_rows_to_scope_rules(scope_rows))
    lab_targets = tuple(_db_rows_to_lab_entries(lab_rows, project_id=project_id))
    pt_rules = tuple(
        PassthroughRule(
            rule_id=str(r.id),
            host_pattern=str(r.host_pattern),
            ports=tuple(int(p) for p in r.ports),
        )
        for r in pt_rows
    )
    pt_hosts = tuple(str(r.host_pattern) for r in pt_rows)
    return {
        "exists": True,
        "project_stopped": ks_map.get(_project_scope_key(project_id), False),
        "global_stopped": ks_map.get(GLOBAL_SCOPE_KEY, False),
        "target_scope_version": int(proj.target_scope_version),
        "scope_hash": compute_scope_hash(scope_rules, lab_targets),
        "scope_rules": scope_rules,
        "lab_targets": lab_targets,
        "passthrough_rules": pt_rules,
        "passthrough_hosts": pt_hosts,
        "authorizations": tuple(
            {
                "authorization_id": str(r.id),
                "status": str(r.status),
                "approved_scope_hash": str(r.approved_scope_hash).strip(),
                "effective_scope_hash": str(r.effective_scope_hash).strip(),
                "start_at": r.start_at.astimezone(timezone.utc) if r.start_at.tzinfo else r.start_at.replace(tzinfo=timezone.utc),
                "expires_at": r.expires_at.astimezone(timezone.utc) if r.expires_at.tzinfo else r.expires_at.replace(tzinfo=timezone.utc),
                "allowed_modes": frozenset(str(m) for m in (r.allowed_modes or ())),
            }
            for r in authz_rows
        ),
    }
