"""Authorization record lifecycle and encrypted evidence management (Task 11).

Reuses Task 10 scope snapshot/classifier helpers and packages/egress_guard directly
(no duplicate URL/scope/IP parser).
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import redis
from sqlalchemy import Connection, Engine, text

from app.config import Settings
from app.db.rls import set_rls_context
from app.schemas.errors import AppError
from app.services.audit import AuditEventInput, append_audit_event
from app.services.projects import _load_project_and_role, acquire_project_access_lock
from app.services.scope import (
    _audit_or_503,
    _clean_text,
    _compile_candidate_scope_rules,
    _db_rows_to_lab_entries,
    _db_rows_to_scope_rules,
    _load_active_lab_rows,
    _load_scope_rows,
    _require_aware_utc,
    _require_member_read,
)
from app.services.sessions import ActiveSession, WS_REVOCATION_CHANNEL, require_fresh_step_up, utc_now
from app.storage.evidence import (
    MAX_EVIDENCE_FILES_PER_AUTHZ,
    delete_evidence_blob_if_exists,
    get_or_create_project_dek,
    load_project_dek,
    read_encrypted_evidence_blob,
    sanitize_evidence_filename,
    verify_evidence_magic_bytes,
    write_encrypted_evidence_blob,
)
from app.workers.authz_expiry import AUTHZ_EVENTS_CHANNEL

from egress_guard import classify_scope_change, compute_scope_hash

ALLOWED_AUTHZ_MODES = frozenset({"proxy", "repeater_manual"})
_SUBMIT_PROJECT_ROLES = frozenset({"project_owner", "tester"})
_APPROVE_PROJECT_ROLES = frozenset({"project_owner"})
_EVIDENCE_DOWNLOAD_ROLES = frozenset({"project_owner", "tester"})


def _publish_authz_event(rclient: redis.Redis, payload: dict[str, Any]) -> None:
    raw = json.dumps(payload, separators=(",", ":"))
    try:
        rclient.publish(AUTHZ_EVENTS_CHANNEL, raw)
        rclient.publish(WS_REVOCATION_CHANNEL, raw)
    except Exception as exc:
        raise AppError(
            503,
            "SERVICE_UNAVAILABLE",
            "Authorization event broadcast channel is temporarily unavailable.",
            retryable=True,
        ) from exc


def _require_authz_read(actor: ActiveSession, project_role: str | None) -> None:
    # Auditors may read authorization metadata (SPEC.md §4.1 / §4.2).
    if actor.platform_role in {"admin", "auditor"}:
        return
    _require_member_read(actor, project_role)


def _require_authz_submitter(actor: ActiveSession, project_role: str | None) -> None:
    if actor.platform_role == "admin":
        return
    if project_role in _SUBMIT_PROJECT_ROLES:
        return
    raise AppError(403, "FORBIDDEN", "Only Administrators, Project Owners, or Testers can submit authorizations.")


def _require_authz_approver(actor: ActiveSession, project_role: str | None) -> None:
    if actor.platform_role == "admin":
        return
    if project_role in _APPROVE_PROJECT_ROLES:
        return
    raise AppError(403, "FORBIDDEN", "Only Administrators or the Project Owner can approve, reject, or revoke authorizations.")


def _require_evidence_downloader(actor: ActiveSession, project_role: str | None) -> None:
    if actor.platform_role == "admin":
        return
    if project_role in _EVIDENCE_DOWNLOAD_ROLES:
        return
    raise AppError(403, "FORBIDDEN", "Only Administrators, Project Owners, or Testers can download evidence files.")


def _validate_modes(raw_modes: list[str]) -> list[str]:
    if not raw_modes:
        raise AppError(422, "VALIDATION_ERROR", "allowed_modes must specify at least one mode.")
    seen: set[str] = set()
    for m in raw_modes:
        if not isinstance(m, str) or m not in ALLOWED_AUTHZ_MODES:
            raise AppError(422, "VALIDATION_ERROR", f"Unsupported authorization mode: {m!r}.")
        seen.add(m)
    return sorted(seen)


def _validate_external_authorizer(raw: dict[str, str] | None) -> dict[str, str] | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise AppError(422, "VALIDATION_ERROR", "external_authorizer must be an object.")
    allowed_keys = {"name", "org", "reference"}
    extra = set(raw.keys()) - allowed_keys
    if extra:
        raise AppError(422, "VALIDATION_ERROR", f"Unexpected external_authorizer fields: {sorted(extra)}.")
    cleaned: dict[str, str] = {}
    for key in ("name", "org", "reference"):
        val = raw.get(key)
        if val is not None:
            cleaned[key] = _clean_text(val, field=f"external_authorizer.{key}", min_len=1, max_len=200)
    return cleaned or None


def _count_eligible_approvers(conn: Connection, project_id: uuid.UUID) -> int:
    """Count distinct active users who are platform Admins or Project Owners of project_id."""
    return int(
        conn.execute(
            text(
                """
                SELECT count(DISTINCT u.id)
                  FROM public.users u
                  LEFT JOIN public.project_members pm
                    ON pm.user_id = u.id
                   AND pm.project_id = CAST(:pid AS pg_catalog.uuid)
                   AND pm.role = 'project_owner'
                 WHERE u.status = 'active'
                   AND (u.platform_role = 'admin' OR pm.user_id IS NOT NULL)
                """
            ),
            {"pid": str(project_id)},
        ).scalar_one()
    )


def _load_evidence_rows(conn: Connection, project_id: uuid.UUID, authz_ids: list[uuid.UUID]) -> dict[str, list[Any]]:
    if not authz_ids:
        return {}
    rows = conn.execute(
        text(
            """
            SELECT id, authorization_id, original_filename, mime_type, size_bytes, sha256_hex, uploaded_by, uploaded_at
              FROM public.authorization_evidence
             WHERE project_id = CAST(:pid AS pg_catalog.uuid)
               AND authorization_id = ANY(CAST(:aids AS pg_catalog.uuid[]))
             ORDER BY uploaded_at ASC, id ASC
            """
        ),
        {"pid": str(project_id), "aids": [str(a) for a in authz_ids]},
    ).all()
    grouped: dict[str, list[Any]] = {}
    for r in rows:
        grouped.setdefault(str(r.authorization_id), []).append(r)
    return grouped


def _format_evidence_row(r: Any) -> dict[str, Any]:
    return {
        "evidence_id": str(r.id),
        "original_filename": str(r.original_filename),
        "mime_type": str(r.mime_type),
        "size_bytes": int(r.size_bytes),
        "sha256_hex": str(r.sha256_hex).strip(),
        "uploaded_by": str(r.uploaded_by),
        "uploaded_at": r.uploaded_at.astimezone(timezone.utc).isoformat()
        if r.uploaded_at.tzinfo
        else r.uploaded_at.replace(tzinfo=timezone.utc).isoformat(),
    }


def _format_authz(
    row: Any,
    evidence_rows: list[Any],
    *,
    now: datetime,
    include_evidence_details: bool = True,
) -> dict[str, Any]:
    start_utc = row.start_at.astimezone(timezone.utc) if row.start_at.tzinfo else row.start_at.replace(tzinfo=timezone.utc)
    exp_utc = row.expires_at.astimezone(timezone.utc) if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=timezone.utc)
    stored_status = str(row.status)
    effective_status = "expired" if (stored_status == "active" and exp_utc <= now) else stored_status
    remaining = exp_utc - now
    data: dict[str, Any] = {
        "authorization_id": str(row.id),
        "project_id": str(row.project_id),
        "target": list(row.target_canonical) if isinstance(row.target_canonical, list) else row.target_canonical,
        "approved_scope_version": int(row.approved_scope_version),
        "approved_scope_hash": str(row.approved_scope_hash).strip(),
        "effective_scope_version": int(row.effective_scope_version),
        "effective_scope_hash": str(row.effective_scope_hash).strip(),
        "requester_id": str(row.requester_id),
        "requester_role": str(row.requester_role),
        "approver_id": str(row.approver_id) if row.approver_id is not None else None,
        "approver_email": str(row.approver_email) if row.approver_email is not None else None,
        "approver_role": str(row.approver_role) if row.approver_role is not None else None,
        "external_authorizer": row.external_authorizer,
        "start_at": start_utc.isoformat(),
        "expires_at": exp_utc.isoformat(),
        "allowed_modes": [str(m) for m in (row.allowed_modes or ())],
        "status": stored_status,
        "effective_status": effective_status,
        "expiring_7d": bool(effective_status == "active" and timedelta(0) < remaining <= timedelta(days=7)),
        "expiring_24h": bool(effective_status == "active" and timedelta(0) < remaining <= timedelta(hours=24)),
        "revoked_at": row.revoked_at.astimezone(timezone.utc).isoformat() if row.revoked_at is not None else None,
        "revoked_by": str(row.revoked_by) if row.revoked_by is not None else None,
        "revocation_reason": str(row.revocation_reason) if row.revocation_reason is not None else None,
        "invalidated_at": row.invalidated_at.astimezone(timezone.utc).isoformat() if row.invalidated_at is not None else None,
        "invalidation_reason": str(row.invalidation_reason) if row.invalidation_reason is not None else None,
        "superseded_by_id": str(row.superseded_by_id) if row.superseded_by_id is not None else None,
        "evidence_count": len(evidence_rows),
        "created_at": row.created_at.astimezone(timezone.utc).isoformat(),
    }
    if include_evidence_details:
        data["evidence"] = [_format_evidence_row(er) for er in evidence_rows]
    return data


def _serialize_target_rules(compiled_pairs: list[tuple[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "rule_type": c.effect,
            "scheme": "any" if c.scheme is None else c.scheme,
            "host_pattern": c.normalized_pattern,
            "ports": list(c.ports),
            "path_prefix": c.path_prefix,
        }
        for _, c in compiled_pairs
    ]


def list_project_authorizations(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
) -> list[dict[str, Any]]:
    now = utc_now()
    with engine.begin() as conn:
        _proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        _require_authz_read(actor, project_role)
        rows = conn.execute(
            text(
                """
                SELECT *
                  FROM public.authorizations
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                 ORDER BY created_at DESC, id ASC
                """
            ),
            {"pid": str(project_id)},
        ).all()
        # Auditor RLS intentionally hides authorization_evidence rows; count stays metadata-safe.
        if actor.platform_role == "auditor":
            ev_map: dict[str, list[Any]] = {}
            include_ev = False
        else:
            ev_map = _load_evidence_rows(conn, project_id, [r.id for r in rows])
            include_ev = True
    return [_format_authz(r, ev_map.get(str(r.id), []), now=now, include_evidence_details=include_ev) for r in rows]


def get_project_authorization(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    authz_id: uuid.UUID,
) -> dict[str, Any]:
    now = utc_now()
    with engine.begin() as conn:
        _proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        _require_authz_read(actor, project_role)
        row = conn.execute(
            text(
                """
                SELECT *
                  FROM public.authorizations
                 WHERE id = CAST(:aid AS pg_catalog.uuid)
                   AND project_id = CAST(:pid AS pg_catalog.uuid)
                """
            ),
            {"aid": str(authz_id), "pid": str(project_id)},
        ).one_or_none()
        if row is None:
            raise AppError(404, "NOT_FOUND", "Authorization record not found.")
        if actor.platform_role == "auditor":
            ev_rows: list[Any] = []
            include_ev = False
        else:
            ev_rows = _load_evidence_rows(conn, project_id, [authz_id]).get(str(authz_id), [])
            include_ev = True
    return _format_authz(row, ev_rows, now=now, include_evidence_details=include_ev)


def submit_authorization(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    raw_target: list[dict[str, Any]],
    start_at: datetime,
    expires_at: datetime,
    allowed_modes: list[str],
    external_authorizer: dict[str, str] | None = None,
    actor_ip: str | None = None,
    user_agent: str | None = None,
) -> dict[str, Any]:
    now = utc_now()
    with engine.begin() as conn:
        acquire_project_access_lock(conn, project_id)
        proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        _require_authz_submitter(actor, project_role)

        start_utc = _require_aware_utc(start_at, field="start_at", error_code="VALIDATION_ERROR")
        exp_utc = _require_aware_utc(expires_at, field="expires_at", error_code="VALIDATION_ERROR")
        if exp_utc <= start_utc:
            raise AppError(422, "VALIDATION_ERROR", "expires_at must be strictly after start_at.")
        if exp_utc <= now:
            raise AppError(422, "VALIDATION_ERROR", "expires_at must be in the future (UTC).")
        max_days = int(proj.max_authz_days)
        if (exp_utc - start_utc) > timedelta(days=max_days):
            raise AppError(422, "VALIDATION_ERROR", f"Authorization window cannot exceed {max_days} days.")

        modes = _validate_modes(allowed_modes)
        ext_authz = _validate_external_authorizer(external_authorizer)

        if not raw_target:
            raise AppError(422, "VALIDATION_ERROR", "Authorization target must specify at least one rule.")
        compiled_pairs = _compile_candidate_scope_rules(raw_target)
        if not compiled_pairs:
            raise AppError(422, "VALIDATION_ERROR", "Authorization target must specify at least one rule.")
        target_compiled = [c for _, c in compiled_pairs]

        scope_rows = _load_scope_rows(conn, project_id)
        lab_rows = _load_active_lab_rows(conn, project_id, now=now)
        if not scope_rows:
            raise AppError(422, "EMPTY_SCOPE", "Project must define target scope rules before submitting an authorization.")

        project_rules = _db_rows_to_scope_rules(scope_rows)
        active_labs = _db_rows_to_lab_entries(lab_rows, project_id=project_id)
        subset_check = classify_scope_change(project_rules, target_compiled, active_labs, active_labs)
        if subset_check.classification not in {"unchanged", "tightening"}:
            raise AppError(
                422,
                "TARGET_OUTSIDE_PROJECT_SCOPE",
                "Authorization target must be equal to or a provable strict subset of the current project scope.",
            )

        cur_ver = int(proj.target_scope_version)
        cur_hash = compute_scope_hash(project_rules, active_labs)
        aid = uuid.uuid4()
        requester_role = "admin" if actor.platform_role == "admin" else str(project_role)
        target_json = _serialize_target_rules(compiled_pairs)

        row = conn.execute(
            text(
                """
                INSERT INTO public.authorizations (
                    id, project_id, target_canonical,
                    approved_scope_version, approved_scope_hash,
                    effective_scope_version, effective_scope_hash,
                    requester_id, requester_role, external_authorizer,
                    start_at, expires_at, allowed_modes, status
                ) VALUES (
                    CAST(:id AS pg_catalog.uuid),
                    CAST(:pid AS pg_catalog.uuid),
                    CAST(:target AS pg_catalog.jsonb),
                    CAST(:sver AS pg_catalog.int4),
                    CAST(:shash AS pg_catalog.bpchar),
                    CAST(:sver AS pg_catalog.int4),
                    CAST(:shash AS pg_catalog.bpchar),
                    CAST(:uid AS pg_catalog.uuid),
                    CAST(:urole AS pg_catalog.text),
                    CAST(:ext AS pg_catalog.jsonb),
                    CAST(:start_at AS pg_catalog.timestamptz),
                    CAST(:expires_at AS pg_catalog.timestamptz),
                    CAST(:modes AS pg_catalog.text[]),
                    'pending'
                )
                RETURNING *
                """
            ),
            {
                "id": str(aid),
                "pid": str(project_id),
                "target": json.dumps(target_json, separators=(",", ":")),
                "sver": cur_ver,
                "shash": cur_hash,
                "uid": str(actor.user_id),
                "urole": requester_role,
                "ext": json.dumps(ext_authz, separators=(",", ":")) if ext_authz is not None else None,
                "start_at": start_utc,
                "expires_at": exp_utc,
                "modes": modes,
            },
        ).one()

        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="authz.submitted",
                target_resource_type="authorization",
                target_resource_id=str(aid),
                outcome="success",
                reason_code="SUBMITTED",
                metadata={
                    "scope_version": cur_ver,
                    "scope_hash": cur_hash,
                    "allowed_modes": modes,
                    "start_at": start_utc.isoformat(),
                    "expires_at": exp_utc.isoformat(),
                    "target_rule_count": len(target_json),
                },
            ),
        )
    return _format_authz(row, [], now=now, include_evidence_details=True)


def authorize_evidence_upload_target(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    authz_id: uuid.UUID,
) -> None:
    """Fail-closed pre-check before reading a multipart evidence stream."""
    with engine.begin() as pre_conn:
        _proj, project_role = _load_project_and_role(pre_conn, actor=actor, project_id=project_id, for_update=False)
        _require_authz_submitter(actor, project_role)
        authz_pre = pre_conn.execute(
            text(
                """
                SELECT id, requester_id, status
                  FROM public.authorizations
                 WHERE id = CAST(:aid AS pg_catalog.uuid)
                   AND project_id = CAST(:pid AS pg_catalog.uuid)
                """
            ),
            {"aid": str(authz_id), "pid": str(project_id)},
        ).one_or_none()
        if authz_pre is None:
            raise AppError(404, "NOT_FOUND", "Authorization record not found.")
        if authz_pre.requester_id != actor.user_id:
            raise AppError(403, "FORBIDDEN", "Only the authorization submitter can upload evidence while pending.")
        if str(authz_pre.status) != "pending":
            raise AppError(409, "CONFLICT", "Evidence can only be added while the authorization is pending.")


def upload_authorization_evidence(
    engine: Engine,
    *,
    settings: Settings,
    actor: ActiveSession,
    project_id: uuid.UUID,
    authz_id: uuid.UUID,
    filename: str,
    content: bytes,
    declared_content_type: str | None = None,
    actor_ip: str | None = None,
    user_agent: str | None = None,
) -> dict[str, Any]:
    authorize_evidence_upload_target(engine, actor=actor, project_id=project_id, authz_id=authz_id)

    clean_name = sanitize_evidence_filename(filename)
    mime_type = verify_evidence_magic_bytes(content, filename=clean_name, declared_content_type=declared_content_type)
    sha256_hex = hashlib.sha256(content).hexdigest()
    evidence_id = uuid.uuid4()
    storage_key = uuid.uuid4()
    written_blob: Path | None = None

    try:
        with engine.begin() as conn:
            acquire_project_access_lock(conn, project_id)
            _proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
            _require_authz_submitter(actor, project_role)
            # Serialized by acquire_project_access_lock above (Tester lacks UPDATE RLS policy on authorizations).
            authz_row = conn.execute(
                text(
                    """
                    SELECT id, requester_id, status
                      FROM public.authorizations
                     WHERE id = CAST(:aid AS pg_catalog.uuid)
                       AND project_id = CAST(:pid AS pg_catalog.uuid)
                    """
                ),
                {"aid": str(authz_id), "pid": str(project_id)},
            ).one_or_none()
            if authz_row is None:
                raise AppError(404, "NOT_FOUND", "Authorization record not found.")
            if authz_row.requester_id != actor.user_id:
                raise AppError(403, "FORBIDDEN", "Only the authorization submitter can upload evidence while pending.")
            if str(authz_row.status) != "pending":
                raise AppError(409, "CONFLICT", "Evidence can only be added while the authorization is pending.")

            cnt = int(
                conn.execute(
                    text(
                        """
                        SELECT count(*)
                          FROM public.authorization_evidence
                         WHERE authorization_id = CAST(:aid AS pg_catalog.uuid)
                           AND project_id = CAST(:pid AS pg_catalog.uuid)
                        """
                    ),
                    {"aid": str(authz_id), "pid": str(project_id)},
                ).scalar_one()
            )
            if cnt >= MAX_EVIDENCE_FILES_PER_AUTHZ:
                raise AppError(
                    422,
                    "EVIDENCE_LIMIT_EXCEEDED",
                    f"Maximum of {MAX_EVIDENCE_FILES_PER_AUTHZ} evidence files per authorization exceeded.",
                )

            key_id, dek = get_or_create_project_dek(conn, settings.kek, project_id)
            written_blob = write_encrypted_evidence_blob(
                settings.evidence_storage_dir,
                project_id=project_id,
                authz_id=authz_id,
                evidence_id=evidence_id,
                storage_key=storage_key,
                sha256_hex=sha256_hex,
                dek=dek,
                plaintext=content,
            )

            ev_row = conn.execute(
                text(
                    """
                    INSERT INTO public.authorization_evidence (
                        id, authorization_id, project_id, storage_key,
                        original_filename, mime_type, size_bytes, sha256_hex,
                        key_id, uploaded_by
                    ) VALUES (
                        CAST(:id AS pg_catalog.uuid),
                        CAST(:aid AS pg_catalog.uuid),
                        CAST(:pid AS pg_catalog.uuid),
                        CAST(:skey AS pg_catalog.uuid),
                        CAST(:fname AS pg_catalog.text),
                        CAST(:mime AS pg_catalog.text),
                        CAST(:sz AS pg_catalog.int8),
                        CAST(:sha AS pg_catalog.bpchar),
                        CAST(:kid AS pg_catalog.text),
                        CAST(:uid AS pg_catalog.uuid)
                    )
                    RETURNING id, authorization_id, original_filename, mime_type, size_bytes, sha256_hex, uploaded_by, uploaded_at
                    """
                ),
                {
                    "id": str(evidence_id),
                    "aid": str(authz_id),
                    "pid": str(project_id),
                    "skey": str(storage_key),
                    "fname": clean_name,
                    "mime": mime_type,
                    "sz": len(content),
                    "sha": sha256_hex,
                    "kid": key_id,
                    "uid": str(actor.user_id),
                },
            ).one()

            _audit_or_503(
                conn,
                AuditEventInput(
                    actor_user_id=actor.user_id,
                    actor_role=actor.platform_role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=actor.token_hash,
                    project_id=project_id,
                    action="authz.evidence_uploaded",
                    target_resource_type="authorization_evidence",
                    target_resource_id=str(evidence_id),
                    outcome="success",
                    reason_code="EVIDENCE_UPLOADED",
                    metadata={
                        "authorization_id": str(authz_id),
                        "original_filename": clean_name,
                        "mime_type": mime_type,
                        "size_bytes": len(content),
                        "sha256_hex": sha256_hex,
                    },
                ),
            )
    except Exception:
        delete_evidence_blob_if_exists(written_blob)
        raise

    return _format_evidence_row(ev_row)


def download_authorization_evidence(
    engine: Engine,
    *,
    settings: Settings,
    actor: ActiveSession,
    project_id: uuid.UUID,
    authz_id: uuid.UUID,
    evidence_id: uuid.UUID,
    actor_ip: str | None = None,
    user_agent: str | None = None,
) -> tuple[bytes, str, str]:
    """Decrypt and return (plaintext, mime_type, filename) after RBAC and audit logging."""
    with engine.begin() as conn:
        _proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=False)
        _require_evidence_downloader(actor, project_role)
        row = conn.execute(
            text(
                """
                SELECT id, authorization_id, project_id, storage_key, original_filename, mime_type, sha256_hex, key_id
                  FROM public.authorization_evidence
                 WHERE id = CAST(:eid AS pg_catalog.uuid)
                   AND authorization_id = CAST(:aid AS pg_catalog.uuid)
                   AND project_id = CAST(:pid AS pg_catalog.uuid)
                """
            ),
            {"eid": str(evidence_id), "aid": str(authz_id), "pid": str(project_id)},
        ).one_or_none()
        if row is None:
            raise AppError(404, "NOT_FOUND", "Evidence file not found.")

        dek = load_project_dek(conn, settings.kek, project_id, str(row.key_id))
        plaintext = read_encrypted_evidence_blob(
            settings.evidence_storage_dir,
            project_id=project_id,
            authz_id=authz_id,
            evidence_id=evidence_id,
            storage_key=row.storage_key,
            sha256_hex=str(row.sha256_hex).strip(),
            dek=dek,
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
                action="authz.evidence_downloaded",
                target_resource_type="authorization_evidence",
                target_resource_id=str(evidence_id),
                outcome="success",
                reason_code="EVIDENCE_DOWNLOADED",
                metadata={
                    "authorization_id": str(authz_id),
                    "mime_type": str(row.mime_type),
                    "sha256_hex": str(row.sha256_hex).strip(),
                },
            ),
        )
    return plaintext, str(row.mime_type), str(row.original_filename)


def approve_authorization(
    engine: Engine,
    rclient: redis.Redis,
    *,
    settings: Settings,
    actor: ActiveSession,
    project_id: uuid.UUID,
    authz_id: uuid.UUID,
    expected_scope_version: int | None = None,
    expected_scope_hash: str | None = None,
    external_authorizer: dict[str, str] | None = None,
    actor_ip: str | None = None,
    user_agent: str | None = None,
) -> dict[str, Any]:
    now = utc_now()
    ext_authz = _validate_external_authorizer(external_authorizer)
    expired_before_approval = False

    with engine.begin() as conn:
        acquire_project_access_lock(conn, project_id)
        proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=True)
        _require_authz_approver(actor, project_role)
        require_fresh_step_up(actor)

        row = conn.execute(
            text(
                """
                SELECT *
                  FROM public.authorizations
                 WHERE id = CAST(:aid AS pg_catalog.uuid)
                   AND project_id = CAST(:pid AS pg_catalog.uuid)
                   FOR UPDATE
                """
            ),
            {"aid": str(authz_id), "pid": str(project_id)},
        ).one_or_none()
        if row is None:
            raise AppError(404, "NOT_FOUND", "Authorization record not found.")
        if str(row.status) != "pending":
            raise AppError(409, "CONFLICT", f"Authorization cannot be approved from status '{row.status}'.")

        exp_utc = row.expires_at.astimezone(timezone.utc) if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=timezone.utc)
        if exp_utc <= now:
            conn.execute(
                text(
                    """
                    UPDATE public.authorizations
                       SET status = 'expired',
                           invalidated_at = CAST(:now AS pg_catalog.timestamptz),
                           invalidation_reason = 'AUTHZ_EXPIRED'
                     WHERE id = CAST(:aid AS pg_catalog.uuid)
                    """
                ),
                {"now": now, "aid": str(authz_id)},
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
                    action="authz.expired",
                    target_resource_type="authorization",
                    target_resource_id=str(authz_id),
                    outcome="denied",
                    reason_code="AUTHZ_EXPIRED",
                    metadata={"expired_at": exp_utc.isoformat()},
                ),
            )
            expired_before_approval = True
        else:
            ev_count = int(
                conn.execute(
                    text(
                        """
                        SELECT count(*)
                          FROM public.authorization_evidence
                         WHERE authorization_id = CAST(:aid AS pg_catalog.uuid)
                           AND project_id = CAST(:pid AS pg_catalog.uuid)
                        """
                    ),
                    {"aid": str(authz_id), "pid": str(project_id)},
                ).scalar_one()
            )
            if ev_count < 1:
                raise AppError(422, "EVIDENCE_REQUIRED", "At least one verified evidence file is required before approval.")

            scope_rows = _load_scope_rows(conn, project_id)
            lab_rows = _load_active_lab_rows(conn, project_id, now=now)
            cur_ver = int(proj.target_scope_version)
            cur_hash = compute_scope_hash(
                _db_rows_to_scope_rules(scope_rows),
                _db_rows_to_lab_entries(lab_rows, project_id=project_id),
            )
            if (
                cur_ver != int(row.approved_scope_version)
                or cur_hash != str(row.approved_scope_hash).strip()
                or (expected_scope_version is not None and cur_ver != expected_scope_version)
                or (expected_scope_hash is not None and cur_hash != expected_scope_hash.strip().lower())
            ):
                raise AppError(
                    409,
                    "SCOPE_CHANGED_DURING_APPROVAL",
                    "Project scope changed since submission; submit a new authorization against the current scope.",
                )

            eligible_count = _count_eligible_approvers(conn, project_id)
            self_approved = False
            if row.requester_id == actor.user_id:
                if eligible_count >= 2:
                    raise AppError(
                        403,
                        "SELF_APPROVAL_FORBIDDEN",
                        "Self-approval is forbidden when two or more eligible approvers exist.",
                    )
                if not settings.allow_single_approver_self_approval:
                    raise AppError(
                        403,
                        "SELF_APPROVAL_FORBIDDEN",
                        "Self-approval is disabled by policy.",
                    )
                self_approved = True

            approver_email = str(
                conn.execute(
                    text("SELECT email FROM public.users WHERE id = CAST(:uid AS pg_catalog.uuid)"),
                    {"uid": str(actor.user_id)},
                ).scalar_one()
            )
            approver_role = "admin" if actor.platform_role == "admin" else str(project_role)
            merged_ext = ext_authz if ext_authz is not None else row.external_authorizer

            updated = conn.execute(
                text(
                    """
                    UPDATE public.authorizations
                       SET status = 'active',
                           approver_id = CAST(:uid AS pg_catalog.uuid),
                           approver_email = CAST(:email AS pg_catalog.text),
                           approver_role = CAST(:role AS pg_catalog.text),
                           external_authorizer = CAST(:ext AS pg_catalog.jsonb)
                     WHERE id = CAST(:aid AS pg_catalog.uuid)
                       AND project_id = CAST(:pid AS pg_catalog.uuid)
                    RETURNING *
                    """
                ),
                {
                    "uid": str(actor.user_id),
                    "email": approver_email,
                    "role": approver_role,
                    "ext": json.dumps(merged_ext, separators=(",", ":")) if merged_ext is not None else None,
                    "aid": str(authz_id),
                    "pid": str(project_id),
                },
            ).one()

            _audit_or_503(
                conn,
                AuditEventInput(
                    actor_user_id=actor.user_id,
                    actor_role=actor.platform_role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=actor.token_hash,
                    project_id=project_id,
                    action="authz.approved",
                    target_resource_type="authorization",
                    target_resource_id=str(authz_id),
                    outcome="success",
                    reason_code="SELF_APPROVED_SINGLE_APPROVER" if self_approved else "APPROVED",
                    metadata={
                        "scope_version": cur_ver,
                        "scope_hash": cur_hash,
                        "eligible_approvers": eligible_count,
                        "self_approved_single_approver": self_approved,
                        "evidence_count": ev_count,
                    },
                ),
            )
            _publish_authz_event(
                rclient,
                {
                    "type": "authz_approved",
                    "project_id": str(project_id),
                    "authorization_id": str(authz_id),
                    "scope_hash": cur_hash,
                },
            )
            ev_rows = _load_evidence_rows(conn, project_id, [authz_id]).get(str(authz_id), [])

    if expired_before_approval:
        raise AppError(409, "AUTHZ_EXPIRED", "Authorization expired before approval and cannot be activated.")
    return _format_authz(updated, ev_rows, now=now, include_evidence_details=True)


def reject_authorization(
    engine: Engine,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    authz_id: uuid.UUID,
    reason: str,
    actor_ip: str | None = None,
    user_agent: str | None = None,
) -> dict[str, Any]:
    now = utc_now()
    clean_reason = _clean_text(reason, field="reason", min_len=1, max_len=500)
    with engine.begin() as conn:
        acquire_project_access_lock(conn, project_id)
        _proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=True)
        _require_authz_approver(actor, project_role)
        require_fresh_step_up(actor)

        row = conn.execute(
            text(
                """
                SELECT *
                  FROM public.authorizations
                 WHERE id = CAST(:aid AS pg_catalog.uuid)
                   AND project_id = CAST(:pid AS pg_catalog.uuid)
                   FOR UPDATE
                """
            ),
            {"aid": str(authz_id), "pid": str(project_id)},
        ).one_or_none()
        if row is None:
            raise AppError(404, "NOT_FOUND", "Authorization record not found.")
        if str(row.status) != "pending":
            raise AppError(409, "CONFLICT", f"Authorization cannot be rejected from status '{row.status}'.")

        approver_email = str(
            conn.execute(
                text("SELECT email FROM public.users WHERE id = CAST(:uid AS pg_catalog.uuid)"),
                {"uid": str(actor.user_id)},
            ).scalar_one()
        )
        approver_role = "admin" if actor.platform_role == "admin" else str(project_role)
        updated = conn.execute(
            text(
                """
                UPDATE public.authorizations
                   SET status = 'rejected',
                       approver_id = CAST(:uid AS pg_catalog.uuid),
                       approver_email = CAST(:email AS pg_catalog.text),
                       approver_role = CAST(:role AS pg_catalog.text),
                       invalidated_at = CAST(:now AS pg_catalog.timestamptz),
                       invalidation_reason = CAST(:reason AS pg_catalog.text)
                 WHERE id = CAST(:aid AS pg_catalog.uuid)
                   AND project_id = CAST(:pid AS pg_catalog.uuid)
                RETURNING *
                """
            ),
            {
                "uid": str(actor.user_id),
                "email": approver_email,
                "role": approver_role,
                "now": now,
                "reason": clean_reason,
                "aid": str(authz_id),
                "pid": str(project_id),
            },
        ).one()
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="authz.rejected",
                target_resource_type="authorization",
                target_resource_id=str(authz_id),
                outcome="success",
                reason_code="REJECTED",
                metadata={"reason": clean_reason},
            ),
        )
        ev_rows = _load_evidence_rows(conn, project_id, [authz_id]).get(str(authz_id), [])
    return _format_authz(updated, ev_rows, now=now, include_evidence_details=True)


def revoke_authorization(
    engine: Engine,
    rclient: redis.Redis,
    *,
    actor: ActiveSession,
    project_id: uuid.UUID,
    authz_id: uuid.UUID,
    reason: str,
    actor_ip: str | None = None,
    user_agent: str | None = None,
) -> dict[str, Any]:
    now = utc_now()
    clean_reason = _clean_text(reason, field="reason", min_len=1, max_len=500)
    with engine.begin() as conn:
        acquire_project_access_lock(conn, project_id)
        _proj, project_role = _load_project_and_role(conn, actor=actor, project_id=project_id, for_update=True)
        _require_authz_approver(actor, project_role)
        require_fresh_step_up(actor)

        row = conn.execute(
            text(
                """
                SELECT *
                  FROM public.authorizations
                 WHERE id = CAST(:aid AS pg_catalog.uuid)
                   AND project_id = CAST(:pid AS pg_catalog.uuid)
                   FOR UPDATE
                """
            ),
            {"aid": str(authz_id), "pid": str(project_id)},
        ).one_or_none()
        if row is None:
            raise AppError(404, "NOT_FOUND", "Authorization record not found.")
        if str(row.status) not in {"pending", "active"}:
            raise AppError(409, "CONFLICT", f"Authorization cannot be revoked from status '{row.status}'.")

        updated = conn.execute(
            text(
                """
                UPDATE public.authorizations
                   SET status = 'revoked',
                       revoked_at = CAST(:now AS pg_catalog.timestamptz),
                       revoked_by = CAST(:uid AS pg_catalog.uuid),
                       revocation_reason = CAST(:reason AS pg_catalog.text)
                 WHERE id = CAST(:aid AS pg_catalog.uuid)
                   AND project_id = CAST(:pid AS pg_catalog.uuid)
                RETURNING *
                """
            ),
            {"now": now, "uid": str(actor.user_id), "reason": clean_reason, "aid": str(authz_id), "pid": str(project_id)},
        ).one()
        _audit_or_503(
            conn,
            AuditEventInput(
                actor_user_id=actor.user_id,
                actor_role=actor.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=actor.token_hash,
                project_id=project_id,
                action="authz.revoked",
                target_resource_type="authorization",
                target_resource_id=str(authz_id),
                outcome="success",
                reason_code="REVOKED",
                metadata={"previous_status": str(row.status), "reason": clean_reason},
            ),
        )
        _publish_authz_event(
            rclient,
            {
                "type": "authz_revoked",
                "project_id": str(project_id),
                "authorization_id": str(authz_id),
            },
        )
        ev_rows = _load_evidence_rows(conn, project_id, [authz_id]).get(str(authz_id), [])
    return _format_authz(updated, ev_rows, now=now, include_evidence_details=True)
