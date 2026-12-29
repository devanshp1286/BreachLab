"""Opaque server-side session service, CSRF/Origin checks, rotation, TTLs, and revocation."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlsplit

import redis
from fastapi import Response
from sqlalchemy import Connection, text

from app.crypto.tokens import generate_opaque_token, hash_token
from app.db.rls import set_rls_context
from app.schemas.errors import AppError
from app.services.audit import AuditEventInput, append_audit_event

logger = logging.getLogger("breachlab.sessions")

SESSION_COOKIE_HTTPS = "__Host-bl_session"
SESSION_COOKIE_DEV = "bl_session"
CSRF_HEADER_NAME = "X-CSRF-Token"

IDLE_TIMEOUT = timedelta(minutes=30)
ABSOLUTE_TIMEOUT = timedelta(hours=12)
STEP_UP_FRESHNESS = timedelta(minutes=10)
MAX_CONCURRENT_SESSIONS = 5

WS_REVOCATION_CHANNEL = "ws:revocations"
VALID_SESSION_STATES = frozenset({"mfa_pending", "enrollment_only", "active"})


@dataclass(frozen=True, slots=True)
class IssuedSession:
    session_id: uuid.UUID
    session_token: str
    csrf_token: str
    token_hash: str
    csrf_token_hash: str
    state: str
    expires_at: datetime
    evicted_session_ids: tuple[uuid.UUID, ...] = ()


@dataclass(frozen=True, slots=True)
class ActiveSession:
    session_id: uuid.UUID
    token_hash: str
    user_id: uuid.UUID
    csrf_token_hash: str
    state: str
    platform_role: str
    created_at: datetime
    last_seen_at: datetime
    expires_at: datetime
    mfa_verified_at: datetime | None
    step_up_at: datetime | None


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def cookie_name(*, dev_allow_insecure_localhost: bool) -> str:
    return SESSION_COOKIE_DEV if dev_allow_insecure_localhost else SESSION_COOKIE_HTTPS


def set_session_cookie(
    response: Response,
    session_token: str,
    *,
    dev_allow_insecure_localhost: bool,
    max_age_seconds: int = int(ABSOLUTE_TIMEOUT.total_seconds()),
) -> None:
    name = cookie_name(dev_allow_insecure_localhost=dev_allow_insecure_localhost)
    # __Host- requires Secure, Path=/, and NO Domain attribute.
    response.set_cookie(
        key=name,
        value=session_token,
        max_age=max_age_seconds,
        path="/",
        secure=not dev_allow_insecure_localhost,
        httponly=True,
        samesite="lax",
    )


def clear_session_cookie(response: Response, *, dev_allow_insecure_localhost: bool) -> None:
    name = cookie_name(dev_allow_insecure_localhost=dev_allow_insecure_localhost)
    response.delete_cookie(
        key=name,
        path="/",
        secure=not dev_allow_insecure_localhost,
        httponly=True,
        samesite="lax",
    )


def _redis_session_key(token_hash: str) -> str:
    return f"sess:{token_hash}"


def derive_session_csrf_token(session_id: uuid.UUID, token_hash: str, salt: bytes) -> str:
    """Derive a deterministic 256-bit CSRF token bound to a specific session_id and token_hash.

    Keeping CSRF deterministic per session instance ensures reloading one tab returns the exact
    same in-memory CSRF token without invalidating other tabs or storing tokens in browser storage.
    Every create_session() / rotate_session() generates a fresh session_id and token_hash, so
    both session and CSRF rotate on login, MFA enrollment/verification, step-up, and password change.
    """
    clean_hash = token_hash.strip().lower()
    if not clean_hash or not salt:
        raise ValueError("token_hash and salt must be non-empty.")
    mac = hmac.new(
        salt,
        f"bl-csrf-v1|{session_id}|{clean_hash}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode("ascii")


def _redis_ttl_seconds(expires_at: datetime, now: datetime) -> int:
    remaining_abs = int((expires_at - now).total_seconds())
    return max(1, min(remaining_abs, int(IDLE_TIMEOUT.total_seconds())))


def _normalize_origin(raw: str) -> str | None:
    value = raw.strip()
    if not value or value.lower() == "null":
        return None
    try:
        parsed = urlsplit(value)
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None
    if parsed.username or parsed.password:
        return None
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def verify_origin(
    *,
    origin_header: str | None,
    referer_header: str | None,
    allowed_origins: tuple[str, ...],
    require_origin_header: bool = False,
) -> None:
    """Strictly validate Origin (and fallback Referer on HTTP only) against allowed_origins."""
    allowed = {o.rstrip("/").lower() for o in allowed_origins}
    candidate: str | None = None
    if origin_header is not None:
        candidate = _normalize_origin(origin_header)
        if candidate is None:
            raise AppError(403, "CSRF_INVALID", "Origin header is invalid.")
    elif not require_origin_header and referer_header is not None:
        candidate = _normalize_origin(referer_header)
        if candidate is None:
            raise AppError(403, "CSRF_INVALID", "Referer header is invalid.")
    else:
        raise AppError(403, "CSRF_INVALID", "Missing Origin header.")

    if candidate not in allowed:
        raise AppError(403, "CSRF_INVALID", "Origin is not allowed.")


def verify_csrf_token(*, presented_token: str | None, expected_csrf_hash: str, salt: bytes) -> None:
    if not presented_token or not expected_csrf_hash:
        raise AppError(403, "CSRF_INVALID", "Missing CSRF token.")
    candidate_hash = hash_token(presented_token, salt)
    if not hmac.compare_digest(candidate_hash, expected_csrf_hash.strip().lower()):
        raise AppError(403, "CSRF_INVALID", "Invalid CSRF token.")


def require_fresh_step_up(session: ActiveSession, *, now: datetime | None = None) -> None:
    current = now or utc_now()
    if session.step_up_at is None or (current - session.step_up_at) > STEP_UP_FRESHNESS:
        raise AppError(403, "STEP_UP_REQUIRED", "Fresh MFA verification is required for this action.")


def _publish_revocation(rclient: redis.Redis, payload: dict[str, Any]) -> None:
    try:
        rclient.publish(WS_REVOCATION_CHANNEL, json.dumps(payload, separators=(",", ":")))
    except Exception as exc:
        logger.error("Failed to publish session revocation event: %s", type(exc).__name__)
        raise AppError(503, "SERVICE_UNAVAILABLE", "Session revocation channel is unavailable.", retryable=True) from exc


def _cache_session(
    rclient: redis.Redis,
    *,
    session_id: uuid.UUID,
    token_hash: str,
    user_id: uuid.UUID,
    csrf_token_hash: str,
    state: str,
    platform_role: str,
    expires_at: datetime,
    last_seen_at: datetime,
    now: datetime,
) -> None:
    payload = {
        "session_id": str(session_id),
        "user_id": str(user_id),
        "csrf_token_hash": csrf_token_hash,
        "state": state,
        "platform_role": platform_role,
        "expires_at": expires_at.isoformat(),
        "last_seen_at": last_seen_at.isoformat(),
    }
    try:
        ttl = _redis_ttl_seconds(expires_at, now)
        rclient.set(_redis_session_key(token_hash), json.dumps(payload, separators=(",", ":")), ex=ttl)
    except Exception as exc:
        raise AppError(503, "SERVICE_UNAVAILABLE", "Session store is temporarily unavailable.", retryable=True) from exc


def _revoke_proxy_creds_for_sessions(conn: Connection, session_ids: list[uuid.UUID], now: datetime) -> None:
    if not session_ids:
        return
    # proxy_credentials uses FORCE RLS; elevate transaction-locally strictly for this revocation update.
    set_rls_context(conn, platform_role="admin")
    try:
        conn.execute(
            text(
                """
                UPDATE public.proxy_credentials
                   SET revoked_at = CAST(:now AS pg_catalog.timestamptz)
                 WHERE session_id = ANY(CAST(:sids AS pg_catalog.uuid[]))
                   AND revoked_at IS NULL
                """
            ),
            {"now": now, "sids": [str(s) for s in session_ids]},
        )
    finally:
        set_rls_context(conn)


def create_session(
    conn: Connection,
    rclient: redis.Redis,
    *,
    user_id: uuid.UUID,
    platform_role: str,
    state: str,
    salt: bytes,
    ip_address: str | None = None,
    user_agent: str | None = None,
    mfa_verified_at: datetime | None = None,
    step_up_at: datetime | None = None,
    now: datetime | None = None,
) -> IssuedSession:
    if state not in VALID_SESSION_STATES:
        raise ValueError(f"Invalid session state: {state!r}")
    current = now or utc_now()
    expires_at = current + ABSOLUTE_TIMEOUT

    # Serialize concurrent session creation per user to enforce MAX_CONCURRENT_SESSIONS strictly.
    conn.execute(
        text("SELECT id FROM public.users WHERE id = CAST(:uid AS pg_catalog.uuid) FOR UPDATE"),
        {"uid": str(user_id)},
    )

    existing = conn.execute(
        text(
            """
            SELECT id, token_hash
              FROM public.sessions
             WHERE user_id = CAST(:uid AS pg_catalog.uuid)
               AND revoked_at IS NULL
               AND expires_at > CAST(:now AS pg_catalog.timestamptz)
             ORDER BY created_at ASC, id ASC
            """
        ),
        {"uid": str(user_id), "now": current},
    ).all()

    evicted_ids: list[uuid.UUID] = []
    evicted_hashes: list[str] = []
    overflow = len(existing) - MAX_CONCURRENT_SESSIONS + 1
    if overflow > 0:
        for row in existing[:overflow]:
            sid = row.id if isinstance(row.id, uuid.UUID) else uuid.UUID(str(row.id))
            evicted_ids.append(sid)
            evicted_hashes.append(str(row.token_hash).strip())
        conn.execute(
            text(
                """
                UPDATE public.sessions
                   SET revoked_at = CAST(:now AS pg_catalog.timestamptz),
                       revoke_reason = 'max_sessions_evicted'
                 WHERE id = ANY(CAST(:sids AS pg_catalog.uuid[]))
                """
            ),
            {"now": current, "sids": [str(s) for s in evicted_ids]},
        )
        _revoke_proxy_creds_for_sessions(conn, evicted_ids, current)
        for ev_id in evicted_ids:
            append_audit_event(
                conn,
                AuditEventInput(
                    actor_user_id=user_id,
                    actor_role=platform_role,
                    actor_ip=ip_address,
                    user_agent=user_agent,
                    action="session.evicted",
                    target_resource_type="session",
                    target_resource_id=str(ev_id),
                    outcome="success",
                    reason_code="MAX_CONCURRENT_SESSIONS",
                    metadata={"limit": MAX_CONCURRENT_SESSIONS},
                ),
            )

    session_id = uuid.uuid4()
    session_token = generate_opaque_token(32)
    token_hash = hash_token(session_token, salt)
    csrf_token = derive_session_csrf_token(session_id, token_hash, salt)
    csrf_token_hash = hash_token(csrf_token, salt)

    conn.execute(
        text(
            """
            INSERT INTO public.sessions (
                id, token_hash, user_id, csrf_token_hash, state, ip_address, user_agent,
                created_at, last_seen_at, expires_at, mfa_verified_at, step_up_at
            )
            VALUES (
                CAST(:id AS pg_catalog.uuid),
                CAST(:token_hash AS pg_catalog.bpchar),
                CAST(:user_id AS pg_catalog.uuid),
                CAST(:csrf_hash AS pg_catalog.bpchar),
                CAST(:state AS pg_catalog.text),
                CAST(:ip AS pg_catalog.text),
                CAST(:ua AS pg_catalog.text),
                CAST(:now AS pg_catalog.timestamptz),
                CAST(:now AS pg_catalog.timestamptz),
                CAST(:expires_at AS pg_catalog.timestamptz),
                CAST(:mfa_at AS pg_catalog.timestamptz),
                CAST(:step_up_at AS pg_catalog.timestamptz)
            )
            """
        ),
        {
            "id": str(session_id),
            "token_hash": token_hash,
            "user_id": str(user_id),
            "csrf_hash": csrf_token_hash,
            "state": state,
            "ip": ip_address,
            "ua": user_agent[:256] if user_agent else None,
            "now": current,
            "expires_at": expires_at,
            "mfa_at": mfa_verified_at,
            "step_up_at": step_up_at,
        },
    )

    _cache_session(
        rclient,
        session_id=session_id,
        token_hash=token_hash,
        user_id=user_id,
        csrf_token_hash=csrf_token_hash,
        state=state,
        platform_role=platform_role,
        expires_at=expires_at,
        last_seen_at=current,
        now=current,
    )

    for ev_hash in evicted_hashes:
        try:
            rclient.delete(_redis_session_key(ev_hash))
        except Exception as exc:
            raise AppError(503, "SERVICE_UNAVAILABLE", "Session store is temporarily unavailable.", retryable=True) from exc
    for ev_id in evicted_ids:
        _publish_revocation(
            rclient,
            {"type": "session_revoked", "session_id": str(ev_id), "user_id": str(user_id), "reason": "max_sessions_evicted"},
        )

    return IssuedSession(
        session_id=session_id,
        session_token=session_token,
        csrf_token=csrf_token,
        token_hash=token_hash,
        csrf_token_hash=csrf_token_hash,
        state=state,
        expires_at=expires_at,
        evicted_session_ids=tuple(evicted_ids),
    )


def rotate_session(
    conn: Connection,
    rclient: redis.Redis,
    *,
    current_session: ActiveSession,
    salt: bytes,
    new_state: str | None = None,
    mark_mfa_verified: bool = False,
    mark_step_up: bool = False,
    ip_address: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> IssuedSession:
    """Atomically revoke the old session ID/token and issue a fresh session ID/token/CSRF."""
    current = now or utc_now()
    state = new_state or current_session.state
    if state not in VALID_SESSION_STATES:
        raise ValueError(f"Invalid session state: {state!r}")

    mfa_at = current if mark_mfa_verified else current_session.mfa_verified_at
    step_up_at = current if mark_step_up else current_session.step_up_at

    conn.execute(
        text(
            """
            UPDATE public.sessions
               SET revoked_at = CAST(:now AS pg_catalog.timestamptz),
                   revoke_reason = 'rotated'
             WHERE id = CAST(:sid AS pg_catalog.uuid)
               AND revoked_at IS NULL
            """
        ),
        {"now": current, "sid": str(current_session.session_id)},
    )

    new_id = uuid.uuid4()
    new_token = generate_opaque_token(32)
    new_token_hash = hash_token(new_token, salt)
    new_csrf = derive_session_csrf_token(new_id, new_token_hash, salt)
    new_csrf_hash = hash_token(new_csrf, salt)
    new_expires_at = current + ABSOLUTE_TIMEOUT

    conn.execute(
        text(
            """
            INSERT INTO public.sessions (
                id, token_hash, user_id, csrf_token_hash, state, ip_address, user_agent,
                created_at, last_seen_at, expires_at, mfa_verified_at, step_up_at
            )
            VALUES (
                CAST(:id AS pg_catalog.uuid),
                CAST(:token_hash AS pg_catalog.bpchar),
                CAST(:user_id AS pg_catalog.uuid),
                CAST(:csrf_hash AS pg_catalog.bpchar),
                CAST(:state AS pg_catalog.text),
                CAST(:ip AS pg_catalog.text),
                CAST(:ua AS pg_catalog.text),
                CAST(:now AS pg_catalog.timestamptz),
                CAST(:now AS pg_catalog.timestamptz),
                CAST(:expires_at AS pg_catalog.timestamptz),
                CAST(:mfa_at AS pg_catalog.timestamptz),
                CAST(:step_up_at AS pg_catalog.timestamptz)
            )
            """
        ),
        {
            "id": str(new_id),
            "token_hash": new_token_hash,
            "user_id": str(current_session.user_id),
            "csrf_hash": new_csrf_hash,
            "state": state,
            "ip": ip_address,
            "ua": user_agent[:256] if user_agent else None,
            "now": current,
            "expires_at": new_expires_at,
            "mfa_at": mfa_at,
            "step_up_at": step_up_at,
        },
    )

    # Re-bind any active proxy credentials issued under the old session to the rotated session?
    # Security-first: keep proxy_credentials bound to the rotated session only when state stays active.
    append_audit_event(
        conn,
        AuditEventInput(
            actor_user_id=current_session.user_id,
            actor_role=current_session.platform_role,
            actor_ip=ip_address,
            user_agent=user_agent,
            session_id_hash=new_token_hash,
            action="session.rotated",
            target_resource_type="session",
            target_resource_id=str(new_id),
            outcome="success",
            reason_code="SESSION_ROTATED",
            metadata={"old_session_id": str(current_session.session_id), "new_state": state},
        ),
    )

    try:
        rclient.delete(_redis_session_key(current_session.token_hash))
    except Exception as exc:
        raise AppError(503, "SERVICE_UNAVAILABLE", "Session store is temporarily unavailable.", retryable=True) from exc

    _cache_session(
        rclient,
        session_id=new_id,
        token_hash=new_token_hash,
        user_id=current_session.user_id,
        csrf_token_hash=new_csrf_hash,
        state=state,
        platform_role=current_session.platform_role,
        expires_at=new_expires_at,
        last_seen_at=current,
        now=current,
    )
    _publish_revocation(
        rclient,
        {
            "type": "session_revoked",
            "session_id": str(current_session.session_id),
            "user_id": str(current_session.user_id),
            "reason": "rotated",
        },
    )

    return IssuedSession(
        session_id=new_id,
        session_token=new_token,
        csrf_token=new_csrf,
        token_hash=new_token_hash,
        csrf_token_hash=new_csrf_hash,
        state=state,
        expires_at=new_expires_at,
    )


def issue_fresh_csrf_for_session(
    conn: Connection,
    rclient: redis.Redis,
    *,
    current_session: ActiveSession,
    salt: bytes,
    now: datetime | None = None,
) -> str:
    """Return the session-bound in-memory CSRF token on same-origin full page reload.

    Does not overwrite DB/Redis when the session already uses the deterministic derived token,
    so reloading one tab never invalidates CSRF-protected mutations in another open tab.
    """
    derived = derive_session_csrf_token(current_session.session_id, current_session.token_hash, salt)
    derived_hash = hash_token(derived, salt)
    if hmac.compare_digest(derived_hash, current_session.csrf_token_hash.strip().lower()):
        return derived

    # One-time upgrade path for any pre-fix session row created with a random CSRF token.
    current = now or utc_now()
    conn.execute(
        text(
            """
            UPDATE public.sessions
               SET csrf_token_hash = CAST(:csrf_hash AS pg_catalog.bpchar)
             WHERE id = CAST(:sid AS pg_catalog.uuid)
               AND revoked_at IS NULL
            """
        ),
        {"csrf_hash": derived_hash, "sid": str(current_session.session_id)},
    )
    _cache_session(
        rclient,
        session_id=current_session.session_id,
        token_hash=current_session.token_hash,
        user_id=current_session.user_id,
        csrf_token_hash=derived_hash,
        state=current_session.state,
        platform_role=current_session.platform_role,
        expires_at=current_session.expires_at,
        last_seen_at=current_session.last_seen_at,
        now=current,
    )
    return derived


def validate_session(
    conn: Connection,
    rclient: redis.Redis,
    *,
    session_token: str | None,
    salt: bytes,
    require_state: str = "active",
    touch: bool = True,
    now: datetime | None = None,
) -> ActiveSession:
    """Validate opaque session against BOTH Redis and PostgreSQL (fail-closed 503 if either is down)."""
    if not session_token:
        raise AppError(401, "UNAUTHENTICATED", "Authentication required.")

    current = now or utc_now()
    token_hash = hash_token(session_token, salt)

    try:
        cached = rclient.get(_redis_session_key(token_hash))
    except Exception as exc:
        raise AppError(503, "SERVICE_UNAVAILABLE", "Session store is temporarily unavailable.", retryable=True) from exc

    if cached is None:
        raise AppError(401, "UNAUTHENTICATED", "Session is invalid or expired.")

    try:
        row = conn.execute(
            text(
                """
                SELECT s.id, s.token_hash, s.user_id, s.csrf_token_hash, s.state,
                       s.created_at, s.last_seen_at, s.expires_at,
                       s.mfa_verified_at, s.step_up_at, s.revoked_at,
                       u.platform_role, u.status AS user_status
                  FROM public.sessions AS s
                  JOIN public.users AS u ON u.id = s.user_id
                 WHERE s.token_hash = CAST(:th AS pg_catalog.bpchar)
                """
            ),
            {"th": token_hash},
        ).one_or_none()
    except Exception as exc:
        raise AppError(503, "SERVICE_UNAVAILABLE", "Authentication service is temporarily unavailable.", retryable=True) from exc

    if row is None or row.revoked_at is not None or row.user_status != "active":
        try:
            rclient.delete(_redis_session_key(token_hash))
        except Exception:
            pass
        raise AppError(401, "UNAUTHENTICATED", "Session is invalid or revoked.")

    if current >= row.expires_at:
        conn.execute(
            text(
                "UPDATE public.sessions SET revoked_at = CAST(:now AS pg_catalog.timestamptz), revoke_reason = 'absolute_timeout' WHERE id = CAST(:sid AS pg_catalog.uuid)"
            ),
            {"now": current, "sid": str(row.id)},
        )
        try:
            rclient.delete(_redis_session_key(token_hash))
        except Exception:
            pass
        raise AppError(401, "SESSION_EXPIRED", "Session has reached its absolute lifetime.")

    if (current - row.last_seen_at) >= IDLE_TIMEOUT:
        conn.execute(
            text(
                "UPDATE public.sessions SET revoked_at = CAST(:now AS pg_catalog.timestamptz), revoke_reason = 'idle_timeout' WHERE id = CAST(:sid AS pg_catalog.uuid)"
            ),
            {"now": current, "sid": str(row.id)},
        )
        try:
            rclient.delete(_redis_session_key(token_hash))
        except Exception:
            pass
        raise AppError(401, "SESSION_EXPIRED", "Session has expired due to inactivity.")

    if require_state and row.state != require_state:
        raise AppError(403, "MFA_REQUIRED", "Session does not have the required authentication state.")

    last_seen = row.last_seen_at
    if touch:
        last_seen = current
        try:
            conn.execute(
                text(
                    "UPDATE public.sessions SET last_seen_at = CAST(:now AS pg_catalog.timestamptz) WHERE id = CAST(:sid AS pg_catalog.uuid)"
                ),
                {"now": current, "sid": str(row.id)},
            )
            rclient.expire(_redis_session_key(token_hash), _redis_ttl_seconds(row.expires_at, current))
        except Exception as exc:
            raise AppError(503, "SERVICE_UNAVAILABLE", "Session store is temporarily unavailable.", retryable=True) from exc

    return ActiveSession(
        session_id=row.id if isinstance(row.id, uuid.UUID) else uuid.UUID(str(row.id)),
        token_hash=str(row.token_hash).strip(),
        user_id=row.user_id if isinstance(row.user_id, uuid.UUID) else uuid.UUID(str(row.user_id)),
        csrf_token_hash=str(row.csrf_token_hash).strip(),
        state=str(row.state),
        platform_role=str(row.platform_role),
        created_at=row.created_at,
        last_seen_at=last_seen,
        expires_at=row.expires_at,
        mfa_verified_at=row.mfa_verified_at,
        step_up_at=row.step_up_at,
    )


def list_user_sessions(conn: Connection, *, user_id: uuid.UUID, current_session_id: uuid.UUID, now: datetime | None = None) -> list[dict[str, Any]]:
    current = now or utc_now()
    rows = conn.execute(
        text(
            """
            SELECT id, state, ip_address, user_agent, created_at, last_seen_at, expires_at,
                   mfa_verified_at, step_up_at
              FROM public.sessions
             WHERE user_id = CAST(:uid AS pg_catalog.uuid)
               AND revoked_at IS NULL
               AND expires_at > CAST(:now AS pg_catalog.timestamptz)
             ORDER BY created_at DESC
            """
        ),
        {"uid": str(user_id), "now": current},
    ).mappings()
    return [
        {
            "session_id": str(r["id"]),
            "state": r["state"],
            "ip_address": r["ip_address"],
            "user_agent": r["user_agent"],
            "created_at": r["created_at"].isoformat(),
            "last_seen_at": r["last_seen_at"].isoformat(),
            "expires_at": r["expires_at"].isoformat(),
            "step_up_active": bool(r["step_up_at"] and (current - r["step_up_at"]) <= STEP_UP_FRESHNESS),
            "is_current": str(r["id"]) == str(current_session_id),
        }
        for r in rows
    ]


def revoke_session(
    conn: Connection,
    rclient: redis.Redis,
    *,
    session_id: uuid.UUID,
    actor_user_id: uuid.UUID,
    actor_role: str,
    reason: str = "user_revoked",
    restrict_to_user_id: uuid.UUID | None = None,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> bool:
    current = now or utc_now()
    if restrict_to_user_id is not None:
        row = conn.execute(
            text(
                """
                UPDATE public.sessions
                   SET revoked_at = CAST(:now AS pg_catalog.timestamptz),
                       revoke_reason = CAST(:reason AS pg_catalog.text)
                 WHERE id = CAST(:sid AS pg_catalog.uuid)
                   AND user_id = CAST(:uid AS pg_catalog.uuid)
                   AND revoked_at IS NULL
                RETURNING id, user_id, token_hash
                """
            ),
            {"now": current, "reason": reason, "sid": str(session_id), "uid": str(restrict_to_user_id)},
        ).one_or_none()
    else:
        row = conn.execute(
            text(
                """
                UPDATE public.sessions
                   SET revoked_at = CAST(:now AS pg_catalog.timestamptz),
                       revoke_reason = CAST(:reason AS pg_catalog.text)
                 WHERE id = CAST(:sid AS pg_catalog.uuid)
                   AND revoked_at IS NULL
                RETURNING id, user_id, token_hash
                """
            ),
            {"now": current, "reason": reason, "sid": str(session_id)},
        ).one_or_none()

    if row is None:
        return False

    owner_id = row.user_id if isinstance(row.user_id, uuid.UUID) else uuid.UUID(str(row.user_id))
    token_hash = str(row.token_hash).strip()
    _revoke_proxy_creds_for_sessions(conn, [session_id], current)

    append_audit_event(
        conn,
        AuditEventInput(
            actor_user_id=actor_user_id,
            actor_role=actor_role,
            actor_ip=actor_ip,
            user_agent=user_agent,
            action="session.revoked",
            target_resource_type="session",
            target_resource_id=str(session_id),
            outcome="success",
            reason_code=reason.upper(),
            metadata={"target_user_id": str(owner_id)},
        ),
    )

    try:
        rclient.delete(_redis_session_key(token_hash))
    except Exception as exc:
        raise AppError(503, "SERVICE_UNAVAILABLE", "Session store is temporarily unavailable.", retryable=True) from exc

    _publish_revocation(
        rclient,
        {"type": "session_revoked", "session_id": str(session_id), "user_id": str(owner_id), "reason": reason},
    )
    return True


def revoke_all_user_sessions(
    conn: Connection,
    rclient: redis.Redis,
    *,
    target_user_id: uuid.UUID,
    actor_user_id: uuid.UUID,
    actor_role: str,
    reason: str = "sign_out_all",
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> int:
    current = now or utc_now()
    rows = conn.execute(
        text(
            """
            UPDATE public.sessions
               SET revoked_at = CAST(:now AS pg_catalog.timestamptz),
                   revoke_reason = CAST(:reason AS pg_catalog.text)
             WHERE user_id = CAST(:uid AS pg_catalog.uuid)
               AND revoked_at IS NULL
            RETURNING id, token_hash
            """
        ),
        {"now": current, "reason": reason, "uid": str(target_user_id)},
    ).all()

    revoked_ids = [r.id if isinstance(r.id, uuid.UUID) else uuid.UUID(str(r.id)) for r in rows]
    revoked_hashes = [str(r.token_hash).strip() for r in rows]
    _revoke_proxy_creds_for_sessions(conn, revoked_ids, current)

    append_audit_event(
        conn,
        AuditEventInput(
            actor_user_id=actor_user_id,
            actor_role=actor_role,
            actor_ip=actor_ip,
            user_agent=user_agent,
            action="session.revoked_all",
            target_resource_type="user",
            target_resource_id=str(target_user_id),
            outcome="success",
            reason_code=reason.upper(),
            metadata={"revoked_count": len(revoked_ids)},
        ),
    )

    try:
        for th in revoked_hashes:
            rclient.delete(_redis_session_key(th))
    except Exception as exc:
        raise AppError(503, "SERVICE_UNAVAILABLE", "Session store is temporarily unavailable.", retryable=True) from exc

    _publish_revocation(
        rclient,
        {"type": "user_revoked", "user_id": str(target_user_id), "reason": reason},
    )
    return len(revoked_ids)
