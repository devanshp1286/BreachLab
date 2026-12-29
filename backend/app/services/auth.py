"""Authentication, mandatory TOTP MFA, recovery codes, step-up, and progressive lockout."""

from __future__ import annotations

import hmac
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

import redis
from sqlalchemy import Connection, Engine, text

from app.config import Settings
from app.crypto.envelope import decrypt_field, encrypt_field, generate_dek, unwrap_dek, wrap_dek
from app.crypto.passwords import (
    PasswordPolicyError,
    dummy_verify,
    hash_password,
    needs_rehash,
    validate_password_policy,
    verify_password,
)
from app.crypto.tokens import hash_token
from app.crypto.totp import (
    RECOVERY_CODE_COUNT,
    build_otpauth_uri,
    generate_recovery_codes,
    generate_totp_secret,
    match_totp_step,
    normalize_recovery_code,
)
from app.schemas.errors import AppError
from app.services.audit import AuditEventInput, append_audit_event
from app.services.sessions import (
    STEP_UP_FRESHNESS,
    ActiveSession,
    IssuedSession,
    create_session,
    revoke_all_user_sessions,
    rotate_session,
    utc_now,
)

GENERIC_LOGIN_ERROR = "Invalid email or password."
GENERIC_MFA_ERROR = "Invalid verification code."

LOCKOUT_THRESHOLD = 5
LOCKOUT_BASE_MINUTES = 15
LOCKOUT_MAX_MINUTES = 24 * 60  # 24 hours
LOW_RECOVERY_CODES_THRESHOLD = 2

AUTH_IP_RATE_LIMIT_PER_MIN = 30
AUTH_IP_RATE_WINDOW_SECONDS = 60

_GLOBAL_DEK_LOCK_KEY = 782341982341001
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+\Z")


@dataclass(frozen=True, slots=True)
class MFAEnrollmentStart:
    secret: str
    otpauth_uri: str


@dataclass(frozen=True, slots=True)
class MFACompleteResult:
    session: IssuedSession
    recovery_codes: list[str] | None
    remaining_recovery_codes: int
    low_recovery_codes_warning: bool
    mfa_reset_banner: bool


def normalize_email(email: str) -> str:
    return email.strip().lower()


def validate_email_format(email: str) -> str:
    norm = normalize_email(email)
    if len(norm) > 254 or not _EMAIL_RE.fullmatch(norm):
        raise AppError(422, "VALIDATION_ERROR", "Invalid email address.")
    return norm


def check_auth_ip_rate_limit(
    rclient: redis.Redis,
    *,
    endpoint: str,
    client_ip: str | None,
    limit: int = AUTH_IP_RATE_LIMIT_PER_MIN,
) -> None:
    """Fail-closed per-IP Redis rate limit on authentication endpoints."""
    ip_key = (client_ip or "unknown").strip()
    key = f"auth_rl:{endpoint}:{ip_key}"
    try:
        count = int(rclient.incr(key))
        if count == 1:
            rclient.expire(key, AUTH_IP_RATE_WINDOW_SECONDS)
    except Exception as exc:
        raise AppError(503, "SERVICE_UNAVAILABLE", "Authentication service is temporarily unavailable.", retryable=True) from exc
    if count > limit:
        raise AppError(
            429,
            "RATE_LIMITED",
            "Too many authentication attempts. Please retry later.",
            retryable=True,
            retry_after_seconds=AUTH_IP_RATE_WINDOW_SECONDS,
        )


def _lockout_duration(new_level: int) -> timedelta:
    minutes = min(LOCKOUT_BASE_MINUTES * (2 ** max(0, new_level - 1)), LOCKOUT_MAX_MINUTES)
    return timedelta(minutes=minutes)


def _totp_aad(user_id: uuid.UUID) -> bytes:
    return f"global|user_mfa|{user_id}|totp".encode("utf-8")


def _get_or_create_global_dek(conn: Connection, kek: bytes) -> tuple[str, bytes]:
    conn.execute(text("SELECT pg_catalog.pg_advisory_xact_lock(:lk)"), {"lk": _GLOBAL_DEK_LOCK_KEY})
    row = conn.execute(
        text(
            """
            SELECT key_id, wrapped_dek
              FROM public.encryption_keys
             WHERE scope = 'global' AND status = 'active'
             ORDER BY created_at DESC
             LIMIT 1
            """
        )
    ).one_or_none()
    if row is not None and row.wrapped_dek is not None:
        key_id = str(row.key_id)
        return key_id, unwrap_dek(kek, bytes(row.wrapped_dek), key_id=key_id, scope="global", project_id=None)

    key_id = f"global-dek-{uuid.uuid4()}"
    dek = generate_dek()
    wrapped = wrap_dek(kek, dek, key_id=key_id, scope="global", project_id=None)
    conn.execute(
        text(
            """
            INSERT INTO public.encryption_keys (key_id, scope, project_id, wrapped_dek, algorithm, status)
            VALUES (
                CAST(:key_id AS pg_catalog.text),
                'global',
                NULL,
                CAST(:wrapped AS pg_catalog.bytea),
                'AES-256-GCM',
                'active'
            )
            """
        ),
        {"key_id": key_id, "wrapped": wrapped},
    )
    return key_id, dek


def _load_global_dek(conn: Connection, kek: bytes, key_id: str) -> bytes:
    row = conn.execute(
        text(
            """
            SELECT wrapped_dek
              FROM public.encryption_keys
             WHERE key_id = CAST(:kid AS pg_catalog.text)
               AND scope = 'global'
               AND status IN ('active', 'rotated')
            """
        ),
        {"kid": key_id},
    ).one_or_none()
    if row is None or row.wrapped_dek is None:
        raise AppError(503, "SERVICE_UNAVAILABLE", "Encryption key unavailable.", retryable=True)
    return unwrap_dek(kek, bytes(row.wrapped_dek), key_id=key_id, scope="global", project_id=None)


def _record_failure_locked(
    conn: Connection,
    *,
    user_id: uuid.UUID,
    platform_role: str,
    failed_attempts: int,
    lockout_level: int,
    action: str,
    reason_code: str,
    actor_ip: str | None,
    user_agent: str | None,
    now: datetime,
) -> None:
    new_attempts = failed_attempts + 1
    if new_attempts >= LOCKOUT_THRESHOLD:
        new_level = lockout_level + 1
        duration = _lockout_duration(new_level)
        locked_until = now + duration
        conn.execute(
            text(
                """
                UPDATE public.users
                   SET failed_attempts = 0,
                       lockout_level = :lvl,
                       locked_until = CAST(:lu AS pg_catalog.timestamptz)
                 WHERE id = CAST(:uid AS pg_catalog.uuid)
                """
            ),
            {"lvl": new_level, "lu": locked_until, "uid": str(user_id)},
        )
        append_audit_event(
            conn,
            AuditEventInput(
                actor_user_id=user_id,
                actor_role=platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                action="auth.account_locked",
                target_resource_type="user",
                target_resource_id=str(user_id),
                outcome="denied",
                reason_code=reason_code,
                metadata={
                    "lockout_level": new_level,
                    "duration_minutes": int(duration.total_seconds() // 60),
                },
            ),
        )
    else:
        conn.execute(
            text("UPDATE public.users SET failed_attempts = :fa WHERE id = CAST(:uid AS pg_catalog.uuid)"),
            {"fa": new_attempts, "uid": str(user_id)},
        )

    append_audit_event(
        conn,
        AuditEventInput(
            actor_user_id=user_id,
            actor_role=platform_role,
            actor_ip=actor_ip,
            user_agent=user_agent,
            action=action,
            target_resource_type="user",
            target_resource_id=str(user_id),
            outcome="failure",
            reason_code=reason_code,
        ),
    )


def _store_new_recovery_codes(conn: Connection, *, user_id: uuid.UUID, salt: bytes, now: datetime) -> list[str]:
    conn.execute(
        text("DELETE FROM public.recovery_codes WHERE user_id = CAST(:uid AS pg_catalog.uuid)"),
        {"uid": str(user_id)},
    )
    plain_codes = generate_recovery_codes(RECOVERY_CODE_COUNT)
    for code in plain_codes:
        norm = normalize_recovery_code(code)
        code_hash = hash_token(norm, salt)
        conn.execute(
            text(
                """
                INSERT INTO public.recovery_codes (id, user_id, code_hash, used_at, created_at)
                VALUES (
                    CAST(:id AS pg_catalog.uuid),
                    CAST(:uid AS pg_catalog.uuid),
                    CAST(:ch AS pg_catalog.text),
                    NULL,
                    CAST(:now AS pg_catalog.timestamptz)
                )
                """
            ),
            {"id": str(uuid.uuid4()), "uid": str(user_id), "ch": code_hash, "now": now},
        )
    return plain_codes


def _count_remaining_recovery_codes(conn: Connection, *, user_id: uuid.UUID) -> int:
    return int(
        conn.execute(
            text(
                """
                SELECT count(*)
                  FROM public.recovery_codes
                 WHERE user_id = CAST(:uid AS pg_catalog.uuid)
                   AND used_at IS NULL
                """
            ),
            {"uid": str(user_id)},
        ).scalar_one()
    )


def login_with_password(
    engine: Engine,
    rclient: redis.Redis,
    settings: Settings,
    *,
    email: str,
    password: str,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> IssuedSession:
    """Authenticate password with timing equalization and parallel-safe progressive lockout."""
    current = now or utc_now()
    norm_email = normalize_email(email)

    # Reject overly long passwords cleanly without leaking account existence.
    if not password or len(password) > 128:
        dummy_verify("invalid-length")
        raise AppError(401, "INVALID_CREDENTIALS", GENERIC_LOGIN_ERROR)

    # Phase 1: Unlocked read to run Argon2id outside DB row locks.
    with engine.begin() as conn:
        pre = conn.execute(
            text(
                """
                SELECT id, password_hash, platform_role, status, locked_until
                  FROM public.users
                 WHERE email = CAST(:email AS pg_catalog.text)
                """
            ),
            {"email": norm_email},
        ).one_or_none()

    if pre is None:
        dummy_verify(password)
        with engine.begin() as conn:
            append_audit_event(
                conn,
                AuditEventInput(
                    actor_role="anonymous",
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    action="auth.login_failed",
                    target_resource_type="user",
                    outcome="failure",
                    reason_code="INVALID_CREDENTIALS",
                ),
            )
        raise AppError(401, "INVALID_CREDENTIALS", GENERIC_LOGIN_ERROR)

    pre_uid = pre.id if isinstance(pre.id, uuid.UUID) else uuid.UUID(str(pre.id))
    if pre.status != "active" or (pre.locked_until is not None and pre.locked_until > current):
        dummy_verify(password)
        with engine.begin() as conn:
            append_audit_event(
                conn,
                AuditEventInput(
                    actor_user_id=pre_uid,
                    actor_role=str(pre.platform_role),
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    action="auth.login_blocked_locked" if pre.status == "active" else "auth.login_blocked_inactive",
                    target_resource_type="user",
                    target_resource_id=str(pre_uid),
                    outcome="denied",
                    reason_code="ACCOUNT_LOCKED" if pre.status == "active" else "ACCOUNT_INACTIVE",
                ),
            )
        raise AppError(401, "INVALID_CREDENTIALS", GENERIC_LOGIN_ERROR)

    pw_ok = verify_password(str(pre.password_hash), password)

    # Phase 2: Re-check and mutate strictly inside SELECT ... FOR UPDATE, committing failures before raising!
    failure_error: AppError | None = None
    issued: IssuedSession | None = None
    with engine.begin() as conn:
        row = conn.execute(
            text(
                """
                SELECT id, password_hash, platform_role, status, failed_attempts, locked_until, lockout_level
                  FROM public.users
                 WHERE id = CAST(:uid AS pg_catalog.uuid)
                   FOR UPDATE
                """
            ),
            {"uid": str(pre_uid)},
        ).one()

        role = str(row.platform_role)
        if row.status != "active" or (row.locked_until is not None and row.locked_until > current):
            append_audit_event(
                conn,
                AuditEventInput(
                    actor_user_id=pre_uid,
                    actor_role=role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    action="auth.login_blocked_locked" if row.status == "active" else "auth.login_blocked_inactive",
                    target_resource_type="user",
                    target_resource_id=str(pre_uid),
                    outcome="denied",
                    reason_code="ACCOUNT_LOCKED" if row.status == "active" else "ACCOUNT_INACTIVE",
                ),
            )
            failure_error = AppError(401, "INVALID_CREDENTIALS", GENERIC_LOGIN_ERROR)
        elif not pw_ok:
            _record_failure_locked(
                conn,
                user_id=pre_uid,
                platform_role=role,
                failed_attempts=int(row.failed_attempts),
                lockout_level=int(row.lockout_level),
                action="auth.login_failed",
                reason_code="INVALID_CREDENTIALS",
                actor_ip=actor_ip,
                user_agent=user_agent,
                now=current,
            )
            failure_error = AppError(401, "INVALID_CREDENTIALS", GENERIC_LOGIN_ERROR)
        else:
            if needs_rehash(str(row.password_hash)):
                conn.execute(
                    text("UPDATE public.users SET password_hash = :ph WHERE id = CAST(:uid AS pg_catalog.uuid)"),
                    {"ph": hash_password(password), "uid": str(pre_uid)},
                )
            mfa_row = conn.execute(
                text("SELECT enrolled_at FROM public.user_mfa WHERE user_id = CAST(:uid AS pg_catalog.uuid)"),
                {"uid": str(pre_uid)},
            ).one_or_none()
            next_state = "mfa_pending" if (mfa_row is not None and mfa_row.enrolled_at is not None) else "enrollment_only"
            issued = create_session(
                conn,
                rclient,
                user_id=pre_uid,
                platform_role=role,
                state=next_state,
                salt=settings.session_hash_salt,
                ip_address=actor_ip,
                user_agent=user_agent,
                now=current,
            )
            append_audit_event(
                conn,
                AuditEventInput(
                    actor_user_id=pre_uid,
                    actor_role=role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=issued.token_hash,
                    action="auth.login_password_ok",
                    target_resource_type="user",
                    target_resource_id=str(pre_uid),
                    outcome="success",
                    reason_code="MFA_REQUIRED" if next_state == "mfa_pending" else "MFA_ENROLLMENT_REQUIRED",
                ),
            )

    if failure_error is not None:
        raise failure_error
    assert issued is not None
    return issued


def begin_mfa_enrollment(
    engine: Engine,
    settings: Settings,
    *,
    session: ActiveSession,
    actor_ip: str | None = None,
    user_agent: str | None = None,
) -> MFAEnrollmentStart:
    secret_b32 = generate_totp_secret(20)
    with engine.begin() as conn:
        user_row = conn.execute(
            text("SELECT email FROM public.users WHERE id = CAST(:uid AS pg_catalog.uuid) FOR UPDATE"),
            {"uid": str(session.user_id)},
        ).one()
        existing = conn.execute(
            text("SELECT enrolled_at FROM public.user_mfa WHERE user_id = CAST(:uid AS pg_catalog.uuid) FOR UPDATE"),
            {"uid": str(session.user_id)},
        ).one_or_none()
        if existing is not None and existing.enrolled_at is not None:
            raise AppError(409, "CONFLICT", "MFA is already enrolled for this account.")

        key_id, dek = _get_or_create_global_dek(conn, settings.kek)
        encrypted = encrypt_field(dek, secret_b32.encode("ascii"), aad=_totp_aad(session.user_id))

        if existing is None:
            conn.execute(
                text(
                    """
                    INSERT INTO public.user_mfa (user_id, encrypted_totp_secret, key_id, last_used_step, enrolled_at)
                    VALUES (
                        CAST(:uid AS pg_catalog.uuid),
                        CAST(:sec AS pg_catalog.bytea),
                        CAST(:kid AS pg_catalog.text),
                        NULL,
                        NULL
                    )
                    """
                ),
                {"uid": str(session.user_id), "sec": encrypted, "kid": key_id},
            )
        else:
            conn.execute(
                text(
                    """
                    UPDATE public.user_mfa
                       SET encrypted_totp_secret = CAST(:sec AS pg_catalog.bytea),
                           key_id = CAST(:kid AS pg_catalog.text),
                           last_used_step = NULL,
                           enrolled_at = NULL
                     WHERE user_id = CAST(:uid AS pg_catalog.uuid)
                    """
                ),
                {"uid": str(session.user_id), "sec": encrypted, "kid": key_id},
            )

        append_audit_event(
            conn,
            AuditEventInput(
                actor_user_id=session.user_id,
                actor_role=session.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=session.token_hash,
                action="auth.mfa_enroll_started",
                target_resource_type="user",
                target_resource_id=str(session.user_id),
                outcome="success",
            ),
        )
        uri = build_otpauth_uri(secret_b32, str(user_row.email))
    return MFAEnrollmentStart(secret=secret_b32, otpauth_uri=uri)


def confirm_mfa_enrollment(
    engine: Engine,
    rclient: redis.Redis,
    settings: Settings,
    *,
    session: ActiveSession,
    code: str,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> MFACompleteResult:
    current = now or utc_now()
    failure_error: AppError | None = None
    result: MFACompleteResult | None = None

    with engine.begin() as conn:
        user_row = conn.execute(
            text(
                """
                SELECT failed_attempts, locked_until, lockout_level, mfa_reset_banner
                  FROM public.users
                 WHERE id = CAST(:uid AS pg_catalog.uuid)
                   FOR UPDATE
                """
            ),
            {"uid": str(session.user_id)},
        ).one()
        if user_row.locked_until is not None and user_row.locked_until > current:
            failure_error = AppError(401, "INVALID_CREDENTIALS", GENERIC_MFA_ERROR)
        else:
            mfa_row = conn.execute(
                text(
                    """
                    SELECT encrypted_totp_secret, key_id, last_used_step, enrolled_at
                      FROM public.user_mfa
                     WHERE user_id = CAST(:uid AS pg_catalog.uuid)
                       FOR UPDATE
                    """
                ),
                {"uid": str(session.user_id)},
            ).one_or_none()
            if mfa_row is None or mfa_row.enrolled_at is not None:
                raise AppError(409, "CONFLICT", "MFA enrollment has not been started or is already complete.")

            dek = _load_global_dek(conn, settings.kek, str(mfa_row.key_id))
            secret_b32 = decrypt_field(dek, bytes(mfa_row.encrypted_totp_secret), aad=_totp_aad(session.user_id)).decode("ascii")
            matched_step = match_totp_step(secret_b32, code, now_unix=current.timestamp())
            if matched_step is None:
                _record_failure_locked(
                    conn,
                    user_id=session.user_id,
                    platform_role=session.platform_role,
                    failed_attempts=int(user_row.failed_attempts),
                    lockout_level=int(user_row.lockout_level),
                    action="auth.mfa_enroll_failed",
                    reason_code="INVALID_TOTP",
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    now=current,
                )
                failure_error = AppError(401, "INVALID_CREDENTIALS", GENERIC_MFA_ERROR)
            else:
                conn.execute(
                    text(
                        """
                        UPDATE public.user_mfa
                           SET last_used_step = :step,
                               enrolled_at = CAST(:now AS pg_catalog.timestamptz)
                         WHERE user_id = CAST(:uid AS pg_catalog.uuid)
                        """
                    ),
                    {"step": matched_step, "now": current, "uid": str(session.user_id)},
                )
                conn.execute(
                    text(
                        "UPDATE public.users SET failed_attempts = 0, lockout_level = 0, locked_until = NULL WHERE id = CAST(:uid AS pg_catalog.uuid)"
                    ),
                    {"uid": str(session.user_id)},
                )
                recovery_codes = _store_new_recovery_codes(conn, user_id=session.user_id, salt=settings.session_hash_salt, now=current)
                rotated = rotate_session(
                    conn,
                    rclient,
                    current_session=session,
                    salt=settings.session_hash_salt,
                    new_state="active",
                    mark_mfa_verified=True,
                    mark_step_up=True,
                    ip_address=actor_ip,
                    user_agent=user_agent,
                    now=current,
                )
                append_audit_event(
                    conn,
                    AuditEventInput(
                        actor_user_id=session.user_id,
                        actor_role=session.platform_role,
                        actor_ip=actor_ip,
                        user_agent=user_agent,
                        session_id_hash=rotated.token_hash,
                        action="auth.mfa_enrolled",
                        target_resource_type="user",
                        target_resource_id=str(session.user_id),
                        outcome="success",
                        metadata={"recovery_codes_generated": len(recovery_codes)},
                    ),
                )
                result = MFACompleteResult(
                    session=rotated,
                    recovery_codes=recovery_codes,
                    remaining_recovery_codes=len(recovery_codes),
                    low_recovery_codes_warning=False,
                    mfa_reset_banner=bool(user_row.mfa_reset_banner),
                )

    if failure_error is not None:
        raise failure_error
    assert result is not None
    return result


def verify_mfa_challenge(
    engine: Engine,
    rclient: redis.Redis,
    settings: Settings,
    *,
    session: ActiveSession,
    code: str,
    use_recovery_code: bool = False,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> MFACompleteResult:
    """Verify TOTP (with atomic FOR UPDATE replay protection) or single-use recovery code."""
    current = now or utc_now()
    failure_error: AppError | None = None
    result: MFACompleteResult | None = None

    with engine.begin() as conn:
        user_row = conn.execute(
            text(
                """
                SELECT status, failed_attempts, locked_until, lockout_level, mfa_reset_banner
                  FROM public.users
                 WHERE id = CAST(:uid AS pg_catalog.uuid)
                   FOR UPDATE
                """
            ),
            {"uid": str(session.user_id)},
        ).one()

        if user_row.status != "active" or (user_row.locked_until is not None and user_row.locked_until > current):
            append_audit_event(
                conn,
                AuditEventInput(
                    actor_user_id=session.user_id,
                    actor_role=session.platform_role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=session.token_hash,
                    action="auth.mfa_blocked_locked",
                    target_resource_type="user",
                    target_resource_id=str(session.user_id),
                    outcome="denied",
                    reason_code="ACCOUNT_LOCKED",
                ),
            )
            failure_error = AppError(401, "INVALID_CREDENTIALS", GENERIC_MFA_ERROR)
        elif use_recovery_code:
            norm = normalize_recovery_code(code)
            cand_hash = hash_token(norm, settings.session_hash_salt) if norm else ""
            rc_rows = conn.execute(
                text(
                    """
                    SELECT id, code_hash
                      FROM public.recovery_codes
                     WHERE user_id = CAST(:uid AS pg_catalog.uuid)
                       AND used_at IS NULL
                       FOR UPDATE
                    """
                ),
                {"uid": str(session.user_id)},
            ).all()
            matched_rc_id: uuid.UUID | None = None
            if cand_hash:
                for rc in rc_rows:
                    if hmac.compare_digest(str(rc.code_hash), cand_hash):
                        matched_rc_id = rc.id if isinstance(rc.id, uuid.UUID) else uuid.UUID(str(rc.id))
                        break
            if matched_rc_id is None:
                _record_failure_locked(
                    conn,
                    user_id=session.user_id,
                    platform_role=session.platform_role,
                    failed_attempts=int(user_row.failed_attempts),
                    lockout_level=int(user_row.lockout_level),
                    action="auth.recovery_code_failed",
                    reason_code="INVALID_OR_REUSED_RECOVERY_CODE",
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    now=current,
                )
                failure_error = AppError(401, "INVALID_CREDENTIALS", GENERIC_MFA_ERROR)
            else:
                upd = conn.execute(
                    text(
                        """
                        UPDATE public.recovery_codes
                           SET used_at = CAST(:now AS pg_catalog.timestamptz)
                         WHERE id = CAST(:id AS pg_catalog.uuid)
                           AND used_at IS NULL
                        """
                    ),
                    {"now": current, "id": str(matched_rc_id)},
                )
                if upd.rowcount != 1:
                    failure_error = AppError(401, "INVALID_CREDENTIALS", GENERIC_MFA_ERROR)
                else:
                    remaining = _count_remaining_recovery_codes(conn, user_id=session.user_id)
                    conn.execute(
                        text(
                            "UPDATE public.users SET failed_attempts = 0, lockout_level = 0, locked_until = NULL WHERE id = CAST(:uid AS pg_catalog.uuid)"
                        ),
                        {"uid": str(session.user_id)},
                    )
                    rotated = rotate_session(
                        conn,
                        rclient,
                        current_session=session,
                        salt=settings.session_hash_salt,
                        new_state="active",
                        mark_mfa_verified=True,
                        mark_step_up=True,
                        ip_address=actor_ip,
                        user_agent=user_agent,
                        now=current,
                    )
                    append_audit_event(
                        conn,
                        AuditEventInput(
                            actor_user_id=session.user_id,
                            actor_role=session.platform_role,
                            actor_ip=actor_ip,
                            user_agent=user_agent,
                            session_id_hash=rotated.token_hash,
                            action="auth.recovery_code_used",
                            target_resource_type="user",
                            target_resource_id=str(session.user_id),
                            outcome="success",
                            metadata={"remaining_recovery_codes": remaining},
                        ),
                    )
                    result = MFACompleteResult(
                        session=rotated,
                        recovery_codes=None,
                        remaining_recovery_codes=remaining,
                        low_recovery_codes_warning=remaining <= LOW_RECOVERY_CODES_THRESHOLD,
                        mfa_reset_banner=bool(user_row.mfa_reset_banner),
                    )
        else:
            mfa_row = conn.execute(
                text(
                    """
                    SELECT encrypted_totp_secret, key_id, last_used_step, enrolled_at
                      FROM public.user_mfa
                     WHERE user_id = CAST(:uid AS pg_catalog.uuid)
                       FOR UPDATE
                    """
                ),
                {"uid": str(session.user_id)},
            ).one_or_none()
            if mfa_row is None or mfa_row.enrolled_at is None:
                failure_error = AppError(401, "INVALID_CREDENTIALS", GENERIC_MFA_ERROR)
            else:
                dek = _load_global_dek(conn, settings.kek, str(mfa_row.key_id))
                secret_b32 = decrypt_field(dek, bytes(mfa_row.encrypted_totp_secret), aad=_totp_aad(session.user_id)).decode("ascii")
                matched_step = match_totp_step(secret_b32, code, now_unix=current.timestamp())
                if matched_step is None:
                    _record_failure_locked(
                        conn,
                        user_id=session.user_id,
                        platform_role=session.platform_role,
                        failed_attempts=int(user_row.failed_attempts),
                        lockout_level=int(user_row.lockout_level),
                        action="auth.mfa_verify_failed",
                        reason_code="INVALID_TOTP",
                        actor_ip=actor_ip,
                        user_agent=user_agent,
                        now=current,
                    )
                    failure_error = AppError(401, "INVALID_CREDENTIALS", GENERIC_MFA_ERROR)
                elif mfa_row.last_used_step is not None and matched_step <= int(mfa_row.last_used_step):
                    _record_failure_locked(
                        conn,
                        user_id=session.user_id,
                        platform_role=session.platform_role,
                        failed_attempts=int(user_row.failed_attempts),
                        lockout_level=int(user_row.lockout_level),
                        action="auth.totp_replay_blocked",
                        reason_code="TOTP_REPLAY",
                        actor_ip=actor_ip,
                        user_agent=user_agent,
                        now=current,
                    )
                    failure_error = AppError(401, "INVALID_CREDENTIALS", GENERIC_MFA_ERROR)
                else:
                    conn.execute(
                        text("UPDATE public.user_mfa SET last_used_step = :step WHERE user_id = CAST(:uid AS pg_catalog.uuid)"),
                        {"step": matched_step, "uid": str(session.user_id)},
                    )
                    conn.execute(
                        text(
                            "UPDATE public.users SET failed_attempts = 0, lockout_level = 0, locked_until = NULL WHERE id = CAST(:uid AS pg_catalog.uuid)"
                        ),
                        {"uid": str(session.user_id)},
                    )
                    remaining = _count_remaining_recovery_codes(conn, user_id=session.user_id)
                    rotated = rotate_session(
                        conn,
                        rclient,
                        current_session=session,
                        salt=settings.session_hash_salt,
                        new_state="active",
                        mark_mfa_verified=True,
                        mark_step_up=True,
                        ip_address=actor_ip,
                        user_agent=user_agent,
                        now=current,
                    )
                    append_audit_event(
                        conn,
                        AuditEventInput(
                            actor_user_id=session.user_id,
                            actor_role=session.platform_role,
                            actor_ip=actor_ip,
                            user_agent=user_agent,
                            session_id_hash=rotated.token_hash,
                            action="auth.mfa_verified",
                            target_resource_type="user",
                            target_resource_id=str(session.user_id),
                            outcome="success",
                        ),
                    )
                    result = MFACompleteResult(
                        session=rotated,
                        recovery_codes=None,
                        remaining_recovery_codes=remaining,
                        low_recovery_codes_warning=remaining <= LOW_RECOVERY_CODES_THRESHOLD,
                        mfa_reset_banner=bool(user_row.mfa_reset_banner),
                    )

    if failure_error is not None:
        raise failure_error
    assert result is not None
    return result


def perform_step_up(
    engine: Engine,
    rclient: redis.Redis,
    settings: Settings,
    *,
    session: ActiveSession,
    code: str,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> IssuedSession:
    current = now or utc_now()
    failure_error: AppError | None = None
    rotated: IssuedSession | None = None

    with engine.begin() as conn:
        user_row = conn.execute(
            text(
                """
                SELECT status, failed_attempts, locked_until, lockout_level
                  FROM public.users
                 WHERE id = CAST(:uid AS pg_catalog.uuid)
                   FOR UPDATE
                """
            ),
            {"uid": str(session.user_id)},
        ).one()
        if user_row.status != "active" or (user_row.locked_until is not None and user_row.locked_until > current):
            append_audit_event(
                conn,
                AuditEventInput(
                    actor_user_id=session.user_id,
                    actor_role=session.platform_role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=session.token_hash,
                    action="auth.step_up_blocked_locked" if user_row.status == "active" else "auth.step_up_blocked_inactive",
                    target_resource_type="user",
                    target_resource_id=str(session.user_id),
                    outcome="denied",
                    reason_code="ACCOUNT_LOCKED" if user_row.status == "active" else "ACCOUNT_INACTIVE",
                ),
            )
            failure_error = AppError(401, "INVALID_CREDENTIALS", GENERIC_MFA_ERROR)
        else:
            mfa_row = conn.execute(
                text(
                    """
                    SELECT encrypted_totp_secret, key_id, last_used_step, enrolled_at
                      FROM public.user_mfa
                     WHERE user_id = CAST(:uid AS pg_catalog.uuid)
                       FOR UPDATE
                    """
                ),
                {"uid": str(session.user_id)},
            ).one_or_none()
            if mfa_row is None or mfa_row.enrolled_at is None:
                failure_error = AppError(401, "INVALID_CREDENTIALS", GENERIC_MFA_ERROR)
            else:
                dek = _load_global_dek(conn, settings.kek, str(mfa_row.key_id))
                secret_b32 = decrypt_field(dek, bytes(mfa_row.encrypted_totp_secret), aad=_totp_aad(session.user_id)).decode("ascii")
                matched_step = match_totp_step(secret_b32, code, now_unix=current.timestamp())
                if matched_step is None:
                    _record_failure_locked(
                        conn,
                        user_id=session.user_id,
                        platform_role=session.platform_role,
                        failed_attempts=int(user_row.failed_attempts),
                        lockout_level=int(user_row.lockout_level),
                        action="auth.step_up_failed",
                        reason_code="INVALID_TOTP",
                        actor_ip=actor_ip,
                        user_agent=user_agent,
                        now=current,
                    )
                    failure_error = AppError(401, "INVALID_CREDENTIALS", GENERIC_MFA_ERROR)
                elif mfa_row.last_used_step is not None and matched_step <= int(mfa_row.last_used_step):
                    _record_failure_locked(
                        conn,
                        user_id=session.user_id,
                        platform_role=session.platform_role,
                        failed_attempts=int(user_row.failed_attempts),
                        lockout_level=int(user_row.lockout_level),
                        action="auth.totp_replay_blocked",
                        reason_code="TOTP_REPLAY",
                        actor_ip=actor_ip,
                        user_agent=user_agent,
                        now=current,
                    )
                    failure_error = AppError(401, "INVALID_CREDENTIALS", GENERIC_MFA_ERROR)
                else:
                    conn.execute(
                        text("UPDATE public.user_mfa SET last_used_step = :step WHERE user_id = CAST(:uid AS pg_catalog.uuid)"),
                        {"step": matched_step, "uid": str(session.user_id)},
                    )
                    conn.execute(
                        text(
                            "UPDATE public.users SET failed_attempts = 0, lockout_level = 0, locked_until = NULL WHERE id = CAST(:uid AS pg_catalog.uuid)"
                        ),
                        {"uid": str(session.user_id)},
                    )
                    rotated = rotate_session(
                        conn,
                        rclient,
                        current_session=session,
                        salt=settings.session_hash_salt,
                        new_state="active",
                        mark_step_up=True,
                        ip_address=actor_ip,
                        user_agent=user_agent,
                        now=current,
                    )
                    append_audit_event(
                        conn,
                        AuditEventInput(
                            actor_user_id=session.user_id,
                            actor_role=session.platform_role,
                            actor_ip=actor_ip,
                            user_agent=user_agent,
                            session_id_hash=rotated.token_hash,
                            action="auth.step_up_ok",
                            target_resource_type="user",
                            target_resource_id=str(session.user_id),
                            outcome="success",
                        ),
                    )

    if failure_error is not None:
        raise failure_error
    assert rotated is not None
    return rotated


def change_password(
    engine: Engine,
    rclient: redis.Redis,
    settings: Settings,
    *,
    session: ActiveSession,
    current_password: str,
    new_password: str,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> IssuedSession:
    current = now or utc_now()
    try:
        validate_password_policy(new_password)
    except PasswordPolicyError as exc:
        raise AppError(422, "VALIDATION_ERROR", str(exc)) from exc

    with engine.begin() as conn:
        row = conn.execute(
            text("SELECT password_hash FROM public.users WHERE id = CAST(:uid AS pg_catalog.uuid) FOR UPDATE"),
            {"uid": str(session.user_id)},
        ).one()
        if not verify_password(str(row.password_hash), current_password):
            append_audit_event(
                conn,
                AuditEventInput(
                    actor_user_id=session.user_id,
                    actor_role=session.platform_role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=session.token_hash,
                    action="auth.password_change_failed",
                    target_resource_type="user",
                    target_resource_id=str(session.user_id),
                    outcome="failure",
                    reason_code="INVALID_CURRENT_PASSWORD",
                ),
            )
            failure = True
        else:
            failure = False
            new_hash = hash_password(new_password)
            conn.execute(
                text("UPDATE public.users SET password_hash = :ph WHERE id = CAST(:uid AS pg_catalog.uuid)"),
                {"ph": new_hash, "uid": str(session.user_id)},
            )
            revoke_all_user_sessions(
                conn,
                rclient,
                target_user_id=session.user_id,
                actor_user_id=session.user_id,
                actor_role=session.platform_role,
                reason="password_changed",
                actor_ip=actor_ip,
                user_agent=user_agent,
                now=current,
            )
            issued = create_session(
                conn,
                rclient,
                user_id=session.user_id,
                platform_role=session.platform_role,
                state="active",
                salt=settings.session_hash_salt,
                ip_address=actor_ip,
                user_agent=user_agent,
                mfa_verified_at=session.mfa_verified_at,
                step_up_at=session.step_up_at,
                now=current,
            )
            append_audit_event(
                conn,
                AuditEventInput(
                    actor_user_id=session.user_id,
                    actor_role=session.platform_role,
                    actor_ip=actor_ip,
                    user_agent=user_agent,
                    session_id_hash=issued.token_hash,
                    action="auth.password_changed",
                    target_resource_type="user",
                    target_resource_id=str(session.user_id),
                    outcome="success",
                ),
            )
    if failure:
        raise AppError(401, "INVALID_CREDENTIALS", GENERIC_LOGIN_ERROR)
    return issued


def regenerate_recovery_codes(
    engine: Engine,
    settings: Settings,
    *,
    session: ActiveSession,
    actor_ip: str | None = None,
    user_agent: str | None = None,
    now: datetime | None = None,
) -> list[str]:
    current = now or utc_now()
    with engine.begin() as conn:
        conn.execute(
            text("SELECT id FROM public.users WHERE id = CAST(:uid AS pg_catalog.uuid) FOR UPDATE"),
            {"uid": str(session.user_id)},
        )
        codes = _store_new_recovery_codes(conn, user_id=session.user_id, salt=settings.session_hash_salt, now=current)
        append_audit_event(
            conn,
            AuditEventInput(
                actor_user_id=session.user_id,
                actor_role=session.platform_role,
                actor_ip=actor_ip,
                user_agent=user_agent,
                session_id_hash=session.token_hash,
                action="auth.recovery_codes_regenerated",
                target_resource_type="user",
                target_resource_id=str(session.user_id),
                outcome="success",
                metadata={"count": len(codes)},
            ),
        )
    return codes


def get_me_profile(engine: Engine, *, session: ActiveSession, now: datetime | None = None) -> dict[str, object]:
    current = now or utc_now()
    with engine.begin() as conn:
        row = conn.execute(
            text(
                """
                SELECT u.id, u.email, u.platform_role, u.mfa_reset_banner, m.enrolled_at
                  FROM public.users AS u
                  LEFT JOIN public.user_mfa AS m ON m.user_id = u.id
                 WHERE u.id = CAST(:uid AS pg_catalog.uuid)
                """
            ),
            {"uid": str(session.user_id)},
        ).one()
        remaining = _count_remaining_recovery_codes(conn, user_id=session.user_id)
    return {
        "user_id": str(row.id),
        "email": str(row.email),
        "platform_role": str(row.platform_role),
        "mfa_enrolled": row.enrolled_at is not None,
        "mfa_reset_banner": bool(row.mfa_reset_banner),
        "remaining_recovery_codes": remaining,
        "low_recovery_codes_warning": remaining <= LOW_RECOVERY_CODES_THRESHOLD,
        "step_up_active": bool(session.step_up_at and (current - session.step_up_at) <= STEP_UP_FRESHNESS),
    }
