"""Authentication, mandatory TOTP MFA, recovery codes, step-up, and /me routes."""

from __future__ import annotations

import redis
from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import Engine

from app.api.deps import (
    get_db_engine,
    get_redis_sync,
    get_settings,
    require_active_session,
    require_csrf_for_state,
    require_session_with_state,
    require_step_up,
)
from app.config import Settings
from app.schemas.errors import AppError
from app.services.auth import (
    begin_mfa_enrollment,
    change_password,
    check_auth_ip_rate_limit,
    confirm_mfa_enrollment,
    get_me_profile,
    login_with_password,
    perform_step_up,
    regenerate_recovery_codes,
    verify_mfa_challenge,
)
from app.services.sessions import (
    CSRF_HEADER_NAME,
    STEP_UP_FRESHNESS,
    ActiveSession,
    clear_session_cookie,
    cookie_name,
    issue_fresh_csrf_for_session,
    revoke_session,
    set_session_cookie,
    validate_session,
    verify_csrf_token,
    verify_origin,
)

auth_router = APIRouter(prefix="/api/v1/auth", tags=["auth"])
me_router = APIRouter(prefix="/api/v1/me", tags=["me"])


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)


class MFACodeRequest(BaseModel):
    code: str = Field(min_length=1, max_length=64)


class MFAVerifyRequest(BaseModel):
    code: str = Field(min_length=1, max_length=64)
    use_recovery_code: bool = False


class PasswordChangeRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=12, max_length=128)


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@auth_router.get("/session")
def get_auth_session(
    request: Request,
    settings: Settings = Depends(get_settings),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    """Return current session state and a fresh in-memory CSRF token on same-origin reload."""
    sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
    if sec_fetch_site and sec_fetch_site not in {"same-origin", "none"}:
        raise AppError(403, "CSRF_INVALID", "Cross-site session bootstrap request blocked.")
    verify_origin(
        origin_header=request.headers.get("origin"),
        referer_header=request.headers.get("referer"),
        allowed_origins=settings.allowed_origins,
        require_origin_header=False,
    )
    cname = cookie_name(dev_allow_insecure_localhost=settings.dev_allow_insecure_localhost)
    raw_token = request.cookies.get(cname)
    with engine.begin() as conn:
        try:
            session = validate_session(
                conn,
                rclient,
                session_token=raw_token,
                salt=settings.session_hash_salt,
                require_state="",
                touch=False,
            )
        except AppError as exc:
            if exc.error_code == "SESSION_EXPIRED":
                conn.commit()
            raise
        csrf_token = issue_fresh_csrf_for_session(
            conn,
            rclient,
            current_session=session,
            salt=settings.session_hash_salt,
        )
    return {"state": session.state, "csrf_token": csrf_token}


@auth_router.post("/login")
def post_login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    settings: Settings = Depends(get_settings),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    verify_origin(
        origin_header=request.headers.get("origin"),
        referer_header=request.headers.get("referer"),
        allowed_origins=settings.allowed_origins,
        require_origin_header=False,
    )
    ip = _client_ip(request)
    check_auth_ip_rate_limit(rclient, endpoint="login", client_ip=ip)
    try:
        issued = login_with_password(
            engine,
            rclient,
            settings,
            email=payload.email,
            password=payload.password,
            actor_ip=ip,
            user_agent=request.headers.get("user-agent"),
        )
    except AppError:
        raise
    except Exception as exc:
        raise AppError(
            503,
            "SERVICE_UNAVAILABLE",
            "Authentication service is temporarily unavailable.",
            retryable=True,
            log_note=type(exc).__name__,
        ) from exc

    set_session_cookie(
        response,
        issued.session_token,
        dev_allow_insecure_localhost=settings.dev_allow_insecure_localhost,
    )
    return {"state": issued.state, "csrf_token": issued.csrf_token}


@auth_router.post("/mfa/enroll/begin")
def post_mfa_enroll_begin(
    request: Request,
    session: ActiveSession = Depends(require_csrf_for_state("enrollment_only")),
    settings: Settings = Depends(get_settings),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    started = begin_mfa_enrollment(
        engine,
        settings,
        session=session,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    return {"secret": started.secret, "otpauth_uri": started.otpauth_uri}


@auth_router.post("/mfa/enroll/confirm")
def post_mfa_enroll_confirm(
    payload: MFACodeRequest,
    request: Request,
    response: Response,
    session: ActiveSession = Depends(require_csrf_for_state("enrollment_only")),
    settings: Settings = Depends(get_settings),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    ip = _client_ip(request)
    check_auth_ip_rate_limit(rclient, endpoint="mfa_enroll", client_ip=ip)
    res = confirm_mfa_enrollment(
        engine,
        rclient,
        settings,
        session=session,
        code=payload.code,
        actor_ip=ip,
        user_agent=request.headers.get("user-agent"),
    )
    set_session_cookie(
        response,
        res.session.session_token,
        dev_allow_insecure_localhost=settings.dev_allow_insecure_localhost,
    )
    return {
        "state": res.session.state,
        "csrf_token": res.session.csrf_token,
        "recovery_codes": res.recovery_codes,
        "remaining_recovery_codes": res.remaining_recovery_codes,
        "mfa_reset_banner": res.mfa_reset_banner,
    }


@auth_router.post("/mfa/verify")
def post_mfa_verify(
    payload: MFAVerifyRequest,
    request: Request,
    response: Response,
    session: ActiveSession = Depends(require_csrf_for_state("mfa_pending")),
    settings: Settings = Depends(get_settings),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    ip = _client_ip(request)
    check_auth_ip_rate_limit(rclient, endpoint="mfa_verify", client_ip=ip)
    res = verify_mfa_challenge(
        engine,
        rclient,
        settings,
        session=session,
        code=payload.code,
        use_recovery_code=payload.use_recovery_code,
        actor_ip=ip,
        user_agent=request.headers.get("user-agent"),
    )
    set_session_cookie(
        response,
        res.session.session_token,
        dev_allow_insecure_localhost=settings.dev_allow_insecure_localhost,
    )
    return {
        "state": res.session.state,
        "csrf_token": res.session.csrf_token,
        "remaining_recovery_codes": res.remaining_recovery_codes,
        "low_recovery_codes_warning": res.low_recovery_codes_warning,
        "mfa_reset_banner": res.mfa_reset_banner,
    }


@auth_router.post("/step-up")
def post_step_up(
    payload: MFACodeRequest,
    request: Request,
    response: Response,
    session: ActiveSession = Depends(require_csrf_for_state("active")),
    settings: Settings = Depends(get_settings),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    ip = _client_ip(request)
    check_auth_ip_rate_limit(rclient, endpoint="step_up", client_ip=ip)
    rotated = perform_step_up(
        engine,
        rclient,
        settings,
        session=session,
        code=payload.code,
        actor_ip=ip,
        user_agent=request.headers.get("user-agent"),
    )
    set_session_cookie(
        response,
        rotated.session_token,
        dev_allow_insecure_localhost=settings.dev_allow_insecure_localhost,
    )
    return {
        "csrf_token": rotated.csrf_token,
        "step_up_expires_in_seconds": int(STEP_UP_FRESHNESS.total_seconds()),
    }


@auth_router.post("/logout")
def post_logout(
    request: Request,
    response: Response,
    settings: Settings = Depends(get_settings),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    verify_origin(
        origin_header=request.headers.get("origin"),
        referer_header=request.headers.get("referer"),
        allowed_origins=settings.allowed_origins,
        require_origin_header=False,
    )
    cname = cookie_name(dev_allow_insecure_localhost=settings.dev_allow_insecure_localhost)
    raw_token = request.cookies.get(cname)
    with engine.begin() as conn:
        session = validate_session(
            conn,
            rclient,
            session_token=raw_token,
            salt=settings.session_hash_salt,
            require_state="",  # Allow logout from mfa_pending, enrollment_only, or active.
            touch=False,
        )
        verify_csrf_token(
            presented_token=request.headers.get(CSRF_HEADER_NAME),
            expected_csrf_hash=session.csrf_token_hash,
            salt=settings.session_hash_salt,
        )
        revoke_session(
            conn,
            rclient,
            session_id=session.session_id,
            actor_user_id=session.user_id,
            actor_role=session.platform_role,
            reason="logout",
            actor_ip=_client_ip(request),
            user_agent=request.headers.get("user-agent"),
        )
    clear_session_cookie(response, dev_allow_insecure_localhost=settings.dev_allow_insecure_localhost)
    return {"logged_out": True}


@auth_router.post("/password/change")
def post_password_change(
    payload: PasswordChangeRequest,
    request: Request,
    response: Response,
    session: ActiveSession = Depends(require_step_up),
    settings: Settings = Depends(get_settings),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    issued = change_password(
        engine,
        rclient,
        settings,
        session=session,
        current_password=payload.current_password,
        new_password=payload.new_password,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    set_session_cookie(
        response,
        issued.session_token,
        dev_allow_insecure_localhost=settings.dev_allow_insecure_localhost,
    )
    return {"changed": True, "csrf_token": issued.csrf_token}


@auth_router.post("/recovery-codes/regenerate")
def post_regenerate_recovery_codes(
    request: Request,
    session: ActiveSession = Depends(require_step_up),
    settings: Settings = Depends(get_settings),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    codes = regenerate_recovery_codes(
        engine,
        settings,
        session=session,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    return {"recovery_codes": codes, "remaining_recovery_codes": len(codes)}


@me_router.get("")
def get_me(
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return get_me_profile(engine, session=session)
