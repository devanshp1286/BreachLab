"""Console-only offline break-glass MFA reset CLI (runs via `audit_append` DB role).

Never imported by the FastAPI application and never exposed via HTTP API, UI, Redis,
or any network socket.

Usage (sole active Admin):
    python -m app.cli.offline_mfa_reset --email admin@example.local --reason "INC-101 lost phone"

Usage (2+ active Admins simultaneously locked out; requires explicit break-glass flag):
    python -m app.cli.offline_mfa_reset --email admin@example.local --reason "INC-102 both locked" --break-glass
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import Engine, text

from app.config import ConfigError, _validate_secret_file
from app.db.rls import clear_rls_context, set_rls_context
from app.db.session import DatabaseConfig, build_engine
from app.services.admin import ADMIN_MUTATION_LOCK_KEY
from app.services.audit import AuditEventInput, AuditWriteError, append_audit_event

WS_REVOCATION_CHANNEL = "ws:revocations"
BREAK_GLASS_PHRASE = "BREAK-GLASS"


@dataclass(frozen=True, slots=True)
class OfflineResetResult:
    target_user_id: uuid.UUID
    target_email: str
    active_admin_count: int
    break_glass: bool
    revoked_sessions: int
    revoked_token_hashes: tuple[str, ...]
    redis_notified: bool


def _clean_reason(raw: str) -> str:
    reason = raw.strip()
    if len(reason) < 5 or len(reason) > 500:
        raise ValueError("--reason must be between 5 and 500 characters.")
    return reason


def _resolve_target(
    conn,
    *,
    email: str | None,
    user_id: uuid.UUID | None,
    for_update: bool,
) -> tuple[uuid.UUID, str, int]:
    suffix = " FOR UPDATE" if for_update else ""
    active_admins = conn.execute(
        text(
            f"""
            SELECT id, email
              FROM public.users
             WHERE platform_role = 'admin'
               AND status = 'active'
             ORDER BY id ASC{suffix}
            """
        )
    ).all()
    active_admin_count = len(active_admins)

    if email is not None:
        norm_email = email.strip().lower()
        target = conn.execute(
            text(
                f"""
                SELECT id, email, platform_role, status
                  FROM public.users
                 WHERE email = CAST(:email AS pg_catalog.text){suffix}
                """
            ),
            {"email": norm_email},
        ).one_or_none()
    else:
        assert user_id is not None
        target = conn.execute(
            text(
                f"""
                SELECT id, email, platform_role, status
                  FROM public.users
                 WHERE id = CAST(:uid AS pg_catalog.uuid){suffix}
                """
            ),
            {"uid": str(user_id)},
        ).one_or_none()

    if target is None:
        raise ValueError("Target Admin account was not found.")
    if str(target.platform_role) != "admin":
        raise ValueError("Target account is not an Admin; use the Admin UI/API MFA reset instead.")
    if str(target.status) != "active":
        raise ValueError(f"Target Admin account is not active (status={target.status}).")

    tid = target.id if isinstance(target.id, uuid.UUID) else uuid.UUID(str(target.id))
    return tid, str(target.email), active_admin_count


def _notify_redis_revocation(target_user_id: uuid.UUID, token_hashes: tuple[str, ...]) -> bool:
    """Best-effort post-commit Redis cache eviction and WS revocation broadcast.

    Does not expose any Redis listener/command surface; if Redis secrets are absent
    (pure DB-only console environment), returns False cleanly because PostgreSQL
    remains the authoritative session store checked on every request.
    """
    secrets_dir = Path(os.environ.get("SECRETS_DIR", "/run/secrets"))
    pw_path = secrets_dir / "redis_password"
    if not pw_path.exists():
        return False
    try:
        import redis

        redis_pw = _validate_secret_file(pw_path)
        redis_host = os.environ.get("REDIS_HOST", "redis").strip()
        redis_port = int(os.environ.get("REDIS_PORT", "6379"))
        redis_user = os.environ.get("REDIS_USERNAME", "breachlab_app").strip()
        rclient = redis.Redis(
            host=redis_host,
            port=redis_port,
            username=redis_user,
            password=redis_pw,
            socket_connect_timeout=2.0,
            socket_timeout=2.0,
            decode_responses=True,
        )
        try:
            for th in token_hashes:
                rclient.delete(f"sess:{th}")
            rclient.publish(
                WS_REVOCATION_CHANNEL,
                json.dumps(
                    {
                        "type": "user_revoked",
                        "user_id": str(target_user_id),
                        "reason": "offline_mfa_reset",
                    },
                    separators=(",", ":"),
                ),
            )
            return True
        finally:
            rclient.close()
    except Exception as exc:
        print(
            f"WARNING: Reset committed in PostgreSQL, but Redis revocation notify failed ({type(exc).__name__}).",
            file=sys.stderr,
        )
        return False


def execute_offline_mfa_reset(
    engine: Engine,
    *,
    email: str | None = None,
    user_id: uuid.UUID | None = None,
    reason: str,
    break_glass: bool = False,
    os_user: str | None = None,
    notify_redis: bool = True,
) -> OfflineResetResult:
    """Execute the offline MFA reset atomically; rolls back completely if audit logging fails."""
    if (email is None) == (user_id is None):
        raise ValueError("Specify exactly one of --email or --user-id.")
    clean_reason = _clean_reason(reason)
    operator = os_user or os.environ.get("USER") or f"uid:{os.getuid()}"
    hostname = os.uname().nodename
    now = datetime.now(timezone.utc)

    with engine.begin() as conn:
        conn.execute(text("SELECT pg_catalog.pg_advisory_xact_lock(:lk)"), {"lk": ADMIN_MUTATION_LOCK_KEY})
        target_id, target_email, active_admin_count = _resolve_target(
            conn,
            email=email,
            user_id=user_id,
            for_update=True,
        )
        if active_admin_count >= 2 and not break_glass:
            raise RuntimeError(
                f"Refusing offline MFA reset: {active_admin_count} active Admin accounts exist. "
                "Use dual-control approval by a second Admin, or pass --break-glass if multiple "
                "Admins are simultaneously locked out."
            )

        conn.execute(
            text("DELETE FROM public.user_mfa WHERE user_id = CAST(:uid AS pg_catalog.uuid)"),
            {"uid": str(target_id)},
        )
        conn.execute(
            text("DELETE FROM public.recovery_codes WHERE user_id = CAST(:uid AS pg_catalog.uuid)"),
            {"uid": str(target_id)},
        )
        conn.execute(
            text("UPDATE public.users SET mfa_reset_banner = true WHERE id = CAST(:uid AS pg_catalog.uuid)"),
            {"uid": str(target_id)},
        )

        revoked_rows = conn.execute(
            text(
                """
                UPDATE public.sessions
                   SET revoked_at = CAST(:now AS pg_catalog.timestamptz),
                       revoke_reason = 'offline_mfa_reset'
                 WHERE user_id = CAST(:uid AS pg_catalog.uuid)
                   AND revoked_at IS NULL
                RETURNING id, token_hash
                """
            ),
            {"now": now, "uid": str(target_id)},
        ).all()
        revoked_hashes = tuple(str(r.token_hash).strip() for r in revoked_rows)

        # proxy_credentials enforces FORCE RLS; scope elevation strictly to this revocation UPDATE.
        set_rls_context(conn, platform_role="admin")
        try:
            conn.execute(
                text(
                    """
                    UPDATE public.proxy_credentials
                       SET revoked_at = CAST(:now AS pg_catalog.timestamptz)
                     WHERE user_id = CAST(:uid AS pg_catalog.uuid)
                       AND revoked_at IS NULL
                    """
                ),
                {"now": now, "uid": str(target_id)},
            )
        finally:
            clear_rls_context(conn)

        break_glass_flag = bool(break_glass)
        # Non-suppressible audit event; AuditWriteError rolls back the entire transaction.
        append_audit_event(
            conn,
            AuditEventInput(
                actor_user_id=None,
                service_id="cli.offline_mfa_reset",
                actor_role="system",
                action="auth.offline_mfa_reset",
                target_resource_type="user",
                target_resource_id=str(target_id),
                outcome="success",
                reason_code="BREAK_GLASS_MFA_RESET" if break_glass_flag else "SOLE_ADMIN_MFA_RESET",
                metadata={
                    "os_user": operator,
                    "hostname": hostname,
                    "break_glass": break_glass_flag,
                    "active_admin_count": active_admin_count,
                    "reason": clean_reason,
                    "revoked_sessions": len(revoked_hashes),
                },
            ),
        )

    redis_notified = _notify_redis_revocation(target_id, revoked_hashes) if notify_redis else False
    return OfflineResetResult(
        target_user_id=target_id,
        target_email=target_email,
        active_admin_count=active_admin_count,
        break_glass=break_glass_flag,
        revoked_sessions=len(revoked_hashes),
        revoked_token_hashes=revoked_hashes,
        redis_notified=redis_notified,
    )


def _prompt_line(prompt: str) -> str:
    sys.stdout.write(prompt)
    sys.stdout.flush()
    return sys.stdin.readline().rstrip("\r\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="offline_mfa_reset",
        description="Console-only audited offline MFA reset for BreachLab Admin accounts.",
    )
    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument("--email", help="Email address of the target active Admin account.")
    target_group.add_argument("--user-id", help="UUID of the target active Admin account.")
    parser.add_argument("--reason", required=True, help="Mandatory incident/ticket reason (5-500 chars).")
    parser.add_argument(
        "--break-glass",
        action="store_true",
        help="Explicitly authorize offline reset when 2 or more active Admin accounts exist.",
    )
    args = parser.parse_args(argv)

    target_uid: uuid.UUID | None = None
    if args.user_id is not None:
        try:
            target_uid = uuid.UUID(args.user_id)
        except ValueError:
            print("ERROR: --user-id must be a valid UUID.", file=sys.stderr)
            return 1

    try:
        clean_reason = _clean_reason(args.reason)
        engine = build_engine(DatabaseConfig.load_for_role("audit_append"), pool_size=1, max_overflow=0)
        try:
            # Read-only pre-flight check so refused calls fail before prompting.
            with engine.begin() as conn:
                _, target_email, active_admin_count = _resolve_target(
                    conn,
                    email=args.email,
                    user_id=target_uid,
                    for_update=False,
                )
            if active_admin_count >= 2 and not args.break_glass:
                raise RuntimeError(
                    f"Refusing offline MFA reset: {active_admin_count} active Admin accounts exist. "
                    "Use dual-control approval by a second Admin, or pass --break-glass if multiple "
                    "Admins are simultaneously locked out."
                )

            confirm_email = _prompt_line(f"Type target Admin email ({target_email}) to confirm MFA reset: ").strip().lower()
            if confirm_email != target_email.lower():
                raise RuntimeError("Confirmation email did not match; aborting.")

            if active_admin_count >= 2 and args.break_glass:
                confirm_bg = _prompt_line(
                    f"{active_admin_count} active Admins exist. Type {BREAK_GLASS_PHRASE} to confirm break-glass reset: "
                ).strip()
                if confirm_bg != BREAK_GLASS_PHRASE:
                    raise RuntimeError("Break-glass acknowledgment did not match; aborting.")

            res = execute_offline_mfa_reset(
                engine,
                email=args.email,
                user_id=target_uid,
                reason=clean_reason,
                break_glass=bool(args.break_glass),
            )
        finally:
            engine.dispose()
    except (ValueError, RuntimeError, ConfigError, AuditWriteError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(
        f"Offline MFA reset completed for {res.target_email} ({res.target_user_id}). "
        f"active_admin_count={res.active_admin_count} break_glass={str(res.break_glass).lower()} "
        f"revoked_sessions={res.revoked_sessions} redis_notified={str(res.redis_notified).lower()}."
    )
    if res.break_glass and res.active_admin_count >= 2:
        print("NOTICE: Alert remaining active Admin accounts about this audited break-glass reset.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
