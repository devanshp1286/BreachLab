"""Console-only CLI to create the first BreachLab Admin account (NO default password).

Usage (interactive):
    docker compose exec backend python -m app.cli.create_admin --email admin@example.local

Usage (piped via stdin for automation):
    printf '%s\n' "$STRONG_PASS" | docker compose exec -T backend python -m app.cli.create_admin --email admin@example.local --password-stdin

Never accepts a plaintext password on command-line arguments and never runs if an active
Admin already exists.
"""

from __future__ import annotations

import argparse
import getpass
import os
import re
import sys
import uuid

from sqlalchemy import Engine, text

from app.crypto.passwords import PasswordPolicyError, hash_password, validate_password_policy
from app.db.session import DatabaseConfig, build_engine
from app.services.audit import AuditEventInput, AuditWriteError, append_audit_event

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+\Z")


def create_first_admin(engine: Engine, *, email: str, password: str, os_user: str | None = None) -> uuid.UUID:
    """Create the initial Admin user iff zero active Admins exist; rolls back if audit fails."""
    norm_email = email.strip().lower()
    if len(norm_email) > 254 or not _EMAIL_RE.fullmatch(norm_email):
        raise ValueError("Invalid email address.")
    validate_password_policy(password)

    pw_hash = hash_password(password)
    admin_id = uuid.uuid4()
    operator = os_user or os.environ.get("USER") or f"uid:{os.getuid()}"
    hostname = os.uname().nodename

    with engine.begin() as conn:
        # Serialize bootstrap attempts globally.
        conn.execute(text("SELECT pg_catalog.pg_advisory_xact_lock(998877665544332211)"))
        active_admins = int(
            conn.execute(
                text("SELECT count(*) FROM public.users WHERE platform_role = 'admin' AND status = 'active'")
            ).scalar_one()
        )
        if active_admins > 0:
            raise RuntimeError("Refusing to create bootstrap Admin: an active Admin account already exists.")

        conn.execute(
            text(
                """
                INSERT INTO public.users (id, email, password_hash, platform_role, status)
                VALUES (
                    CAST(:id AS pg_catalog.uuid),
                    CAST(:email AS pg_catalog.text),
                    CAST(:ph AS pg_catalog.text),
                    'admin',
                    'active'
                )
                """
            ),
            {"id": str(admin_id), "email": norm_email, "ph": pw_hash},
        )
        append_audit_event(
            conn,
            AuditEventInput(
                actor_user_id=admin_id,
                service_id="cli.create_admin",
                actor_role="system",
                action="auth.bootstrap_admin_created",
                target_resource_type="user",
                target_resource_id=str(admin_id),
                outcome="success",
                reason_code="INITIAL_BOOTSTRAP",
                metadata={
                    "os_user": operator,
                    "hostname": hostname,
                    "mfa_enrollment_required": True,
                },
            ),
        )
    return admin_id


def _read_password(use_stdin: bool) -> str:
    if use_stdin:
        line = sys.stdin.readline()
        return line.rstrip("\r\n")
    pw1 = getpass.getpass("Admin password (12-128 chars): ")
    pw2 = getpass.getpass("Confirm password: ")
    if pw1 != pw2:
        raise ValueError("Passwords do not match.")
    return pw1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="create_admin",
        description="Create the first BreachLab Admin account (console-only, no default password).",
    )
    parser.add_argument("--email", required=True, help="Email address for the first Admin account.")
    parser.add_argument(
        "--password-stdin",
        action="store_true",
        help="Read the password from stdin instead of prompting interactively.",
    )
    args = parser.parse_args(argv)

    try:
        password = _read_password(args.password_stdin)
        if not password:
            raise ValueError("Password cannot be empty (no default password exists).")
        validate_password_policy(password)
        engine = build_engine(DatabaseConfig.load_for_role("app_rw"), pool_size=1, max_overflow=0)
        try:
            admin_id = create_first_admin(engine, email=args.email, password=password)
        finally:
            engine.dispose()
    except (ValueError, PasswordPolicyError, RuntimeError, AuditWriteError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(f"Created initial Admin account: {admin_id} (MFA enrollment required on first login).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
