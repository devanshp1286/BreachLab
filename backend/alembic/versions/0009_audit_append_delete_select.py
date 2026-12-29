"""0009: grant SELECT (user_id) on user_mfa and recovery_codes to audit_append.

PostgreSQL requires SELECT privilege on columns referenced in DELETE ... WHERE
clauses. Granting strictly column-level SELECT (user_id) lets the offline
break-glass CLI delete target MFA rows and recovery codes without allowing
audit_append to read encrypted_totp_secret or code_hash.
"""

from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        GRANT SELECT (user_id) ON TABLE public.user_mfa TO audit_append;
        GRANT SELECT (user_id) ON TABLE public.recovery_codes TO audit_append;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        REVOKE SELECT (user_id) ON TABLE public.user_mfa FROM audit_append;
        REVOKE SELECT (user_id) ON TABLE public.recovery_codes FROM audit_append;
        """
    )
