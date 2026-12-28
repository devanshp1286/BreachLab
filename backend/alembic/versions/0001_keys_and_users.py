"""0001: encryption_keys, users, user_mfa, recovery_codes."""

from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE public.encryption_keys (
            key_id TEXT PRIMARY KEY,
            scope TEXT NOT NULL,
            project_id UUID NULL,
            wrapped_dek BYTEA NULL,
            algorithm TEXT NOT NULL DEFAULT 'AES-256-GCM',
            status TEXT NOT NULL DEFAULT 'active',
            created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            rotated_at TIMESTAMPTZ NULL,
            shredded_at TIMESTAMPTZ NULL,
            CONSTRAINT ck_encryption_keys_scope CHECK (scope IN ('global', 'project')),
            CONSTRAINT ck_encryption_keys_status CHECK (status IN ('active', 'rotated', 'shredded')),
            CONSTRAINT ck_encryption_keys_scope_project CHECK (
                (scope = 'global' AND project_id IS NULL)
                OR (scope = 'project' AND project_id IS NOT NULL)
            )
        );
        CREATE INDEX ix_encryption_keys_project_id ON public.encryption_keys (project_id);

        CREATE TABLE public.users (
            id UUID PRIMARY KEY,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            platform_role TEXT NOT NULL DEFAULT 'standard',
            status TEXT NOT NULL DEFAULT 'active',
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TIMESTAMPTZ NULL,
            lockout_level INTEGER NOT NULL DEFAULT 0,
            mfa_reset_banner BOOLEAN NOT NULL DEFAULT false,
            created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            deactivated_at TIMESTAMPTZ NULL,
            CONSTRAINT ck_users_platform_role CHECK (platform_role IN ('admin', 'auditor', 'standard')),
            CONSTRAINT ck_users_status CHECK (status IN ('active', 'disabled', 'deactivated')),
            CONSTRAINT ck_users_failed_attempts CHECK (failed_attempts >= 0),
            CONSTRAINT ck_users_lockout_level CHECK (lockout_level >= 0)
        );

        CREATE TABLE public.user_mfa (
            user_id UUID PRIMARY KEY REFERENCES public.users (id) ON DELETE CASCADE,
            encrypted_totp_secret BYTEA NOT NULL,
            key_id TEXT NOT NULL REFERENCES public.encryption_keys (key_id),
            last_used_step BIGINT NULL,
            enrolled_at TIMESTAMPTZ NULL
        );

        CREATE TABLE public.recovery_codes (
            id UUID PRIMARY KEY,
            user_id UUID NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
            code_hash TEXT NOT NULL,
            used_at TIMESTAMPTZ NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now()
        );
        CREATE INDEX ix_recovery_codes_user_id ON public.recovery_codes (user_id);
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP TABLE IF EXISTS public.recovery_codes;
        DROP TABLE IF EXISTS public.user_mfa;
        DROP TABLE IF EXISTS public.users;
        DROP TABLE IF EXISTS public.encryption_keys;
        """
    )
