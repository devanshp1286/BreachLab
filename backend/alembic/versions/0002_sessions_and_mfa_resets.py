"""0002: sessions, proxy_credentials, mfa_reset_requests."""

from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE public.sessions (
            id UUID PRIMARY KEY,
            token_hash CHAR(64) NOT NULL UNIQUE,
            user_id UUID NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
            csrf_token_hash CHAR(64) NOT NULL,
            state TEXT NOT NULL,
            ip_address TEXT NULL,
            user_agent TEXT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            last_seen_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            expires_at TIMESTAMPTZ NOT NULL,
            mfa_verified_at TIMESTAMPTZ NULL,
            step_up_at TIMESTAMPTZ NULL,
            revoked_at TIMESTAMPTZ NULL,
            revoke_reason TEXT NULL,
            CONSTRAINT ck_sessions_state CHECK (state IN ('mfa_pending', 'enrollment_only', 'active'))
        );
        CREATE INDEX ix_sessions_user_id ON public.sessions (user_id);

        CREATE TABLE public.proxy_credentials (
            id UUID PRIMARY KEY,
            user_id UUID NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
            project_id UUID NOT NULL,
            session_id UUID NOT NULL REFERENCES public.sessions (id) ON DELETE CASCADE,
            token_hash CHAR(64) NOT NULL UNIQUE,
            created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            expires_at TIMESTAMPTZ NOT NULL,
            revoked_at TIMESTAMPTZ NULL
        );
        CREATE INDEX ix_proxy_credentials_user_id ON public.proxy_credentials (user_id);
        CREATE INDEX ix_proxy_credentials_project_id ON public.proxy_credentials (project_id);
        CREATE INDEX ix_proxy_credentials_session_id ON public.proxy_credentials (session_id);

        CREATE TABLE public.mfa_reset_requests (
            id UUID PRIMARY KEY,
            target_user_id UUID NOT NULL REFERENCES public.users (id),
            requested_by_id UUID NOT NULL REFERENCES public.users (id),
            approved_by_id UUID NULL REFERENCES public.users (id),
            ticket_ref TEXT NOT NULL,
            reason TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            expires_at TIMESTAMPTZ NOT NULL,
            decided_at TIMESTAMPTZ NULL,
            CONSTRAINT ck_mfa_reset_requests_status CHECK (
                status IN ('pending', 'approved', 'rejected', 'executed', 'expired')
            ),
            CONSTRAINT ck_mfa_reset_no_self_request CHECK (target_user_id <> requested_by_id),
            CONSTRAINT ck_mfa_reset_distinct_approver CHECK (
                approved_by_id IS NULL OR approved_by_id <> requested_by_id
            )
        );
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP TABLE IF EXISTS public.mfa_reset_requests;
        DROP TABLE IF EXISTS public.proxy_credentials;
        DROP TABLE IF EXISTS public.sessions;
        """
    )
