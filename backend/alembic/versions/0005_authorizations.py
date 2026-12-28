"""0005: authorizations, authorization_evidence, immutability trigger."""

from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE public.authorizations (
            id UUID PRIMARY KEY,
            project_id UUID NOT NULL REFERENCES public.projects (id) ON DELETE RESTRICT,
            target_canonical JSONB NOT NULL,
            approved_scope_version INTEGER NOT NULL,
            approved_scope_hash CHAR(64) NOT NULL,
            effective_scope_version INTEGER NOT NULL,
            effective_scope_hash CHAR(64) NOT NULL,
            requester_id UUID NOT NULL REFERENCES public.users (id),
            requester_role TEXT NOT NULL,
            approver_id UUID NULL REFERENCES public.users (id),
            approver_email TEXT NULL,
            approver_role TEXT NULL,
            external_authorizer JSONB NULL,
            start_at TIMESTAMPTZ NOT NULL,
            expires_at TIMESTAMPTZ NOT NULL,
            allowed_modes TEXT[] NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            revoked_at TIMESTAMPTZ NULL,
            revoked_by UUID NULL REFERENCES public.users (id),
            revocation_reason TEXT NULL,
            invalidated_at TIMESTAMPTZ NULL,
            invalidation_reason TEXT NULL,
            superseded_by_id UUID NULL REFERENCES public.authorizations (id),
            created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            CONSTRAINT ck_authorizations_status CHECK (
                status IN (
                    'pending',
                    'active',
                    'rejected',
                    'expired',
                    'revoked',
                    'invalidated_scope_change'
                )
            ),
            CONSTRAINT ck_authorizations_window CHECK (expires_at > start_at)
        );
        CREATE INDEX ix_authorizations_project_id ON public.authorizations (project_id);

        CREATE TABLE public.authorization_evidence (
            id UUID PRIMARY KEY,
            authorization_id UUID NOT NULL REFERENCES public.authorizations (id) ON DELETE RESTRICT,
            project_id UUID NOT NULL REFERENCES public.projects (id) ON DELETE RESTRICT,
            storage_key UUID NOT NULL UNIQUE,
            original_filename TEXT NOT NULL,
            mime_type TEXT NOT NULL,
            size_bytes BIGINT NOT NULL,
            sha256_hex CHAR(64) NOT NULL,
            key_id TEXT NOT NULL REFERENCES public.encryption_keys (key_id),
            uploaded_by UUID NOT NULL REFERENCES public.users (id),
            uploaded_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            CONSTRAINT ck_authz_evidence_mime CHECK (
                mime_type IN ('application/pdf', 'image/png', 'image/jpeg', 'text/plain')
            ),
            CONSTRAINT ck_authz_evidence_size CHECK (size_bytes > 0 AND size_bytes <= 10485760)
        );
        CREATE INDEX ix_authz_evidence_authorization_id ON public.authorization_evidence (authorization_id);
        CREATE INDEX ix_authz_evidence_project_id ON public.authorization_evidence (project_id);

        CREATE FUNCTION public.block_evidence_mutation()
        RETURNS pg_catalog.trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, pg_temp
        AS $$
        BEGIN
            RAISE EXCEPTION 'authorization_evidence rows are immutable and cannot be modified or deleted'
                USING ERRCODE = '42501';
        END;
        $$;
        REVOKE ALL ON FUNCTION public.block_evidence_mutation() FROM PUBLIC;

        CREATE TRIGGER trg_authz_evidence_no_update_delete
            BEFORE UPDATE OR DELETE ON public.authorization_evidence
            FOR EACH ROW
            EXECUTE FUNCTION public.block_evidence_mutation();

        CREATE TRIGGER trg_authz_evidence_no_truncate
            BEFORE TRUNCATE ON public.authorization_evidence
            FOR EACH STATEMENT
            EXECUTE FUNCTION public.block_evidence_mutation();
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP TRIGGER IF EXISTS trg_authz_evidence_no_truncate ON public.authorization_evidence;
        DROP TRIGGER IF EXISTS trg_authz_evidence_no_update_delete ON public.authorization_evidence;
        DROP FUNCTION IF EXISTS public.block_evidence_mutation();
        DROP TABLE IF EXISTS public.authorization_evidence;
        DROP TABLE IF EXISTS public.authorizations;
        """
    )
