"""0012: RLS-protected inline table for small (<= 64 KB) AES-256-GCM history/WS blobs."""

from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        -- Small (<= 64 KB) encrypted history/WS blobs stored atomically alongside proxy_history rows
        -- so PostgreSQL WAL group-commit sustains >= 50 RPS without per-batch host fsync stalls.
        -- Payloads > 64 KB continue using encrypted UUID/pack files on HISTORY_STORAGE_DIR.
        CREATE TABLE public.proxy_history_inline_blobs (
            blob_key TEXT PRIMARY KEY,
            project_id UUID NOT NULL REFERENCES public.projects (id) ON DELETE CASCADE,
            history_id UUID NOT NULL,
            part TEXT NOT NULL,
            ciphertext BYTEA NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            CONSTRAINT ck_inline_blob_key_fmt CHECK (blob_key ~ '^inline:[0-9a-f-]{36}$'),
            CONSTRAINT ck_inline_blob_part CHECK (part IN ('request', 'response', 'ws')),
            CONSTRAINT ck_inline_blob_ct_cap CHECK (pg_catalog.octet_length(ciphertext) BETWEEN 1 AND 66560),
            CONSTRAINT fk_inline_blob_history_same_project
                FOREIGN KEY (project_id, history_id)
                REFERENCES public.proxy_history (project_id, id)
                ON DELETE CASCADE
        );
        CREATE INDEX ix_inline_blobs_project_history
            ON public.proxy_history_inline_blobs (project_id, history_id);

        REVOKE ALL ON TABLE public.proxy_history_inline_blobs FROM PUBLIC;
        GRANT SELECT, INSERT, DELETE ON TABLE public.proxy_history_inline_blobs TO app_rw;

        ALTER TABLE public.proxy_history_inline_blobs ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.proxy_history_inline_blobs FORCE ROW LEVEL SECURITY;

        CREATE POLICY proxy_history_inline_blobs_select ON public.proxy_history_inline_blobs
            FOR SELECT USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );
        CREATE POLICY proxy_history_inline_blobs_insert ON public.proxy_history_inline_blobs
            FOR INSERT WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );
        CREATE POLICY proxy_history_inline_blobs_delete ON public.proxy_history_inline_blobs
            FOR DELETE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                )
            );
        """
    )


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS public.proxy_history_inline_blobs;")
