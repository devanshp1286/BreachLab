"""0003: projects, project_members, and FK from proxy_credentials."""

from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE public.projects (
            id UUID PRIMARY KEY,
            slug TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            description TEXT NULL,
            status TEXT NOT NULL DEFAULT 'active',
            legal_hold BOOLEAN NOT NULL DEFAULT false,
            legal_hold_reason TEXT NULL,
            target_scope_version INTEGER NOT NULL DEFAULT 0,
            scope_hash CHAR(64) NOT NULL,
            unredacted_export_enabled BOOLEAN NOT NULL DEFAULT false,
            max_authz_days INTEGER NOT NULL DEFAULT 90,
            created_by UUID NOT NULL REFERENCES public.users (id),
            created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            deleted_at TIMESTAMPTZ NULL,
            purge_after TIMESTAMPTZ NULL,
            CONSTRAINT ck_projects_slug_format CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$'),
            CONSTRAINT ck_projects_status CHECK (status IN ('active', 'archived', 'soft_deleted')),
            CONSTRAINT ck_projects_scope_version CHECK (target_scope_version >= 0),
            CONSTRAINT ck_projects_max_authz_days CHECK (max_authz_days BETWEEN 1 AND 365)
        );

        CREATE TABLE public.project_members (
            project_id UUID NOT NULL REFERENCES public.projects (id) ON DELETE CASCADE,
            user_id UUID NOT NULL REFERENCES public.users (id) ON DELETE CASCADE,
            role TEXT NOT NULL,
            added_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            PRIMARY KEY (project_id, user_id),
            CONSTRAINT ck_project_members_role CHECK (role IN ('project_owner', 'tester', 'viewer'))
        );
        CREATE INDEX ix_project_members_user_id ON public.project_members (user_id);

        ALTER TABLE public.proxy_credentials
            ADD CONSTRAINT fk_proxy_credentials_project_id
            FOREIGN KEY (project_id) REFERENCES public.projects (id) ON DELETE CASCADE;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        ALTER TABLE public.proxy_credentials DROP CONSTRAINT IF EXISTS fk_proxy_credentials_project_id;
        DROP TABLE IF EXISTS public.project_members;
        DROP TABLE IF EXISTS public.projects;
        """
    )
