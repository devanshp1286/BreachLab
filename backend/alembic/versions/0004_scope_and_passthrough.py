"""0004: scope_rules, passthrough_rules, lab_targets."""

from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE public.scope_rules (
            id UUID PRIMARY KEY,
            project_id UUID NOT NULL REFERENCES public.projects (id) ON DELETE CASCADE,
            rule_type TEXT NOT NULL,
            scheme TEXT NOT NULL DEFAULT 'any',
            host_pattern TEXT NOT NULL,
            is_wildcard BOOLEAN NOT NULL DEFAULT false,
            cidr CIDR NULL,
            ports INTEGER[] NOT NULL,
            path_prefix TEXT NOT NULL DEFAULT '/',
            created_by UUID NOT NULL REFERENCES public.users (id),
            created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            CONSTRAINT ck_scope_rules_type CHECK (rule_type IN ('include', 'exclude')),
            CONSTRAINT ck_scope_rules_scheme CHECK (scheme IN ('http', 'https', 'ws', 'wss', 'any')),
            CONSTRAINT ck_scope_rules_no_bare_wildcard CHECK (host_pattern <> '*'),
            CONSTRAINT ck_scope_rules_ports_nonempty CHECK (
                pg_catalog.cardinality(ports) >= 1
                AND 1 <= ALL(ports)
                AND 65535 >= ALL(ports)
            )
        );
        CREATE INDEX ix_scope_rules_project_id ON public.scope_rules (project_id);

        CREATE TABLE public.passthrough_rules (
            id UUID PRIMARY KEY,
            project_id UUID NOT NULL REFERENCES public.projects (id) ON DELETE CASCADE,
            host_pattern TEXT NOT NULL,
            is_wildcard BOOLEAN NOT NULL DEFAULT false,
            ports INTEGER[] NOT NULL,
            justification TEXT NOT NULL,
            created_by UUID NOT NULL REFERENCES public.users (id),
            created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            CONSTRAINT ck_passthrough_no_bare_wildcard CHECK (host_pattern <> '*'),
            CONSTRAINT ck_passthrough_ports_nonempty CHECK (
                pg_catalog.cardinality(ports) >= 1
                AND 1 <= ALL(ports)
                AND 65535 >= ALL(ports)
            )
        );
        CREATE INDEX ix_passthrough_rules_project_id ON public.passthrough_rules (project_id);

        CREATE TABLE public.lab_targets (
            id UUID PRIMARY KEY,
            project_id UUID NOT NULL REFERENCES public.projects (id) ON DELETE CASCADE,
            label TEXT NOT NULL,
            cidr CIDR NOT NULL,
            ports INTEGER[] NOT NULL,
            justification TEXT NOT NULL,
            expires_at TIMESTAMPTZ NOT NULL,
            status TEXT NOT NULL DEFAULT 'active',
            created_by UUID NOT NULL REFERENCES public.users (id),
            created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            revoked_at TIMESTAMPTZ NULL,
            CONSTRAINT ck_lab_targets_status CHECK (status IN ('active', 'revoked', 'expired')),
            CONSTRAINT ck_lab_targets_cidr_narrow CHECK (
                (pg_catalog.family(cidr) = 4 AND pg_catalog.masklen(cidr) BETWEEN 24 AND 32)
                OR (pg_catalog.family(cidr) = 6 AND pg_catalog.masklen(cidr) BETWEEN 112 AND 128)
            ),
            CONSTRAINT ck_lab_targets_ports_bounds CHECK (
                pg_catalog.cardinality(ports) BETWEEN 1 AND 16
                AND 1 <= ALL(ports)
                AND 65535 >= ALL(ports)
            )
        );
        CREATE INDEX ix_lab_targets_project_id ON public.lab_targets (project_id);
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP TABLE IF EXISTS public.lab_targets;
        DROP TABLE IF EXISTS public.passthrough_rules;
        DROP TABLE IF EXISTS public.scope_rules;
        """
    )
