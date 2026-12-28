"""0006: kill_switch_state and budget_configs."""

from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE public.kill_switch_state (
            scope_key TEXT PRIMARY KEY,
            stopped BOOLEAN NOT NULL DEFAULT false,
            reason TEXT NULL,
            engaged_by UUID NULL REFERENCES public.users (id),
            engaged_at TIMESTAMPTZ NULL,
            resumed_by UUID NULL REFERENCES public.users (id),
            resumed_at TIMESTAMPTZ NULL,
            version INTEGER NOT NULL DEFAULT 1
        );

        INSERT INTO public.kill_switch_state (scope_key, stopped, version)
        VALUES ('global', false, 1);

        CREATE TABLE public.budget_configs (
            scope_key TEXT PRIMARY KEY,
            rps INTEGER NOT NULL,
            rpm INTEGER NOT NULL,
            rpd BIGINT NOT NULL,
            bytes_per_day BIGINT NOT NULL,
            max_http_conn INTEGER NOT NULL,
            max_ws_conn INTEGER NOT NULL,
            updated_by UUID NULL REFERENCES public.users (id),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            CONSTRAINT ck_budget_positive CHECK (
                rps > 0 AND rpm > 0 AND rpd > 0 AND bytes_per_day > 0
                AND max_http_conn > 0 AND max_ws_conn > 0
            )
        );

        INSERT INTO public.budget_configs (
            scope_key, rps, rpm, rpd, bytes_per_day, max_http_conn, max_ws_conn
        )
        VALUES ('global', 200, 6000, 500000, 53687091200, 200, 50);
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP TABLE IF EXISTS public.budget_configs;
        DROP TABLE IF EXISTS public.kill_switch_state;
        """
    )
