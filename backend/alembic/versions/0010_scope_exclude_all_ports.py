"""0010: allow exclude scope rules with empty ports array (meaning all ports)."""

from alembic import op

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        ALTER TABLE public.scope_rules
            DROP CONSTRAINT ck_scope_rules_ports_nonempty;

        ALTER TABLE public.scope_rules
            ADD CONSTRAINT ck_scope_rules_ports_nonempty CHECK (
                (
                    rule_type = 'include'
                    AND pg_catalog.cardinality(ports) >= 1
                    AND 1 <= ALL(ports)
                    AND 65535 >= ALL(ports)
                )
                OR (
                    rule_type = 'exclude'
                    AND (
                        pg_catalog.cardinality(ports) = 0
                        OR (1 <= ALL(ports) AND 65535 >= ALL(ports))
                    )
                )
            );
        """
    )


def downgrade() -> None:
    op.execute(
        """
        ALTER TABLE public.scope_rules
            DROP CONSTRAINT ck_scope_rules_ports_nonempty;

        ALTER TABLE public.scope_rules
            ADD CONSTRAINT ck_scope_rules_ports_nonempty CHECK (
                pg_catalog.cardinality(ports) >= 1
                AND 1 <= ALL(ports)
                AND 65535 >= ALL(ports)
            );
        """
    )
