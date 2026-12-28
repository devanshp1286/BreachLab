"""0008: least-privilege grants, ENABLE + FORCE ROW LEVEL SECURITY, fail-closed policies."""

from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        -- Revoke default privileges on all migrator-owned public tables from PUBLIC
        -- (public.audit_chain_head is owned by audit_chain_owner and already revoked in 0007).
        REVOKE ALL ON TABLE
            public.encryption_keys,
            public.users,
            public.user_mfa,
            public.recovery_codes,
            public.sessions,
            public.proxy_credentials,
            public.mfa_reset_requests,
            public.projects,
            public.project_members,
            public.scope_rules,
            public.passthrough_rules,
            public.lab_targets,
            public.authorizations,
            public.authorization_evidence,
            public.kill_switch_state,
            public.budget_configs,
            public.audit_events,
            public.audit_checkpoints
        FROM PUBLIC;

        -- Runtime app_rw grants (least privilege).
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
            public.encryption_keys,
            public.users,
            public.user_mfa,
            public.recovery_codes,
            public.sessions,
            public.proxy_credentials,
            public.mfa_reset_requests,
            public.projects,
            public.project_members,
            public.scope_rules,
            public.passthrough_rules,
            public.lab_targets,
            public.kill_switch_state,
            public.budget_configs
        TO app_rw;

        -- authorizations: no DELETE grant.
        GRANT SELECT, INSERT, UPDATE ON TABLE public.authorizations TO app_rw;
        -- authorization_evidence: append-only (no UPDATE/DELETE/TRUNCATE).
        GRANT SELECT, INSERT ON TABLE public.authorization_evidence TO app_rw;
        -- audit_events & audit_checkpoints: append-only (no UPDATE/DELETE/TRUNCATE).
        GRANT SELECT, INSERT ON TABLE public.audit_events TO app_rw;
        GRANT SELECT, INSERT ON TABLE public.audit_checkpoints TO app_rw;

        -- audit_append grants (used by offline break-glass CLI).
        GRANT SELECT, INSERT ON TABLE public.audit_events TO audit_append;
        GRANT SELECT, INSERT ON TABLE public.audit_checkpoints TO audit_append;
        GRANT SELECT, UPDATE (mfa_reset_banner) ON TABLE public.users TO audit_append;
        GRANT DELETE ON TABLE public.user_mfa TO audit_append;
        GRANT DELETE ON TABLE public.recovery_codes TO audit_append;
        GRANT SELECT, UPDATE (revoked_at, revoke_reason) ON TABLE public.sessions TO audit_append;
        GRANT SELECT, UPDATE (revoked_at) ON TABLE public.proxy_credentials TO audit_append;

        -- Enable & FORCE RLS on all project-owned tables and audit_events.
        ALTER TABLE public.projects ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.projects FORCE ROW LEVEL SECURITY;

        ALTER TABLE public.project_members ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.project_members FORCE ROW LEVEL SECURITY;

        ALTER TABLE public.proxy_credentials ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.proxy_credentials FORCE ROW LEVEL SECURITY;

        ALTER TABLE public.scope_rules ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.scope_rules FORCE ROW LEVEL SECURITY;

        ALTER TABLE public.passthrough_rules ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.passthrough_rules FORCE ROW LEVEL SECURITY;

        ALTER TABLE public.lab_targets ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.lab_targets FORCE ROW LEVEL SECURITY;

        ALTER TABLE public.authorizations ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.authorizations FORCE ROW LEVEL SECURITY;

        ALTER TABLE public.authorization_evidence ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.authorization_evidence FORCE ROW LEVEL SECURITY;

        ALTER TABLE public.audit_events ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.audit_events FORCE ROW LEVEL SECURITY;

        -- project_members (no subquery on projects -> no policy recursion).
        CREATE POLICY project_members_select ON public.project_members
            FOR SELECT USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                OR user_id = NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')::pg_catalog.uuid
            );
        CREATE POLICY project_members_write ON public.project_members
            FOR INSERT WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                )
            );
        CREATE POLICY project_members_update ON public.project_members
            FOR UPDATE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                )
            ) WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                )
            );
        CREATE POLICY project_members_delete ON public.project_members
            FOR DELETE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                )
            );

        -- projects.
        CREATE POLICY projects_select ON public.projects
            FOR SELECT USING (
                pg_catalog.current_setting('app.platform_role', true) IN ('admin', 'auditor')
                OR id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                OR EXISTS (
                    SELECT 1 FROM public.project_members AS pm
                     WHERE pm.project_id = projects.id
                       AND pm.user_id = NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')::pg_catalog.uuid
                )
            );
        CREATE POLICY projects_insert ON public.projects
            FOR INSERT WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
            );
        CREATE POLICY projects_update ON public.projects
            FOR UPDATE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                )
            ) WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                )
            );
        CREATE POLICY projects_delete ON public.projects
            FOR DELETE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
            );

        -- proxy_credentials (allow audit_append offline CLI revocation via platform_role='cli_reset'?)
        -- Wait: offline CLI runs as audit_append with explicit transaction-local app.platform_role='admin'
        -- only for revoking target user's sessions/proxy credentials.
        CREATE POLICY proxy_credentials_select ON public.proxy_credentials
            FOR SELECT USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND (
                        pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                        OR user_id = NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')::pg_catalog.uuid
                    )
                )
            );
        CREATE POLICY proxy_credentials_insert ON public.proxy_credentials
            FOR INSERT WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                    AND user_id = NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')::pg_catalog.uuid
                )
            );
        CREATE POLICY proxy_credentials_update ON public.proxy_credentials
            FOR UPDATE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND (
                        pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                        OR user_id = NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')::pg_catalog.uuid
                    )
                )
            ) WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND (
                        pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                        OR user_id = NULLIF(pg_catalog.current_setting('app.current_user_id', true), '')::pg_catalog.uuid
                    )
                )
            );
        CREATE POLICY proxy_credentials_delete ON public.proxy_credentials
            FOR DELETE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                )
            );

        -- scope_rules.
        CREATE POLICY scope_rules_select ON public.scope_rules
            FOR SELECT USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
            );
        CREATE POLICY scope_rules_insert ON public.scope_rules
            FOR INSERT WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                )
            );
        CREATE POLICY scope_rules_update ON public.scope_rules
            FOR UPDATE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                )
            ) WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                )
            );
        CREATE POLICY scope_rules_delete ON public.scope_rules
            FOR DELETE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                )
            );

        -- passthrough_rules.
        CREATE POLICY passthrough_rules_select ON public.passthrough_rules
            FOR SELECT USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
            );
        CREATE POLICY passthrough_rules_insert ON public.passthrough_rules
            FOR INSERT WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                )
            );
        CREATE POLICY passthrough_rules_update ON public.passthrough_rules
            FOR UPDATE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                )
            ) WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                )
            );
        CREATE POLICY passthrough_rules_delete ON public.passthrough_rules
            FOR DELETE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                )
            );

        -- lab_targets (Admin-only mutations).
        CREATE POLICY lab_targets_select ON public.lab_targets
            FOR SELECT USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
            );
        CREATE POLICY lab_targets_insert ON public.lab_targets
            FOR INSERT WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
            );
        CREATE POLICY lab_targets_update ON public.lab_targets
            FOR UPDATE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
            ) WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
            );
        CREATE POLICY lab_targets_delete ON public.lab_targets
            FOR DELETE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
            );

        -- authorizations (Auditor may read metadata; no DELETE).
        CREATE POLICY authorizations_select ON public.authorizations
            FOR SELECT USING (
                pg_catalog.current_setting('app.platform_role', true) IN ('admin', 'auditor')
                OR project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
            );
        CREATE POLICY authorizations_insert ON public.authorizations
            FOR INSERT WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );
        CREATE POLICY authorizations_update ON public.authorizations
            FOR UPDATE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                )
            ) WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                )
            );

        -- authorization_evidence (no Auditor read; append-only).
        CREATE POLICY authz_evidence_select ON public.authorization_evidence
            FOR SELECT USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
            );
        CREATE POLICY authz_evidence_insert ON public.authorization_evidence
            FOR INSERT WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );

        -- audit_events: Admin/Auditor view all; Project Owner views own project only (never global);
        -- Tester/Viewer/unset see 0 rows. Direct unchained INSERT denied; must use append_audit_event().
        CREATE POLICY audit_events_select ON public.audit_events
            FOR SELECT USING (
                pg_catalog.current_setting('app.platform_role', true) IN ('admin', 'auditor')
                OR (
                    pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                    AND project_id IS NOT NULL
                    AND project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                )
            );
        CREATE POLICY audit_events_insert_deny_direct ON public.audit_events
            FOR INSERT WITH CHECK (false);
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP POLICY IF EXISTS audit_events_insert_deny_direct ON public.audit_events;
        DROP POLICY IF EXISTS audit_events_select ON public.audit_events;
        DROP POLICY IF EXISTS authz_evidence_insert ON public.authorization_evidence;
        DROP POLICY IF EXISTS authz_evidence_select ON public.authorization_evidence;
        DROP POLICY IF EXISTS authorizations_update ON public.authorizations;
        DROP POLICY IF EXISTS authorizations_insert ON public.authorizations;
        DROP POLICY IF EXISTS authorizations_select ON public.authorizations;
        DROP POLICY IF EXISTS lab_targets_delete ON public.lab_targets;
        DROP POLICY IF EXISTS lab_targets_update ON public.lab_targets;
        DROP POLICY IF EXISTS lab_targets_insert ON public.lab_targets;
        DROP POLICY IF EXISTS lab_targets_select ON public.lab_targets;
        DROP POLICY IF EXISTS passthrough_rules_delete ON public.passthrough_rules;
        DROP POLICY IF EXISTS passthrough_rules_update ON public.passthrough_rules;
        DROP POLICY IF EXISTS passthrough_rules_insert ON public.passthrough_rules;
        DROP POLICY IF EXISTS passthrough_rules_select ON public.passthrough_rules;
        DROP POLICY IF EXISTS scope_rules_delete ON public.scope_rules;
        DROP POLICY IF EXISTS scope_rules_update ON public.scope_rules;
        DROP POLICY IF EXISTS scope_rules_insert ON public.scope_rules;
        DROP POLICY IF EXISTS scope_rules_select ON public.scope_rules;
        DROP POLICY IF EXISTS proxy_credentials_delete ON public.proxy_credentials;
        DROP POLICY IF EXISTS proxy_credentials_update ON public.proxy_credentials;
        DROP POLICY IF EXISTS proxy_credentials_insert ON public.proxy_credentials;
        DROP POLICY IF EXISTS proxy_credentials_select ON public.proxy_credentials;
        DROP POLICY IF EXISTS projects_delete ON public.projects;
        DROP POLICY IF EXISTS projects_update ON public.projects;
        DROP POLICY IF EXISTS projects_insert ON public.projects;
        DROP POLICY IF EXISTS projects_select ON public.projects;
        DROP POLICY IF EXISTS project_members_delete ON public.project_members;
        DROP POLICY IF EXISTS project_members_update ON public.project_members;
        DROP POLICY IF EXISTS project_members_insert ON public.project_members;
        DROP POLICY IF EXISTS project_members_select ON public.project_members;

        ALTER TABLE public.audit_events NO FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.audit_events DISABLE ROW LEVEL SECURITY;
        ALTER TABLE public.authorization_evidence NO FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.authorization_evidence DISABLE ROW LEVEL SECURITY;
        ALTER TABLE public.authorizations NO FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.authorizations DISABLE ROW LEVEL SECURITY;
        ALTER TABLE public.lab_targets NO FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.lab_targets DISABLE ROW LEVEL SECURITY;
        ALTER TABLE public.passthrough_rules NO FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.passthrough_rules DISABLE ROW LEVEL SECURITY;
        ALTER TABLE public.scope_rules NO FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.scope_rules DISABLE ROW LEVEL SECURITY;
        ALTER TABLE public.proxy_credentials NO FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.proxy_credentials DISABLE ROW LEVEL SECURITY;
        ALTER TABLE public.project_members NO FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.project_members DISABLE ROW LEVEL SECURITY;
        ALTER TABLE public.projects NO FORCE ROW LEVEL SECURITY;
        ALTER TABLE public.projects DISABLE ROW LEVEL SECURITY;

        REVOKE ALL ON TABLE
            public.encryption_keys,
            public.users,
            public.user_mfa,
            public.recovery_codes,
            public.sessions,
            public.proxy_credentials,
            public.mfa_reset_requests,
            public.projects,
            public.project_members,
            public.scope_rules,
            public.passthrough_rules,
            public.lab_targets,
            public.authorizations,
            public.authorization_evidence,
            public.kill_switch_state,
            public.budget_configs,
            public.audit_events,
            public.audit_checkpoints
        FROM app_rw, audit_append;
        """
    )
