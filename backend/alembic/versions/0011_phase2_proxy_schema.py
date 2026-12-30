"""0011: Phase 2 proxy, CA, intercept, match-replace, history, WS, and storage schema."""

from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        -- Phase 2 columns on existing projects table (safe defaults for populated DBs).
        ALTER TABLE public.projects
            ADD COLUMN allow_invalid_upstream_tls BOOLEAN NOT NULL DEFAULT false,
            ADD COLUMN custom_redacted_headers TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];

        ALTER TABLE public.projects
            ADD CONSTRAINT ck_projects_custom_redacted_headers_cap CHECK (
                pg_catalog.cardinality(custom_redacted_headers) <= 50
            );

        -- Per-project CA root certificate & DEK-encrypted private key (never downloadable).
        CREATE TABLE public.project_cas (
            id UUID PRIMARY KEY,
            project_id UUID NOT NULL REFERENCES public.projects (id) ON DELETE CASCADE,
            key_id TEXT NOT NULL REFERENCES public.encryption_keys (key_id),
            status TEXT NOT NULL DEFAULT 'active',
            common_name TEXT NOT NULL,
            algorithm TEXT NOT NULL DEFAULT 'RSA-3072',
            cert_pem TEXT NOT NULL,
            cert_fingerprint_sha256 CHAR(64) NOT NULL,
            encrypted_private_key BYTEA NOT NULL,
            not_before TIMESTAMPTZ NOT NULL,
            not_after TIMESTAMPTZ NOT NULL,
            created_by UUID NOT NULL REFERENCES public.users (id),
            created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            rotated_at TIMESTAMPTZ NULL,
            rotated_by UUID NULL REFERENCES public.users (id),
            CONSTRAINT ck_project_cas_status CHECK (status IN ('active', 'rotated', 'revoked')),
            CONSTRAINT ck_project_cas_algorithm CHECK (algorithm = 'RSA-3072'),
            CONSTRAINT ck_project_cas_fingerprint CHECK (cert_fingerprint_sha256 ~ '^[0-9a-f]{64}$'),
            CONSTRAINT ck_project_cas_validity CHECK (not_after > not_before)
        );
        CREATE UNIQUE INDEX uq_project_cas_one_active
            ON public.project_cas (project_id)
            WHERE status = 'active';
        CREATE INDEX ix_project_cas_project_created
            ON public.project_cas (project_id, created_at DESC);

        -- Per-project intercept settings.
        CREATE TABLE public.intercept_settings (
            project_id UUID PRIMARY KEY REFERENCES public.projects (id) ON DELETE CASCADE,
            intercept_http_requests BOOLEAN NOT NULL DEFAULT false,
            intercept_http_responses BOOLEAN NOT NULL DEFAULT false,
            intercept_ws_messages BOOLEAN NOT NULL DEFAULT false,
            queue_soft_cap INTEGER NOT NULL DEFAULT 100,
            queue_hard_cap INTEGER NOT NULL DEFAULT 500,
            hold_timeout_seconds INTEGER NOT NULL DEFAULT 120,
            updated_by UUID NULL REFERENCES public.users (id),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            CONSTRAINT ck_intercept_settings_soft_cap CHECK (queue_soft_cap BETWEEN 1 AND 500),
            CONSTRAINT ck_intercept_settings_hard_cap CHECK (
                queue_hard_cap BETWEEN 1 AND 500 AND queue_hard_cap >= queue_soft_cap
            ),
            CONSTRAINT ck_intercept_settings_hold_timeout CHECK (hold_timeout_seconds BETWEEN 10 AND 300)
        );

        -- Intercept queue items (transient encrypted payload purged after 24 h; metadata 7 d).
        CREATE TABLE public.intercept_items (
            id UUID PRIMARY KEY,
            project_id UUID NOT NULL REFERENCES public.projects (id) ON DELETE CASCADE,
            user_id UUID NOT NULL REFERENCES public.users (id),
            item_kind TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'held',
            method TEXT NULL,
            target_host TEXT NOT NULL,
            target_port INTEGER NOT NULL,
            scheme TEXT NOT NULL,
            url_redacted TEXT NOT NULL,
            scope_hash_at_capture CHAR(64) NOT NULL,
            authz_id UUID NULL REFERENCES public.authorizations (id) ON DELETE SET NULL,
            lab_override BOOLEAN NOT NULL DEFAULT false,
            key_id TEXT NULL REFERENCES public.encryption_keys (key_id),
            encrypted_payload BYTEA NULL,
            payload_sha256 CHAR(64) NULL,
            payload_size_bytes INTEGER NOT NULL DEFAULT 0,
            redacted_preview TEXT NULL,
            preview_unavailable_reason TEXT NULL,
            was_modified BOOLEAN NOT NULL DEFAULT false,
            created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            expires_at TIMESTAMPTZ NOT NULL,
            resolved_at TIMESTAMPTZ NULL,
            resolved_by UUID NULL REFERENCES public.users (id),
            body_purge_after TIMESTAMPTZ NULL,
            metadata_purge_after TIMESTAMPTZ NULL,
            CONSTRAINT ck_intercept_items_kind CHECK (
                item_kind IN ('http_request', 'http_response', 'ws_client_to_server', 'ws_server_to_client')
            ),
            CONSTRAINT ck_intercept_items_status CHECK (
                status IN ('held', 'forwarded', 'dropped', 'expired_dropped', 'kill_switch_dropped')
            ),
            CONSTRAINT ck_intercept_items_port CHECK (target_port BETWEEN 1 AND 65535),
            CONSTRAINT ck_intercept_items_scheme CHECK (scheme IN ('http', 'https', 'ws', 'wss')),
            CONSTRAINT ck_intercept_items_scope_hash CHECK (scope_hash_at_capture ~ '^[0-9a-f]{64}$'),
            CONSTRAINT ck_intercept_items_payload_sha CHECK (
                payload_sha256 IS NULL OR payload_sha256 ~ '^[0-9a-f]{64}$'
            ),
            CONSTRAINT ck_intercept_items_payload_size CHECK (payload_size_bytes >= 0),
            CONSTRAINT ck_intercept_items_expiry CHECK (expires_at > created_at)
        );
        CREATE INDEX ix_intercept_items_project_status_created
            ON public.intercept_items (project_id, status, created_at);
        CREATE INDEX ix_intercept_items_held_expiry
            ON public.intercept_items (expires_at)
            WHERE status = 'held';
        CREATE INDEX ix_intercept_items_body_purge
            ON public.intercept_items (body_purge_after)
            WHERE encrypted_payload IS NOT NULL AND body_purge_after IS NOT NULL;
        CREATE INDEX ix_intercept_items_metadata_purge
            ON public.intercept_items (metadata_purge_after)
            WHERE metadata_purge_after IS NOT NULL;

        -- Match-and-replace rules (linear-time RE2 or literal).
        CREATE TABLE public.match_replace_rules (
            id UUID PRIMARY KEY,
            project_id UUID NOT NULL REFERENCES public.projects (id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            enabled BOOLEAN NOT NULL DEFAULT true,
            priority INTEGER NOT NULL DEFAULT 100,
            apply_phase TEXT NOT NULL DEFAULT 'before_intercept',
            target_part TEXT NOT NULL,
            match_mode TEXT NOT NULL,
            pattern TEXT NOT NULL,
            replacement TEXT NOT NULL DEFAULT '',
            case_sensitive BOOLEAN NOT NULL DEFAULT true,
            created_by UUID NOT NULL REFERENCES public.users (id),
            updated_by UUID NOT NULL REFERENCES public.users (id),
            created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            updated_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            CONSTRAINT ck_match_replace_name_len CHECK (pg_catalog.char_length(name) BETWEEN 1 AND 128),
            CONSTRAINT ck_match_replace_priority CHECK (priority BETWEEN 0 AND 10000),
            CONSTRAINT ck_match_replace_phase CHECK (apply_phase IN ('before_intercept', 'after_intercept')),
            CONSTRAINT ck_match_replace_target_part CHECK (
                target_part IN (
                    'request_header',
                    'request_url',
                    'request_query',
                    'request_body',
                    'response_header',
                    'response_body',
                    'ws_client_text',
                    'ws_server_text'
                )
            ),
            CONSTRAINT ck_match_replace_mode CHECK (match_mode IN ('literal', 'regex')),
            CONSTRAINT ck_match_replace_pattern_len CHECK (pg_catalog.char_length(pattern) BETWEEN 1 AND 512),
            CONSTRAINT ck_match_replace_replacement_len CHECK (pg_catalog.char_length(replacement) <= 4096)
        );
        CREATE INDEX ix_match_replace_project_order
            ON public.match_replace_rules (project_id, enabled, priority, id);

        -- Searchable proxy history (redacted text indexed only; raw payloads stored encrypted on disk).
        CREATE TABLE public.proxy_history (
            id UUID PRIMARY KEY,
            seq_no BIGSERIAL NOT NULL,
            project_id UUID NOT NULL REFERENCES public.projects (id) ON DELETE CASCADE,
            user_id UUID NOT NULL REFERENCES public.users (id),
            protocol TEXT NOT NULL,
            method TEXT NOT NULL,
            scheme TEXT NOT NULL,
            host TEXT NOT NULL,
            port INTEGER NOT NULL,
            path_redacted TEXT NOT NULL,
            url_redacted TEXT NOT NULL,
            status_code INTEGER NULL,
            mime_type TEXT NULL,
            duration_ms INTEGER NOT NULL DEFAULT 0,
            request_bytes INTEGER NOT NULL DEFAULT 0,
            response_bytes INTEGER NOT NULL DEFAULT 0,
            encrypted_bytes BIGINT NOT NULL DEFAULT 0,
            tls_version TEXT NULL,
            request_truncated BOOLEAN NOT NULL DEFAULT false,
            response_truncated BOOLEAN NOT NULL DEFAULT false,
            is_binary BOOLEAN NOT NULL DEFAULT false,
            has_ws BOOLEAN NOT NULL DEFAULT false,
            body_parse_status TEXT NOT NULL DEFAULT 'parsed',
            scope_rule_id UUID NULL REFERENCES public.scope_rules (id) ON DELETE SET NULL,
            authz_id UUID NULL REFERENCES public.authorizations (id) ON DELETE SET NULL,
            lab_override BOOLEAN NOT NULL DEFAULT false,
            pinned BOOLEAN NOT NULL DEFAULT false,
            organizer_linked BOOLEAN NOT NULL DEFAULT false,
            notes_redacted TEXT NOT NULL DEFAULT '',
            tags TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
            key_id TEXT NOT NULL REFERENCES public.encryption_keys (key_id),
            request_blob_key TEXT NULL,
            response_blob_key TEXT NULL,
            request_preview_redacted TEXT NULL,
            response_preview_redacted TEXT NULL,
            search_text_redacted TEXT NOT NULL DEFAULT '',
            search_tsv TSVECTOR GENERATED ALWAYS AS (
                pg_catalog.to_tsvector(
                    'simple'::pg_catalog.regconfig,
                    COALESCE(method, '') || ' ' ||
                    COALESCE(host, '') || ' ' ||
                    COALESCE(url_redacted, '') || ' ' ||
                    COALESCE(mime_type, '') || ' ' ||
                    COALESCE(notes_redacted, '') || ' ' ||
                    COALESCE(search_text_redacted, '')
                )
            ) STORED,
            captured_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            expires_at TIMESTAMPTZ NULL,
            CONSTRAINT uq_proxy_history_project_id UNIQUE (project_id, id),
            CONSTRAINT ck_proxy_history_protocol CHECK (protocol IN ('http/1.1', 'h2', 'ws', 'wss')),
            CONSTRAINT ck_proxy_history_method_len CHECK (pg_catalog.char_length(method) BETWEEN 1 AND 32),
            CONSTRAINT ck_proxy_history_scheme CHECK (scheme IN ('http', 'https', 'ws', 'wss')),
            CONSTRAINT ck_proxy_history_port CHECK (port BETWEEN 1 AND 65535),
            CONSTRAINT ck_proxy_history_status CHECK (status_code IS NULL OR status_code BETWEEN 100 AND 599),
            CONSTRAINT ck_proxy_history_duration CHECK (duration_ms >= 0),
            CONSTRAINT ck_proxy_history_req_bytes CHECK (request_bytes >= 0),
            CONSTRAINT ck_proxy_history_resp_bytes CHECK (response_bytes >= 0),
            CONSTRAINT ck_proxy_history_enc_bytes CHECK (encrypted_bytes >= 0),
            CONSTRAINT ck_proxy_history_body_parse_status CHECK (
                body_parse_status IN (
                    'parsed',
                    'redacted_partial',
                    'binary',
                    'compressed',
                    'malformed',
                    'oversized',
                    'xml_blocked',
                    'truncated'
                )
            ),
            CONSTRAINT ck_proxy_history_tags_cap CHECK (pg_catalog.cardinality(tags) <= 20)
        );
        CREATE INDEX ix_proxy_history_tsv ON public.proxy_history USING GIN (search_tsv);
        CREATE INDEX ix_proxy_history_cursor ON public.proxy_history (project_id, captured_at DESC, seq_no DESC);
        CREATE INDEX ix_proxy_history_host_status ON public.proxy_history (project_id, host, status_code, captured_at DESC);
        CREATE INDEX ix_proxy_history_fifo
            ON public.proxy_history (project_id, captured_at ASC, seq_no ASC)
            WHERE NOT pinned AND NOT organizer_linked;
        CREATE INDEX ix_proxy_history_retention
            ON public.proxy_history (expires_at)
            WHERE expires_at IS NOT NULL;

        -- WebSocket messages bound to a proxy_history row within the same project.
        CREATE TABLE public.proxy_ws_messages (
            id UUID PRIMARY KEY,
            history_id UUID NOT NULL,
            project_id UUID NOT NULL REFERENCES public.projects (id) ON DELETE CASCADE,
            seq_no BIGINT NOT NULL,
            direction TEXT NOT NULL,
            opcode TEXT NOT NULL,
            payload_bytes INTEGER NOT NULL DEFAULT 0,
            encrypted_bytes BIGINT NOT NULL DEFAULT 0,
            body_parse_status TEXT NOT NULL DEFAULT 'parsed',
            key_id TEXT NOT NULL REFERENCES public.encryption_keys (key_id),
            blob_key TEXT NULL,
            preview_redacted TEXT NULL,
            search_text_redacted TEXT NOT NULL DEFAULT '',
            search_tsv TSVECTOR GENERATED ALWAYS AS (
                pg_catalog.to_tsvector(
                    'simple'::pg_catalog.regconfig,
                    COALESCE(search_text_redacted, '')
                )
            ) STORED,
            sent_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            CONSTRAINT fk_proxy_ws_messages_history_same_project
                FOREIGN KEY (project_id, history_id)
                REFERENCES public.proxy_history (project_id, id)
                ON DELETE CASCADE,
            CONSTRAINT uq_proxy_ws_messages_history_seq UNIQUE (history_id, seq_no),
            CONSTRAINT ck_proxy_ws_seq_positive CHECK (seq_no >= 1),
            CONSTRAINT ck_proxy_ws_direction CHECK (direction IN ('client_to_server', 'server_to_client')),
            CONSTRAINT ck_proxy_ws_opcode CHECK (opcode IN ('text', 'binary', 'close')),
            CONSTRAINT ck_proxy_ws_payload_bytes CHECK (payload_bytes BETWEEN 0 AND 1048576),
            CONSTRAINT ck_proxy_ws_enc_bytes CHECK (encrypted_bytes >= 0),
            CONSTRAINT ck_proxy_ws_body_parse_status CHECK (
                body_parse_status IN (
                    'parsed',
                    'redacted_partial',
                    'binary',
                    'compressed',
                    'malformed',
                    'oversized',
                    'xml_blocked'
                )
            )
        );
        CREATE INDEX ix_proxy_ws_messages_tsv ON public.proxy_ws_messages USING GIN (search_tsv);
        CREATE INDEX ix_proxy_ws_messages_project_history_seq
            ON public.proxy_ws_messages (project_id, history_id, seq_no);

        -- Per-project encrypted history storage usage & capacity thresholds (80% warn, 95% FIFO, 100% block).
        CREATE TABLE public.project_storage_usage (
            project_id UUID PRIMARY KEY REFERENCES public.projects (id) ON DELETE CASCADE,
            history_item_count BIGINT NOT NULL DEFAULT 0,
            history_encrypted_bytes BIGINT NOT NULL DEFAULT 0,
            ws_message_count BIGINT NOT NULL DEFAULT 0,
            ws_encrypted_bytes BIGINT NOT NULL DEFAULT 0,
            max_history_items BIGINT NOT NULL DEFAULT 500000,
            max_history_bytes BIGINT NOT NULL DEFAULT 10737418240,
            warn_80_emitted_at TIMESTAMPTZ NULL,
            capacity_blocked BOOLEAN NOT NULL DEFAULT false,
            capacity_blocked_at TIMESTAMPTZ NULL,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            CONSTRAINT ck_storage_usage_item_count CHECK (history_item_count >= 0),
            CONSTRAINT ck_storage_usage_enc_bytes CHECK (history_encrypted_bytes >= 0),
            CONSTRAINT ck_storage_usage_ws_count CHECK (ws_message_count >= 0),
            CONSTRAINT ck_storage_usage_ws_bytes CHECK (ws_encrypted_bytes >= 0),
            CONSTRAINT ck_storage_usage_max_items CHECK (max_history_items >= 1),
            CONSTRAINT ck_storage_usage_max_bytes CHECK (max_history_bytes >= 1)
        );

        -- Least-privilege grants (nothing granted to PUBLIC or audit_append).
        REVOKE ALL ON TABLE
            public.project_cas,
            public.intercept_settings,
            public.intercept_items,
            public.match_replace_rules,
            public.proxy_history,
            public.proxy_ws_messages,
            public.project_storage_usage
        FROM PUBLIC;
        REVOKE ALL ON SEQUENCE public.proxy_history_seq_no_seq FROM PUBLIC;

        GRANT SELECT, INSERT, UPDATE ON TABLE public.project_cas TO app_rw;
        GRANT SELECT, INSERT, UPDATE ON TABLE public.intercept_settings TO app_rw;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.intercept_items TO app_rw;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.match_replace_rules TO app_rw;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.proxy_history TO app_rw;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.proxy_ws_messages TO app_rw;
        GRANT SELECT, INSERT, UPDATE ON TABLE public.project_storage_usage TO app_rw;
        GRANT USAGE, SELECT ON SEQUENCE public.proxy_history_seq_no_seq TO app_rw;

        -- Enable & FORCE RLS on all 7 new project-owned tables.
        ALTER TABLE public.project_cas ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.project_cas FORCE ROW LEVEL SECURITY;

        ALTER TABLE public.intercept_settings ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.intercept_settings FORCE ROW LEVEL SECURITY;

        ALTER TABLE public.intercept_items ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.intercept_items FORCE ROW LEVEL SECURITY;

        ALTER TABLE public.match_replace_rules ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.match_replace_rules FORCE ROW LEVEL SECURITY;

        ALTER TABLE public.proxy_history ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.proxy_history FORCE ROW LEVEL SECURITY;

        ALTER TABLE public.proxy_ws_messages ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.proxy_ws_messages FORCE ROW LEVEL SECURITY;

        ALTER TABLE public.project_storage_usage ENABLE ROW LEVEL SECURITY;
        ALTER TABLE public.project_storage_usage FORCE ROW LEVEL SECURITY;

        -- project_cas: Admin/Project Owner/Tester read; Admin/Project Owner write; Viewer/Auditor denied.
        CREATE POLICY project_cas_select ON public.project_cas
            FOR SELECT USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );
        CREATE POLICY project_cas_insert ON public.project_cas
            FOR INSERT WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) = 'project_owner'
                )
            );
        CREATE POLICY project_cas_update ON public.project_cas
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

        -- intercept_settings: Admin/Project Owner/Tester only; Viewer/Auditor denied.
        CREATE POLICY intercept_settings_select ON public.intercept_settings
            FOR SELECT USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );
        CREATE POLICY intercept_settings_insert ON public.intercept_settings
            FOR INSERT WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );
        CREATE POLICY intercept_settings_update ON public.intercept_settings
            FOR UPDATE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            ) WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );

        -- intercept_items: Admin/Project Owner/Tester only; Viewer/Auditor denied.
        CREATE POLICY intercept_items_select ON public.intercept_items
            FOR SELECT USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );
        CREATE POLICY intercept_items_insert ON public.intercept_items
            FOR INSERT WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );
        CREATE POLICY intercept_items_update ON public.intercept_items
            FOR UPDATE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            ) WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );
        CREATE POLICY intercept_items_delete ON public.intercept_items
            FOR DELETE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );

        -- match_replace_rules: Admin/PO/Tester write; Viewer read-only; Auditor denied.
        CREATE POLICY match_replace_select ON public.match_replace_rules
            FOR SELECT USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester', 'viewer')
                )
            );
        CREATE POLICY match_replace_insert ON public.match_replace_rules
            FOR INSERT WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );
        CREATE POLICY match_replace_update ON public.match_replace_rules
            FOR UPDATE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            ) WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );
        CREATE POLICY match_replace_delete ON public.match_replace_rules
            FOR DELETE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );

        -- proxy_history: Admin/PO/Tester write; Viewer read-only (redacted); Auditor denied.
        CREATE POLICY proxy_history_select ON public.proxy_history
            FOR SELECT USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester', 'viewer')
                )
            );
        CREATE POLICY proxy_history_insert ON public.proxy_history
            FOR INSERT WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );
        CREATE POLICY proxy_history_update ON public.proxy_history
            FOR UPDATE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            ) WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );
        CREATE POLICY proxy_history_delete ON public.proxy_history
            FOR DELETE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );

        -- proxy_ws_messages: Admin/PO/Tester write; Viewer read-only (redacted); Auditor denied.
        CREATE POLICY proxy_ws_select ON public.proxy_ws_messages
            FOR SELECT USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester', 'viewer')
                )
            );
        CREATE POLICY proxy_ws_insert ON public.proxy_ws_messages
            FOR INSERT WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );
        CREATE POLICY proxy_ws_update ON public.proxy_ws_messages
            FOR UPDATE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            ) WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );
        CREATE POLICY proxy_ws_delete ON public.proxy_ws_messages
            FOR DELETE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );

        -- project_storage_usage: Admin/PO/Tester write; Viewer read-only; Auditor denied.
        CREATE POLICY storage_usage_select ON public.project_storage_usage
            FOR SELECT USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester', 'viewer')
                )
            );
        CREATE POLICY storage_usage_insert ON public.project_storage_usage
            FOR INSERT WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );
        CREATE POLICY storage_usage_update ON public.project_storage_usage
            FOR UPDATE USING (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            ) WITH CHECK (
                pg_catalog.current_setting('app.platform_role', true) = 'admin'
                OR (
                    project_id = NULLIF(pg_catalog.current_setting('app.current_project_id', true), '')::pg_catalog.uuid
                    AND pg_catalog.current_setting('app.project_role', true) IN ('project_owner', 'tester')
                )
            );
        """
    )


def downgrade() -> None:
    op.execute(
        """
        DROP POLICY IF EXISTS storage_usage_update ON public.project_storage_usage;
        DROP POLICY IF EXISTS storage_usage_insert ON public.project_storage_usage;
        DROP POLICY IF EXISTS storage_usage_select ON public.project_storage_usage;
        DROP POLICY IF EXISTS proxy_ws_delete ON public.proxy_ws_messages;
        DROP POLICY IF EXISTS proxy_ws_update ON public.proxy_ws_messages;
        DROP POLICY IF EXISTS proxy_ws_insert ON public.proxy_ws_messages;
        DROP POLICY IF EXISTS proxy_ws_select ON public.proxy_ws_messages;
        DROP POLICY IF EXISTS proxy_history_delete ON public.proxy_history;
        DROP POLICY IF EXISTS proxy_history_update ON public.proxy_history;
        DROP POLICY IF EXISTS proxy_history_insert ON public.proxy_history;
        DROP POLICY IF EXISTS proxy_history_select ON public.proxy_history;
        DROP POLICY IF EXISTS match_replace_delete ON public.match_replace_rules;
        DROP POLICY IF EXISTS match_replace_update ON public.match_replace_rules;
        DROP POLICY IF EXISTS match_replace_insert ON public.match_replace_rules;
        DROP POLICY IF EXISTS match_replace_select ON public.match_replace_rules;
        DROP POLICY IF EXISTS intercept_items_delete ON public.intercept_items;
        DROP POLICY IF EXISTS intercept_items_update ON public.intercept_items;
        DROP POLICY IF EXISTS intercept_items_insert ON public.intercept_items;
        DROP POLICY IF EXISTS intercept_items_select ON public.intercept_items;
        DROP POLICY IF EXISTS intercept_settings_update ON public.intercept_settings;
        DROP POLICY IF EXISTS intercept_settings_insert ON public.intercept_settings;
        DROP POLICY IF EXISTS intercept_settings_select ON public.intercept_settings;
        DROP POLICY IF EXISTS project_cas_update ON public.project_cas;
        DROP POLICY IF EXISTS project_cas_insert ON public.project_cas;
        DROP POLICY IF EXISTS project_cas_select ON public.project_cas;

        DROP TABLE IF EXISTS public.project_storage_usage;
        DROP TABLE IF EXISTS public.proxy_ws_messages;
        DROP TABLE IF EXISTS public.proxy_history;
        DROP TABLE IF EXISTS public.match_replace_rules;
        DROP TABLE IF EXISTS public.intercept_items;
        DROP TABLE IF EXISTS public.intercept_settings;
        DROP TABLE IF EXISTS public.project_cas;

        ALTER TABLE public.projects
            DROP CONSTRAINT IF EXISTS ck_projects_custom_redacted_headers_cap,
            DROP COLUMN IF EXISTS custom_redacted_headers,
            DROP COLUMN IF EXISTS allow_invalid_upstream_tls;
        """
    )
