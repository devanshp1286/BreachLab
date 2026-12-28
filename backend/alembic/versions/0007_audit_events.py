"""0007: audit_events, audit_chain_head, audit_checkpoints, SECURITY DEFINER functions."""

from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE public.audit_events (
            event_id UUID PRIMARY KEY,
            seq_no BIGINT NOT NULL UNIQUE,
            occurred_at TIMESTAMPTZ NOT NULL,
            actor_user_id UUID NULL,
            service_id TEXT NULL,
            actor_role TEXT NOT NULL,
            actor_ip TEXT NULL,
            user_agent VARCHAR(256) NULL,
            session_id_hash CHAR(64) NULL,
            project_id UUID NULL,
            action TEXT NOT NULL,
            target_resource_type TEXT NOT NULL,
            target_resource_id TEXT NULL,
            outcome TEXT NOT NULL,
            reason_code TEXT NULL,
            lab_override BOOLEAN NOT NULL DEFAULT false,
            suppressed_count INTEGER NOT NULL DEFAULT 0,
            metadata JSONB NOT NULL DEFAULT '{}'::pg_catalog.jsonb,
            prev_hash CHAR(64) NOT NULL,
            event_hash CHAR(64) NOT NULL,
            hmac_sig TEXT NULL,
            CONSTRAINT ck_audit_events_outcome CHECK (outcome IN ('allowed', 'denied', 'success', 'failure')),
            CONSTRAINT ck_audit_events_seq_positive CHECK (seq_no >= 1),
            CONSTRAINT ck_audit_events_suppressed_nonneg CHECK (suppressed_count >= 0)
        );
        CREATE INDEX ix_audit_events_project_id ON public.audit_events (project_id);
        CREATE INDEX ix_audit_events_action ON public.audit_events (action);
        CREATE INDEX ix_audit_events_occurred_at ON public.audit_events (occurred_at);

        CREATE TABLE public.audit_checkpoints (
            id UUID PRIMARY KEY,
            seq_no BIGINT NOT NULL UNIQUE,
            event_hash CHAR(64) NOT NULL,
            hmac_sig TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now()
        );

        CREATE FUNCTION public.block_audit_events_mutation()
        RETURNS pg_catalog.trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, pg_temp
        AS $$
        BEGIN
            RAISE EXCEPTION 'audit_events and audit_checkpoints are append-only and immutable'
                USING ERRCODE = '42501';
        END;
        $$;
        REVOKE ALL ON FUNCTION public.block_audit_events_mutation() FROM PUBLIC;

        CREATE TRIGGER trg_audit_events_no_update_delete
            BEFORE UPDATE OR DELETE ON public.audit_events
            FOR EACH ROW
            EXECUTE FUNCTION public.block_audit_events_mutation();

        CREATE TRIGGER trg_audit_events_no_truncate
            BEFORE TRUNCATE ON public.audit_events
            FOR EACH STATEMENT
            EXECUTE FUNCTION public.block_audit_events_mutation();

        CREATE TRIGGER trg_audit_checkpoints_no_update_delete
            BEFORE UPDATE OR DELETE ON public.audit_checkpoints
            FOR EACH ROW
            EXECUTE FUNCTION public.block_audit_events_mutation();

        CREATE TRIGGER trg_audit_checkpoints_no_truncate
            BEFORE TRUNCATE ON public.audit_checkpoints
            FOR EACH STATEMENT
            EXECUTE FUNCTION public.block_audit_events_mutation();

        -- Grant audit_chain_owner strictly SELECT + INSERT on public.audit_events (no UPDATE/DELETE/TRUNCATE).
        GRANT SELECT, INSERT ON TABLE public.audit_events TO audit_chain_owner;

        -- Switch to NOLOGIN BYPASSRLS audit_chain_owner to create chain head and
        -- SECURITY DEFINER global chain append/verify functions.
        SET LOCAL ROLE audit_chain_owner;

        CREATE TABLE public.audit_chain_head (
            id INTEGER PRIMARY KEY,
            last_seq_no BIGINT NOT NULL,
            last_event_hash CHAR(64) NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT pg_catalog.now(),
            CONSTRAINT ck_audit_chain_head_singleton CHECK (id = 1)
        );
        REVOKE ALL ON TABLE public.audit_chain_head FROM PUBLIC;

        INSERT INTO public.audit_chain_head (id, last_seq_no, last_event_hash, updated_at)
        VALUES (1, 0, pg_catalog.repeat('0', 64), pg_catalog.clock_timestamp());

        CREATE FUNCTION public._compute_audit_event_hash(
            p_event_id pg_catalog.uuid,
            p_seq_no pg_catalog.int8,
            p_occurred_at pg_catalog.timestamptz,
            p_actor_user_id pg_catalog.uuid,
            p_service_id pg_catalog.text,
            p_actor_role pg_catalog.text,
            p_actor_ip pg_catalog.text,
            p_user_agent pg_catalog.text,
            p_session_id_hash pg_catalog.text,
            p_project_id pg_catalog.uuid,
            p_action pg_catalog.text,
            p_target_resource_type pg_catalog.text,
            p_target_resource_id pg_catalog.text,
            p_outcome pg_catalog.text,
            p_reason_code pg_catalog.text,
            p_lab_override pg_catalog.bool,
            p_suppressed_count pg_catalog.int4,
            p_metadata pg_catalog.jsonb,
            p_prev_hash pg_catalog.text
        )
        RETURNS pg_catalog.bpchar
        LANGUAGE sql
        IMMUTABLE
        SET search_path = pg_catalog, pg_temp
        AS $$
            SELECT pg_catalog.encode(
                pg_catalog.sha256(
                    pg_catalog.convert_to(
                        p_prev_hash || '|' || pg_catalog.jsonb_build_array(
                            p_event_id::pg_catalog.text,
                            p_seq_no,
                            pg_catalog.to_char(
                                pg_catalog.timezone('UTC', p_occurred_at),
                                'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
                            ),
                            p_actor_user_id::pg_catalog.text,
                            p_service_id,
                            p_actor_role,
                            p_actor_ip,
                            p_user_agent,
                            p_session_id_hash,
                            p_project_id::pg_catalog.text,
                            p_action,
                            p_target_resource_type,
                            p_target_resource_id,
                            p_outcome,
                            p_reason_code,
                            p_lab_override,
                            p_suppressed_count,
                            COALESCE(p_metadata, '{}'::pg_catalog.jsonb)
                        )::pg_catalog.text,
                        'UTF8'
                    )
                ),
                'hex'
            )::pg_catalog.bpchar;
        $$;
        REVOKE ALL ON FUNCTION public._compute_audit_event_hash(
            pg_catalog.uuid,
            pg_catalog.int8,
            pg_catalog.timestamptz,
            pg_catalog.uuid,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.uuid,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.bool,
            pg_catalog.int4,
            pg_catalog.jsonb,
            pg_catalog.text
        ) FROM PUBLIC;

        CREATE FUNCTION public.append_audit_event(
            p_actor_user_id pg_catalog.uuid,
            p_service_id pg_catalog.text,
            p_actor_role pg_catalog.text,
            p_actor_ip pg_catalog.text,
            p_user_agent pg_catalog.text,
            p_session_id_hash pg_catalog.text,
            p_project_id pg_catalog.uuid,
            p_action pg_catalog.text,
            p_target_resource_type pg_catalog.text,
            p_target_resource_id pg_catalog.text,
            p_outcome pg_catalog.text,
            p_reason_code pg_catalog.text,
            p_lab_override pg_catalog.bool,
            p_suppressed_count pg_catalog.int4,
            p_metadata pg_catalog.jsonb
        )
        RETURNS TABLE (
            event_id pg_catalog.uuid,
            seq_no pg_catalog.int8,
            occurred_at pg_catalog.timestamptz,
            prev_hash pg_catalog.bpchar,
            event_hash pg_catalog.bpchar
        )
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, pg_temp
        AS $$
        DECLARE
            v_lock_key CONSTANT pg_catalog.int8 := 491847102938471029;
            v_head_seq pg_catalog.int8;
            v_head_hash pg_catalog.bpchar;
            v_event_id pg_catalog.uuid;
            v_seq_no pg_catalog.int8;
            v_occurred_at pg_catalog.timestamptz;
            v_user_agent pg_catalog.text;
            v_suppressed pg_catalog.int4;
            v_lab_override pg_catalog.bool;
            v_metadata pg_catalog.jsonb;
            v_event_hash pg_catalog.bpchar;
        BEGIN
            PERFORM pg_catalog.pg_advisory_xact_lock(v_lock_key);

            SELECT h.last_seq_no, h.last_event_hash
              INTO v_head_seq, v_head_hash
              FROM public.audit_chain_head AS h
             WHERE h.id = 1
             FOR UPDATE;

            IF NOT FOUND THEN
                RAISE EXCEPTION 'audit_chain_head singleton row is missing'
                    USING ERRCODE = '55000';
            END IF;

            v_event_id := pg_catalog.gen_random_uuid();
            v_seq_no := v_head_seq + 1;
            v_occurred_at := pg_catalog.clock_timestamp();
            v_user_agent := pg_catalog.left(p_user_agent, 256);
            v_suppressed := COALESCE(p_suppressed_count, 0);
            v_lab_override := COALESCE(p_lab_override, false);
            v_metadata := COALESCE(p_metadata, '{}'::pg_catalog.jsonb);

            v_event_hash := public._compute_audit_event_hash(
                v_event_id,
                v_seq_no,
                v_occurred_at,
                p_actor_user_id,
                p_service_id,
                p_actor_role,
                p_actor_ip,
                v_user_agent,
                p_session_id_hash,
                p_project_id,
                p_action,
                p_target_resource_type,
                p_target_resource_id,
                p_outcome,
                p_reason_code,
                v_lab_override,
                v_suppressed,
                v_metadata,
                v_head_hash::pg_catalog.text
            );

            INSERT INTO public.audit_events (
                event_id,
                seq_no,
                occurred_at,
                actor_user_id,
                service_id,
                actor_role,
                actor_ip,
                user_agent,
                session_id_hash,
                project_id,
                action,
                target_resource_type,
                target_resource_id,
                outcome,
                reason_code,
                lab_override,
                suppressed_count,
                metadata,
                prev_hash,
                event_hash
            )
            VALUES (
                v_event_id,
                v_seq_no,
                v_occurred_at,
                p_actor_user_id,
                p_service_id,
                p_actor_role,
                p_actor_ip,
                v_user_agent,
                p_session_id_hash,
                p_project_id,
                p_action,
                p_target_resource_type,
                p_target_resource_id,
                p_outcome,
                p_reason_code,
                v_lab_override,
                v_suppressed,
                v_metadata,
                v_head_hash,
                v_event_hash
            );

            UPDATE public.audit_chain_head
               SET last_seq_no = v_seq_no,
                   last_event_hash = v_event_hash,
                   updated_at = v_occurred_at
             WHERE id = 1;

            RETURN QUERY SELECT v_event_id, v_seq_no, v_occurred_at, v_head_hash, v_event_hash;
        END;
        $$;

        REVOKE ALL ON FUNCTION public.append_audit_event(
            pg_catalog.uuid,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.uuid,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.bool,
            pg_catalog.int4,
            pg_catalog.jsonb
        ) FROM PUBLIC;

        GRANT EXECUTE ON FUNCTION public.append_audit_event(
            pg_catalog.uuid,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.uuid,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.bool,
            pg_catalog.int4,
            pg_catalog.jsonb
        ) TO app_rw, audit_append;

        CREATE FUNCTION public.verify_audit_chain()
        RETURNS TABLE (
            integrity_status pg_catalog.text,
            checked_count pg_catalog.int8,
            head_seq_no pg_catalog.int8,
            head_event_hash pg_catalog.bpchar,
            first_invalid_seq_no pg_catalog.int8,
            failure_reason pg_catalog.text
        )
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = pg_catalog, pg_temp
        AS $$
        DECLARE
            v_expected_seq pg_catalog.int8 := 1;
            v_expected_prev pg_catalog.bpchar := pg_catalog.repeat('0', 64)::pg_catalog.bpchar;
            v_checked pg_catalog.int8 := 0;
            v_recomputed pg_catalog.bpchar;
            v_row public.audit_events%ROWTYPE;
            v_head_seq pg_catalog.int8;
            v_head_hash pg_catalog.bpchar;
        BEGIN
            FOR v_row IN
                SELECT * FROM public.audit_events ORDER BY seq_no ASC
            LOOP
                IF v_row.seq_no <> v_expected_seq THEN
                    RETURN QUERY SELECT
                        'FAILED'::pg_catalog.text,
                        v_checked,
                        v_expected_seq - 1,
                        v_expected_prev,
                        v_expected_seq,
                        'SEQ_NO_GAP_OR_DUPLICATE'::pg_catalog.text;
                    RETURN;
                END IF;

                IF v_row.prev_hash <> v_expected_prev THEN
                    RETURN QUERY SELECT
                        'FAILED'::pg_catalog.text,
                        v_checked,
                        v_expected_seq - 1,
                        v_expected_prev,
                        v_row.seq_no,
                        'PREV_HASH_MISMATCH'::pg_catalog.text;
                    RETURN;
                END IF;

                v_recomputed := public._compute_audit_event_hash(
                    v_row.event_id,
                    v_row.seq_no,
                    v_row.occurred_at,
                    v_row.actor_user_id,
                    v_row.service_id,
                    v_row.actor_role,
                    v_row.actor_ip,
                    v_row.user_agent::pg_catalog.text,
                    v_row.session_id_hash::pg_catalog.text,
                    v_row.project_id,
                    v_row.action,
                    v_row.target_resource_type,
                    v_row.target_resource_id,
                    v_row.outcome,
                    v_row.reason_code,
                    v_row.lab_override,
                    v_row.suppressed_count,
                    v_row.metadata,
                    v_row.prev_hash::pg_catalog.text
                );

                IF v_row.event_hash <> v_recomputed THEN
                    RETURN QUERY SELECT
                        'FAILED'::pg_catalog.text,
                        v_checked,
                        v_expected_seq - 1,
                        v_expected_prev,
                        v_row.seq_no,
                        'EVENT_HASH_MISMATCH'::pg_catalog.text;
                    RETURN;
                END IF;

                v_expected_prev := v_row.event_hash;
                v_expected_seq := v_expected_seq + 1;
                v_checked := v_checked + 1;
            END LOOP;

            SELECT h.last_seq_no, h.last_event_hash
              INTO v_head_seq, v_head_hash
              FROM public.audit_chain_head AS h
             WHERE h.id = 1;

            IF NOT FOUND THEN
                RETURN QUERY SELECT
                    'FAILED'::pg_catalog.text,
                    v_checked,
                    v_checked,
                    v_expected_prev,
                    NULL::pg_catalog.int8,
                    'CHAIN_HEAD_MISSING'::pg_catalog.text;
                RETURN;
            END IF;

            IF v_head_seq <> v_checked OR v_head_hash <> v_expected_prev THEN
                RETURN QUERY SELECT
                    'FAILED'::pg_catalog.text,
                    v_checked,
                    v_head_seq,
                    v_head_hash,
                    v_head_seq,
                    'CHAIN_HEAD_MISMATCH'::pg_catalog.text;
                RETURN;
            END IF;

            RETURN QUERY SELECT
                'OK'::pg_catalog.text,
                v_checked,
                v_head_seq,
                v_head_hash,
                NULL::pg_catalog.int8,
                NULL::pg_catalog.text;
        END;
        $$;

        REVOKE ALL ON FUNCTION public.verify_audit_chain() FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION public.verify_audit_chain() TO app_rw, audit_append;

        RESET ROLE;
        """
    )


def downgrade() -> None:
    op.execute(
        """
        SET LOCAL ROLE audit_chain_owner;
        DROP FUNCTION IF EXISTS public.verify_audit_chain();
        DROP FUNCTION IF EXISTS public.append_audit_event(
            pg_catalog.uuid,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.uuid,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.bool,
            pg_catalog.int4,
            pg_catalog.jsonb
        );
        DROP FUNCTION IF EXISTS public._compute_audit_event_hash(
            pg_catalog.uuid,
            pg_catalog.int8,
            pg_catalog.timestamptz,
            pg_catalog.uuid,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.uuid,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.text,
            pg_catalog.bool,
            pg_catalog.int4,
            pg_catalog.jsonb,
            pg_catalog.text
        );
        DROP TABLE IF EXISTS public.audit_chain_head;
        RESET ROLE;

        DROP TRIGGER IF EXISTS trg_audit_checkpoints_no_truncate ON public.audit_checkpoints;
        DROP TRIGGER IF EXISTS trg_audit_checkpoints_no_update_delete ON public.audit_checkpoints;
        DROP TRIGGER IF EXISTS trg_audit_events_no_truncate ON public.audit_events;
        DROP TRIGGER IF EXISTS trg_audit_events_no_update_delete ON public.audit_events;
        DROP FUNCTION IF EXISTS public.block_audit_events_mutation();
        DROP TABLE IF EXISTS public.audit_checkpoints;
        DROP TABLE IF EXISTS public.audit_events;
        """
    )
