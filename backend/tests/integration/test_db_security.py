"""Integration tests for Task 2: migrations, FORCE RLS, SECURITY DEFINER hardening, and audit chain.

Runs destructive/tamper checks against an isolated temporary database (`breachlab_task2_test`)
so the primary `breachlab` database keeps a clean genesis audit chain.
"""

from __future__ import annotations

import json
import subprocess
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TEST_DB = "breachlab_task2_test"


def _run(cmd: list[str], *, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        cwd=str(ROOT),
        input=input_text,
        capture_output=True,
        text=True,
        check=False,
    )
    if check and proc.returncode != 0:
        raise AssertionError(
            f"Command failed (rc={proc.returncode}): {cmd[:6]}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def _psql_super(sql: str, *, db: str = TEST_DB, check: bool = True) -> subprocess.CompletedProcess[str]:
    return _run(
        [
            "docker",
            "compose",
            "exec",
            "-T",
            "postgres",
            "sh",
            "-c",
            (
                f"PGPASSWORD=\"$(cat /run/secrets/pg_superuser_password)\" "
                f"psql -v ON_ERROR_STOP=1 -U postgres -d {db} -At -F '|'"
            ),
        ],
        input_text=sql,
        check=check,
    )


def _psql_role(role: str, secret_name: str, sql: str, *, db: str = TEST_DB, check: bool = True) -> subprocess.CompletedProcess[str]:
    return _run(
        [
            "docker",
            "compose",
            "exec",
            "-T",
            "backend",
            "python",
            "-c",
            (
                "import sys, psycopg\n"
                "from pathlib import Path\n"
                f"role = {role!r}\n"
                f"db = {db!r}\n"
                f"pw = Path('/run/secrets/{secret_name}').read_text().strip()\n"
                "sql = sys.stdin.read()\n"
                "try:\n"
                "    with psycopg.connect(host='postgres', dbname=db, user=role, password=pw, autocommit=True) as conn:\n"
                "        with conn.cursor() as cur:\n"
                "            for stmt in [s.strip() for s in sql.split(';;') if s.strip()]:\n"
                "                cur.execute(stmt)\n"
                "                if cur.description is not None:\n"
                "                    for row in cur.fetchall():\n"
                "                        print('|'.join('' if v is None else str(v) for v in row))\n"
                "except Exception as e:\n"
                "    print(f'ERROR:{type(e).__name__}:{e}', file=sys.stderr)\n"
                "    sys.exit(2)\n"
            ),
        ],
        input_text=sql,
        check=check,
    )


def _psql_audit_append(sql: str, *, db: str = TEST_DB, check: bool = True) -> subprocess.CompletedProcess[str]:
    pw = (ROOT / "secrets" / "pg_audit_append_password").read_text(encoding="utf-8").strip()
    return _run(
        [
            "docker",
            "compose",
            "exec",
            "-T",
            "-e",
            f"TEST_PW={pw}",
            "backend",
            "python",
            "-c",
            (
                "import os, sys, psycopg\n"
                f"db = {db!r}\n"
                "sql = sys.stdin.read()\n"
                "try:\n"
                "    with psycopg.connect(host='postgres', dbname=db, user='audit_append', password=os.environ['TEST_PW'], autocommit=True) as conn:\n"
                "        with conn.cursor() as cur:\n"
                "            for stmt in [s.strip() for s in sql.split(';;') if s.strip()]:\n"
                "                cur.execute(stmt)\n"
                "                if cur.description is not None:\n"
                "                    for row in cur.fetchall():\n"
                "                        print('|'.join('' if v is None else str(v) for v in row))\n"
                "except Exception as e:\n"
                "    print(f'ERROR:{type(e).__name__}:{e}', file=sys.stderr)\n"
                "    sys.exit(2)\n"
            ),
        ],
        input_text=sql,
        check=check,
    )


class Task2DatabaseSecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # Ensure primary database is migrated cleanly too.
        _run(["docker", "compose", "--profile", "migrate", "run", "--rm", "migrator", "alembic", "upgrade", "head"])

        # Recreate isolated test database with identical role grants.
        _psql_super(f"DROP DATABASE IF EXISTS {TEST_DB};", db="postgres")
        _psql_super(f"CREATE DATABASE {TEST_DB};", db="postgres")
        _psql_super(
            f"""
            REVOKE ALL ON DATABASE {TEST_DB} FROM PUBLIC;
            REVOKE ALL ON SCHEMA public FROM PUBLIC;
            GRANT CONNECT ON DATABASE {TEST_DB} TO migrator, app_rw, audit_append;
            GRANT USAGE, CREATE ON SCHEMA public TO migrator, audit_chain_owner;
            GRANT USAGE ON SCHEMA public TO app_rw, audit_append;
            """,
            db=TEST_DB,
        )
        # Run alembic upgrade head against isolated test database.
        _run(
            [
                "docker",
                "compose",
                "--profile",
                "migrate",
                "run",
                "--rm",
                "-e",
                f"POSTGRES_DB={TEST_DB}",
                "migrator",
                "alembic",
                "upgrade",
                "head",
            ]
        )

        cls.admin_id = str(uuid.uuid4())
        cls.user_a = str(uuid.uuid4())
        cls.user_b = str(uuid.uuid4())
        cls.proj_a = str(uuid.uuid4())
        cls.proj_b = str(uuid.uuid4())
        cls.sess_a = str(uuid.uuid4())
        cls.key_id = "test-global-key-1"

        _psql_super(
            f"""
            INSERT INTO public.encryption_keys (key_id, scope, wrapped_dek, status)
            VALUES ('{cls.key_id}', 'global', decode('001122334455', 'hex'), 'active');

            INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES
                ('{cls.admin_id}', 'admin@test.local', 'hash-admin', 'admin', 'active'),
                ('{cls.user_a}', 'owner-a@test.local', 'hash-a', 'standard', 'active'),
                ('{cls.user_b}', 'owner-b@test.local', 'hash-b', 'standard', 'active');

            INSERT INTO public.projects (id, slug, name, status, scope_hash, created_by) VALUES
                ('{cls.proj_a}', 'project-alpha', 'Project Alpha', 'active', repeat('a', 64), '{cls.admin_id}'),
                ('{cls.proj_b}', 'project-bravo', 'Project Bravo', 'active', repeat('b', 64), '{cls.admin_id}');

            INSERT INTO public.project_members (project_id, user_id, role) VALUES
                ('{cls.proj_a}', '{cls.user_a}', 'project_owner'),
                ('{cls.proj_b}', '{cls.user_b}', 'project_owner');

            INSERT INTO public.sessions (id, token_hash, user_id, csrf_token_hash, state, expires_at)
            VALUES ('{cls.sess_a}', repeat('1', 64), '{cls.user_a}', repeat('2', 64), 'active', now() + interval '1 hour');

            INSERT INTO public.proxy_credentials (id, user_id, project_id, session_id, token_hash, expires_at) VALUES
                ('{uuid.uuid4()}', '{cls.user_a}', '{cls.proj_a}', '{cls.sess_a}', repeat('3', 64), now() + interval '1 hour'),
                ('{uuid.uuid4()}', '{cls.user_b}', '{cls.proj_b}', '{cls.sess_a}', repeat('4', 64), now() + interval '1 hour');

            INSERT INTO public.scope_rules (id, project_id, rule_type, scheme, host_pattern, ports, path_prefix, created_by) VALUES
                ('{uuid.uuid4()}', '{cls.proj_a}', 'include', 'https', 'alpha.example', ARRAY[443], '/', '{cls.user_a}'),
                ('{uuid.uuid4()}', '{cls.proj_b}', 'include', 'https', 'bravo.example', ARRAY[443], '/', '{cls.user_b}');

            INSERT INTO public.passthrough_rules (id, project_id, host_pattern, ports, justification, created_by) VALUES
                ('{uuid.uuid4()}', '{cls.proj_a}', 'cdn.alpha.example', ARRAY[443], 'test', '{cls.user_a}'),
                ('{uuid.uuid4()}', '{cls.proj_b}', 'cdn.bravo.example', ARRAY[443], 'test', '{cls.user_b}');

            INSERT INTO public.lab_targets (id, project_id, label, cidr, ports, justification, expires_at, created_by) VALUES
                ('{uuid.uuid4()}', '{cls.proj_a}', 'lab-a', '172.30.14.10/32', ARRAY[3000], 'test', now() + interval '7 days', '{cls.admin_id}'),
                ('{uuid.uuid4()}', '{cls.proj_b}', 'lab-b', '172.30.14.11/32', ARRAY[80], 'test', now() + interval '7 days', '{cls.admin_id}');

            INSERT INTO public.authorizations (
                id, project_id, target_canonical, approved_scope_version, approved_scope_hash,
                effective_scope_version, effective_scope_hash, requester_id, requester_role,
                start_at, expires_at, allowed_modes, status
            ) VALUES
                ('{uuid.uuid4()}', '{cls.proj_a}', '{{}}'::jsonb, 1, repeat('a', 64), 1, repeat('a', 64), '{cls.user_a}', 'project_owner', now(), now() + interval '1 day', ARRAY['proxy'], 'active'),
                ('{uuid.uuid4()}', '{cls.proj_b}', '{{}}'::jsonb, 1, repeat('b', 64), 1, repeat('b', 64), '{cls.user_b}', 'project_owner', now(), now() + interval '1 day', ARRAY['proxy'], 'active');
            """
        )

    @classmethod
    def tearDownClass(cls) -> None:
        _psql_super(
            f"""
            SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{TEST_DB}' AND pid <> pg_backend_pid();
            DROP DATABASE IF EXISTS {TEST_DB};
            """,
            db="postgres",
            check=False,
        )

    def test_security_definer_functions_hardened_and_no_public_execute(self) -> None:
        res = _psql_super(
            """
            SELECT
                n.nspname,
                p.proname,
                r.rolname,
                COALESCE(array_to_string(p.proconfig, ';'), ''),
                has_function_privilege('public', p.oid, 'EXECUTE')
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            JOIN pg_roles r ON r.oid = p.proowner
            WHERE p.prosecdef = true
              AND n.nspname NOT IN ('pg_catalog', 'information_schema')
            ORDER BY n.nspname, p.proname;
            """
        )
        rows = [line for line in res.stdout.strip().splitlines() if line]
        self.assertEqual(len(rows), 2, f"Expected 2 SECURITY DEFINER functions, got: {rows}")
        for line in rows:
            schema, name, owner, proconfig, public_exec = line.split("|")
            self.assertEqual(schema, "public")
            self.assertIn(name, {"append_audit_event", "verify_audit_chain"})
            self.assertEqual(owner, "audit_chain_owner")
            self.assertEqual(proconfig, "search_path=pg_catalog, pg_temp", f"{name} bad search_path: {proconfig}")
            self.assertEqual(public_exec, "f", f"PUBLIC must not execute {name}")

        # Helper function must not be executable by PUBLIC or app_rw.
        priv = _psql_super(
            """
            SELECT
                has_function_privilege('public', p.oid, 'EXECUTE'),
                has_function_privilege('app_rw', p.oid, 'EXECUTE'),
                has_function_privilege('audit_append', p.oid, 'EXECUTE'),
                has_schema_privilege('app_rw', 'public', 'CREATE'),
                has_schema_privilege('audit_append', 'public', 'CREATE'),
                has_table_privilege('app_rw', 'public.audit_chain_head', 'SELECT'),
                has_table_privilege('audit_append', 'public.audit_chain_head', 'SELECT')
            FROM pg_proc p
            JOIN pg_namespace n ON n.oid = p.pronamespace
            WHERE n.nspname = 'public' AND p.proname = '_compute_audit_event_hash';
            """
        )
        self.assertEqual(priv.stdout.strip(), "f|f|f|f|f|f|f")

    def test_temp_and_lookalike_objects_cannot_hijack_security_definer(self) -> None:
        # First confirm defense-in-depth: app_rw cannot create TEMP objects by default.
        denied_temp = _psql_role("app_rw", "pg_app_rw_password", "CREATE TEMP TABLE probe_t (id int);", check=False)
        self.assertNotEqual(denied_temp.returncode, 0)
        self.assertIn("permission denied to create temporary tables", denied_temp.stderr)

        # Grant TEMP temporarily in the isolated test DB AND create a look-alike schema
        # to prove SECURITY DEFINER functions resist hijacking even when an attacker has TEMP.
        _psql_super(
            f"""
            GRANT TEMP ON DATABASE {TEST_DB} TO app_rw;
            DROP SCHEMA IF EXISTS evil_audit_shadow CASCADE;
            CREATE SCHEMA evil_audit_shadow;
            GRANT USAGE ON SCHEMA evil_audit_shadow TO app_rw, audit_append;

            CREATE TABLE evil_audit_shadow.audit_chain_head (
                id INTEGER PRIMARY KEY, last_seq_no BIGINT, last_event_hash CHAR(64)
            );
            INSERT INTO evil_audit_shadow.audit_chain_head VALUES (1, 999, repeat('f', 64));

            CREATE TABLE evil_audit_shadow.audit_events (LIKE public.audit_events);

            CREATE FUNCTION evil_audit_shadow.sha256(bytea) RETURNS bytea LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'HIJACKED evil_audit_shadow.sha256'; END; $$;

            CREATE FUNCTION evil_audit_shadow._compute_audit_event_hash(
                uuid, bigint, timestamptz, uuid, text, text, text, text, text,
                uuid, text, text, text, text, text, boolean, integer, jsonb, text
            ) RETURNS bpchar LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'HIJACKED evil_audit_shadow._compute_audit_event_hash'; END; $$;
            """
        )
        try:
            # In a single app_rw session, poison pg_temp with look-alike tables & functions,
            # prepend evil_audit_shadow and pg_temp to search_path, and call append/verify.
            res = _psql_role(
                "app_rw",
                "pg_app_rw_password",
                f"""
                CREATE TEMP TABLE audit_chain_head (id INTEGER, last_seq_no BIGINT, last_event_hash CHAR(64));;
                INSERT INTO pg_temp.audit_chain_head VALUES (1, 777, repeat('e', 64));;
                CREATE TEMP TABLE audit_events (LIKE public.audit_events);;

                CREATE FUNCTION pg_temp.sha256(bytea) RETURNS bytea LANGUAGE plpgsql AS $$
                BEGIN RAISE EXCEPTION 'HIJACKED pg_temp.sha256'; END; $$;;

                CREATE FUNCTION pg_temp.encode(bytea, text) RETURNS text LANGUAGE plpgsql AS $$
                BEGIN RAISE EXCEPTION 'HIJACKED pg_temp.encode'; END; $$;;

                CREATE FUNCTION pg_temp.gen_random_uuid() RETURNS uuid LANGUAGE plpgsql AS $$
                BEGIN RAISE EXCEPTION 'HIJACKED pg_temp.gen_random_uuid'; END; $$;;

                CREATE FUNCTION pg_temp.pg_advisory_xact_lock(bigint) RETURNS void LANGUAGE plpgsql AS $$
                BEGIN RAISE EXCEPTION 'HIJACKED pg_temp.pg_advisory_xact_lock'; END; $$;;

                CREATE FUNCTION pg_temp.repeat(text, integer) RETURNS text LANGUAGE plpgsql AS $$
                BEGIN RAISE EXCEPTION 'HIJACKED pg_temp.repeat'; END; $$;;

                CREATE FUNCTION pg_temp._compute_audit_event_hash(
                    uuid, bigint, timestamptz, uuid, text, text, text, text, text,
                    uuid, text, text, text, text, text, boolean, integer, jsonb, text
                ) RETURNS bpchar LANGUAGE plpgsql AS $$
                BEGIN RAISE EXCEPTION 'HIJACKED pg_temp._compute_audit_event_hash'; END; $$;;

                SET search_path = evil_audit_shadow, pg_temp, public, pg_catalog;;

                SELECT seq_no, prev_hash, event_hash
                  FROM public.append_audit_event(
                    '{self.admin_id}'::uuid, NULL, 'admin', '127.0.0.1', 'pytest',
                    NULL, '{self.proj_a}'::uuid, 'hijack.test', 'project', '{self.proj_a}',
                    'success', 'OK', false, 0, '{{"probe": 1}}'::jsonb
                  );;

                SELECT integrity_status, checked_count, head_seq_no, first_invalid_seq_no, failure_reason
                  FROM public.verify_audit_chain();;

                SELECT 'temp_count', count(*) FROM pg_temp.audit_events;;
                """,
            )
            lines = [line for line in res.stdout.strip().splitlines() if line]
            self.assertEqual(len(lines), 3, f"Unexpected output: {lines}")
            seq_no, prev_hash, event_hash = lines[0].split("|")
            self.assertEqual(len(event_hash), 64)
            self.assertNotEqual(prev_hash, "f" * 64)
            self.assertNotEqual(prev_hash, "e" * 64)
            self.assertEqual(lines[1].split("|")[0], "OK")
            self.assertEqual(lines[2], "temp_count|0")

            evil_count = _psql_super("SELECT count(*) FROM evil_audit_shadow.audit_events;")
            self.assertEqual(evil_count.stdout.strip(), "0")
        finally:
            _psql_super(
                f"""
                DROP SCHEMA IF EXISTS evil_audit_shadow CASCADE;
                REVOKE TEMP ON DATABASE {TEST_DB} FROM app_rw;
                """,
                check=False,
            )

    def test_audit_chain_global_across_rls_and_multi_project_isolation(self) -> None:
        # Append events in project_a, project_b, and global (NULL), even under project_a RLS context.
        _psql_role(
            "app_rw",
            "pg_app_rw_password",
            f"""
            SELECT pg_catalog.set_config('app.current_project_id', '{self.proj_a}', false),
                   pg_catalog.set_config('app.project_role', 'project_owner', false),
                   pg_catalog.set_config('app.platform_role', 'standard', false);;
            SELECT * FROM public.append_audit_event(
                '{self.user_a}'::uuid, NULL, 'project_owner', '10.0.0.1', 'ua',
                NULL, '{self.proj_a}'::uuid, 'scope.tightened', 'project', '{self.proj_a}',
                'success', 'OK', false, 0, '{{"p": "a"}}'::jsonb
            );;
            SELECT * FROM public.append_audit_event(
                '{self.user_b}'::uuid, NULL, 'project_owner', '10.0.0.2', 'ua',
                NULL, '{self.proj_b}'::uuid, 'scope.widened', 'project', '{self.proj_b}',
                'success', 'OK', true, 0, '{{"p": "b"}}'::jsonb
            );;
            """,
        )
        # Global event appended via audit_append (simulating offline CLI).
        _psql_audit_append(
            f"""
            SELECT * FROM public.append_audit_event(
                '{self.admin_id}'::uuid, 'offline-cli', 'admin', '127.0.0.1', 'cli',
                NULL, NULL, 'auth.offline_mfa_reset', 'user', '{self.admin_id}',
                'success', 'BREAK_GLASS', false, 0, '{{"break_glass": true, "active_admin_count": 2}}'::jsonb
            );;
            """
        )

        # Direct SELECT checks under RLS as app_rw.
        unset_cnt = _psql_role("app_rw", "pg_app_rw_password", "SELECT count(*) FROM public.audit_events;")
        self.assertEqual(unset_cnt.stdout.strip(), "0")

        owner_a = _psql_role(
            "app_rw",
            "pg_app_rw_password",
            f"""
            SELECT pg_catalog.set_config('app.current_project_id', '{self.proj_a}', false),
                   pg_catalog.set_config('app.project_role', 'project_owner', false),
                   pg_catalog.set_config('app.platform_role', 'standard', false);;
            SELECT project_id, action FROM public.audit_events ORDER BY seq_no;;
            """,
        )
        owner_a_rows = [l for l in owner_a.stdout.strip().splitlines()[1:] if l]
        self.assertTrue(owner_a_rows)
        for row in owner_a_rows:
            pid, _action = row.split("|")
            self.assertEqual(pid, self.proj_a, f"Project Owner A leaked non-A audit row: {row}")

        tester_cnt = _psql_role(
            "app_rw",
            "pg_app_rw_password",
            f"""
            SELECT pg_catalog.set_config('app.current_project_id', '{self.proj_a}', false),
                   pg_catalog.set_config('app.project_role', 'tester', false),
                   pg_catalog.set_config('app.platform_role', 'standard', false);;
            SELECT count(*) FROM public.audit_events;;
            """,
        )
        self.assertEqual(tester_cnt.stdout.strip().splitlines()[-1], "0")

        viewer_cnt = _psql_role(
            "app_rw",
            "pg_app_rw_password",
            f"""
            SELECT pg_catalog.set_config('app.current_project_id', '{self.proj_a}', false),
                   pg_catalog.set_config('app.project_role', 'viewer', false),
                   pg_catalog.set_config('app.platform_role', 'standard', false);;
            SELECT count(*) FROM public.audit_events;;
            """,
        )
        self.assertEqual(viewer_cnt.stdout.strip().splitlines()[-1], "0")

        auditor_cnt = _psql_role(
            "app_rw",
            "pg_app_rw_password",
            """
            SELECT pg_catalog.set_config('app.platform_role', 'auditor', false);;
            SELECT count(*) FROM public.audit_events;;
            """,
        )
        total_cnt = _psql_super("SELECT count(*) FROM public.audit_events;")
        self.assertEqual(auditor_cnt.stdout.strip().splitlines()[-1], total_cnt.stdout.strip())
        self.assertGreaterEqual(int(total_cnt.stdout.strip()), 3)

        # verify_audit_chain() sees ALL rows across all projects even under project_a context!
        verify_ok = _psql_role(
            "app_rw",
            "pg_app_rw_password",
            f"""
            SELECT pg_catalog.set_config('app.current_project_id', '{self.proj_a}', false),
                   pg_catalog.set_config('app.project_role', 'project_owner', false),
                   pg_catalog.set_config('app.platform_role', 'standard', false);;
            SELECT integrity_status, checked_count, head_seq_no, first_invalid_seq_no
              FROM public.verify_audit_chain();;
            """,
        )
        status, checked, head_seq, bad_seq = verify_ok.stdout.strip().splitlines()[-1].split("|")
        self.assertEqual(status, "OK")
        self.assertEqual(checked, total_cnt.stdout.strip())
        self.assertEqual(head_seq, checked)
        self.assertEqual(bad_seq, "")

        # Immutability: app_rw & audit_append cannot UPDATE, DELETE, TRUNCATE, or direct INSERT.
        for role, secret in (("app_rw", "pg_app_rw_password"),):
            for bad_sql in (
                "UPDATE public.audit_events SET action = 'tampered';",
                "DELETE FROM public.audit_events;",
                "TRUNCATE public.audit_events;",
                f"INSERT INTO public.audit_events (event_id, seq_no, occurred_at, actor_role, action, target_resource_type, outcome, prev_hash, event_hash) VALUES ('{uuid.uuid4()}', 9999, now(), 'admin', 'forge', 'x', 'success', repeat('0', 64), repeat('0', 64));",
            ):
                res = _psql_role(role, secret, bad_sql, check=False)
                self.assertNotEqual(res.returncode, 0, f"{role} unexpectedly succeeded: {bad_sql}")

        res_cli_del = _psql_audit_append("DELETE FROM public.audit_events;", check=False)
        self.assertNotEqual(res_cli_del.returncode, 0)

        # Simulate DBA tamper on a project_b row; verify_audit_chain detects it even from project_a context!
        proj_b_seq = _psql_super(
            f"SELECT seq_no FROM public.audit_events WHERE project_id = '{self.proj_b}' ORDER BY seq_no LIMIT 1;"
        ).stdout.strip()
        self.assertTrue(proj_b_seq)

        _psql_super(
            f"""
            ALTER TABLE public.audit_events DISABLE TRIGGER trg_audit_events_no_update_delete;
            UPDATE public.audit_events SET action = 'tampered.action' WHERE seq_no = {proj_b_seq};
            ALTER TABLE public.audit_events ENABLE TRIGGER trg_audit_events_no_update_delete;
            """
        )
        try:
            verify_fail = _psql_role(
                "app_rw",
                "pg_app_rw_password",
                f"""
                SELECT pg_catalog.set_config('app.current_project_id', '{self.proj_a}', false),
                       pg_catalog.set_config('app.project_role', 'project_owner', false),
                       pg_catalog.set_config('app.platform_role', 'standard', false);;
                SELECT integrity_status, first_invalid_seq_no, failure_reason
                  FROM public.verify_audit_chain();;
                """,
            )
            f_status, f_seq, f_reason = verify_fail.stdout.strip().splitlines()[-1].split("|")
            self.assertEqual(f_status, "FAILED")
            self.assertEqual(f_seq, proj_b_seq)
            self.assertEqual(f_reason, "EVENT_HASH_MISMATCH")
        finally:
            _psql_super(
                f"""
                ALTER TABLE public.audit_events DISABLE TRIGGER trg_audit_events_no_update_delete;
                UPDATE public.audit_events SET action = 'scope.widened' WHERE seq_no = {proj_b_seq};
                ALTER TABLE public.audit_events ENABLE TRIGGER trg_audit_events_no_update_delete;
                """
            )

    def test_force_rls_enabled_and_isolates_all_project_tables(self) -> None:
        rls_tables = [
            "projects",
            "project_members",
            "proxy_credentials",
            "scope_rules",
            "passthrough_rules",
            "lab_targets",
            "authorizations",
            "authorization_evidence",
            "audit_events",
        ]
        res = _psql_super(
            """
            SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
              FROM pg_class c
              JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = 'public'
               AND c.relname IN (
                   'projects','project_members','proxy_credentials','scope_rules',
                   'passthrough_rules','lab_targets','authorizations',
                   'authorization_evidence','audit_events'
               )
             ORDER BY c.relname;
            """
        )
        rows = dict((line.split("|")[0], line.split("|")[1:]) for line in res.stdout.strip().splitlines())
        for tbl in rls_tables:
            self.assertEqual(rows.get(tbl), ["t", "t"], f"{tbl} must have ENABLE + FORCE RLS")

        # Unset context returns 0 rows on all project-owned tables.
        for tbl in rls_tables:
            cnt = _psql_role("app_rw", "pg_app_rw_password", f"SELECT count(*) FROM public.{tbl};")
            self.assertEqual(cnt.stdout.strip(), "0", f"{tbl} leaked rows with empty RLS context")

        # project_a context sees only project_a rows on scope_rules, passthrough_rules, lab_targets, authorizations.
        for tbl in ("scope_rules", "passthrough_rules", "lab_targets", "authorizations"):
            scoped = _psql_role(
                "app_rw",
                "pg_app_rw_password",
                f"""
                SELECT pg_catalog.set_config('app.current_project_id', '{self.proj_a}', false),
                       pg_catalog.set_config('app.project_role', 'project_owner', false),
                       pg_catalog.set_config('app.platform_role', 'standard', false);;
                SELECT DISTINCT project_id FROM public.{tbl};;
                """,
            )
            self.assertEqual(scoped.stdout.strip().splitlines()[-1:], [self.proj_a], f"RLS leak in {tbl}")

    def test_schema_constraints_and_evidence_immutability(self) -> None:
        # Invalid lab_targets CIDR (/16 IPv4 and /64 IPv6), empty ports, 17 ports.
        for bad_cidr, bad_ports in (
            ("10.0.0.0/16", "ARRAY[80]"),
            ("fc00::/64", "ARRAY[80]"),
            ("172.30.14.20/32", "ARRAY[]::integer[]"),
            ("172.30.14.20/32", "ARRAY[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17]"),
        ):
            r = _psql_super(
                f"""
                INSERT INTO public.lab_targets (id, project_id, label, cidr, ports, justification, expires_at, created_by)
                VALUES ('{uuid.uuid4()}', '{self.proj_a}', 'bad', '{bad_cidr}', {bad_ports}, 'j', now() + interval '1 day', '{self.admin_id}');
                """,
                check=False,
            )
            self.assertNotEqual(r.returncode, 0, f"Expected constraint failure for {bad_cidr} {bad_ports}")

        # Bare wildcard rejected in scope_rules and passthrough_rules.
        self.assertNotEqual(
            _psql_super(
                f"INSERT INTO public.scope_rules (id, project_id, rule_type, scheme, host_pattern, ports, path_prefix, created_by) VALUES ('{uuid.uuid4()}', '{self.proj_a}', 'include', 'https', '*', ARRAY[443], '/', '{self.user_a}');",
                check=False,
            ).returncode,
            0,
        )
        self.assertNotEqual(
            _psql_super(
                f"INSERT INTO public.passthrough_rules (id, project_id, host_pattern, ports, justification, created_by) VALUES ('{uuid.uuid4()}', '{self.proj_a}', '*', ARRAY[443], 'x', '{self.user_a}');",
                check=False,
            ).returncode,
            0,
        )

        # Invalid project slug & self-mfa-reset rejected.
        self.assertNotEqual(
            _psql_super(
                f"INSERT INTO public.projects (id, slug, name, status, scope_hash, created_by) VALUES ('{uuid.uuid4()}', 'Bad_Slug', 'Bad', 'active', repeat('c', 64), '{self.admin_id}');",
                check=False,
            ).returncode,
            0,
        )
        self.assertNotEqual(
            _psql_super(
                f"INSERT INTO public.mfa_reset_requests (id, target_user_id, requested_by_id, ticket_ref, reason, expires_at) VALUES ('{uuid.uuid4()}', '{self.admin_id}', '{self.admin_id}', 'T-1', 'self', now() + interval '1 hour');",
                check=False,
            ).returncode,
            0,
        )

        # Evidence immutability trigger.
        authz_id = _psql_super(f"SELECT id FROM public.authorizations WHERE project_id = '{self.proj_a}' LIMIT 1;").stdout.strip()
        ev_id = str(uuid.uuid4())
        _psql_super(
            f"""
            INSERT INTO public.authorization_evidence (
                id, authorization_id, project_id, storage_key, original_filename,
                mime_type, size_bytes, sha256_hex, key_id, uploaded_by
            ) VALUES (
                '{ev_id}', '{authz_id}', '{self.proj_a}', '{uuid.uuid4()}', 'roe.pdf',
                'application/pdf', 1024, repeat('d', 64), '{self.key_id}', '{self.user_a}'
            );
            """
        )
        for stmt in (
            f"UPDATE public.authorization_evidence SET original_filename = 'x.pdf' WHERE id = '{ev_id}';",
            f"DELETE FROM public.authorization_evidence WHERE id = '{ev_id}';",
            "TRUNCATE public.authorization_evidence;",
        ):
            self.assertNotEqual(_psql_super(stmt, check=False).returncode, 0)
            self.assertNotEqual(_psql_role("app_rw", "pg_app_rw_password", stmt, check=False).returncode, 0)

    def test_primary_database_migrated_and_chain_ok(self) -> None:
        # Strictly read-only checks: never modify or delete primary database data.
        ver = _psql_super(
            "SELECT version_num FROM public.alembic_version;",
            db="breachlab",
        )
        self.assertEqual(ver.stdout.strip(), "0013")

        res = _psql_role(
            "app_rw",
            "pg_app_rw_password",
            "SELECT integrity_status, checked_count FROM public.verify_audit_chain();",
            db="breachlab",
        )
        parts = res.stdout.strip().split("|")
        self.assertEqual(len(parts), 2, f"Unexpected verify_audit_chain output: {res.stdout!r}")
        self.assertEqual(parts[0], "OK")
        self.assertGreaterEqual(int(parts[1]), 0)


if __name__ == "__main__":
    unittest.main()
