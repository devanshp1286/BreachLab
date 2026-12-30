"""Integration tests for Phase 2 Task 2: migration 0011 upgrade with data, FORCE RLS, and redacted search.

Restores the pre-0011 full backup (outside the repository) into an isolated
temporary database (`breachlab_p2t2_upgrade_test`), seeds additional multi-project
data at revision 0010, upgrades 0010 -> 0011, verifies downgrade/re-upgrade,
tests FORCE RLS & least-privilege grants for every role across all 7 new tables,
and verifies PostgreSQL full-text search indexes strictly redacted safe content.

Never modifies or deletes any row in the primary `breachlab` database.
"""

from __future__ import annotations

import gzip
import hashlib
import os
import subprocess
import sys
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BACKUP_DIR = Path("/home/mantra/.local/share/breachlab_backups")
TEST_DB = "breachlab_p2t2_upgrade_test"

sys.path.insert(0, str(ROOT / "backend"))
from app.services.redaction import derive_project_redaction_salt, redact_http_exchange  # noqa: E402


def _run(cmd: list[str], *, check: bool = True, input_bytes: bytes | None = None) -> subprocess.CompletedProcess[bytes]:
    proc = subprocess.run(cmd, cwd=str(ROOT), input=input_bytes, capture_output=True, check=False)
    if check and proc.returncode != 0:
        raise AssertionError(
            f"Command failed (rc={proc.returncode}): {cmd[:6]}\n"
            f"STDOUT:\n{proc.stdout.decode('utf-8', errors='replace')}\n"
            f"STDERR:\n{proc.stderr.decode('utf-8', errors='replace')}"
        )
    return proc


def _psql_super(sql: str, *, db: str = TEST_DB, check: bool = True) -> subprocess.CompletedProcess[bytes]:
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
        input_bytes=sql.encode("utf-8"),
        check=check,
    )


def _psql_app_rw(stmts: list[str], *, db: str = TEST_DB, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    script = (
        "import json, sys, psycopg\n"
        "from pathlib import Path\n"
        "pw = Path('/run/secrets/pg_app_rw_password').read_text().strip()\n"
        f"db = {db!r}\n"
        "stmts = json.loads(sys.stdin.read())\n"
        "try:\n"
        "    with psycopg.connect(host='postgres', dbname=db, user='app_rw', password=pw, autocommit=False) as conn:\n"
        "        with conn.cursor() as cur:\n"
        "            for stmt in stmts:\n"
        "                cur.execute(stmt)\n"
        "                if cur.description is not None:\n"
        "                    for row in cur.fetchall():\n"
        "                        print('|'.join('' if v is None else str(v) for v in row))\n"
        "        conn.commit()\n"
        "except Exception as e:\n"
        "    print(f'ERROR:{type(e).__name__}:{e}', file=sys.stderr)\n"
        "    sys.exit(2)\n"
    )
    import json

    return _run(
        ["docker", "compose", "exec", "-T", "backend", "python", "-c", script],
        input_bytes=json.dumps(stmts).encode("utf-8"),
        check=check,
    )


def _find_latest_pre_0011_backup() -> Path | None:
    if not BACKUP_DIR.is_dir():
        return None
    dumps = sorted(BACKUP_DIR.glob("breachlab_pre_0011_*.dump"))
    return dumps[-1] if dumps else None


class Phase2Migration0011Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.backup_path = _find_latest_pre_0011_backup()
        if cls.backup_path is None:
            raise AssertionError(f"Expected verified pre-0011 backup under {BACKUP_DIR}")
        sha_path = cls.backup_path.with_suffix(cls.backup_path.suffix + ".sha256")
        if sha_path.is_file():
            expected_sha = sha_path.read_text(encoding="utf-8").split()[0]
            actual_sha = hashlib.sha256(cls.backup_path.read_bytes()).hexdigest()
            assert actual_sha == expected_sha, "Pre-0011 backup SHA-256 mismatch!"

        _psql_super(
            f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{TEST_DB}' AND pid <> pg_backend_pid();"
            f" DROP DATABASE IF EXISTS {TEST_DB};"
            f" CREATE DATABASE {TEST_DB};",
            db="postgres",
        )
        # Restore full ownership+ACL pre-0011 backup (revision 0010, populated primary snapshot).
        _run(
            [
                "docker",
                "compose",
                "exec",
                "-T",
                "postgres",
                "sh",
                "-c",
                f"PGPASSWORD=\"$(cat /run/secrets/pg_superuser_password)\" pg_restore -U postgres -d {TEST_DB} --exit-on-error",
            ],
            input_bytes=cls.backup_path.read_bytes(),
        )

        # Snapshot pre-upgrade row counts and verify revision is 0010.
        ver = _psql_super("SELECT version_num FROM public.alembic_version LIMIT 1;").stdout.decode().strip()
        assert ver == "0010", f"Expected pre-upgrade revision 0010, got {ver}"
        cls.pre_users = int(_psql_super("SELECT count(*) FROM public.users;").stdout.decode().strip())
        cls.pre_projects = int(_psql_super("SELECT count(*) FROM public.projects;").stdout.decode().strip())
        cls.pre_audit = int(_psql_super("SELECT count(*) FROM public.audit_events;").stdout.decode().strip())
        cls.pre_chain = _psql_super("SELECT integrity_status, checked_count FROM public.verify_audit_chain();").stdout.decode().strip()

        # Seed additional realistic 0010 data (two projects + users + keys) before upgrading to 0011.
        cls.admin_id = str(uuid.uuid4())
        cls.owner_a = str(uuid.uuid4())
        cls.tester_a = str(uuid.uuid4())
        cls.viewer_a = str(uuid.uuid4())
        cls.auditor_id = str(uuid.uuid4())
        cls.owner_b = str(uuid.uuid4())
        cls.proj_a = str(uuid.uuid4())
        cls.proj_b = str(uuid.uuid4())
        cls.key_a = f"test-p2t2-key-a-{uuid.uuid4().hex[:8]}"
        cls.key_b = f"test-p2t2-key-b-{uuid.uuid4().hex[:8]}"
        cls.scope_hash_a = "a" * 64
        cls.scope_hash_b = "b" * 64

        _psql_super(
            f"""
            INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES
                ('{cls.admin_id}', 'p2t2-admin@test.local', 'h', 'admin', 'active'),
                ('{cls.owner_a}', 'p2t2-owner-a@test.local', 'h', 'standard', 'active'),
                ('{cls.tester_a}', 'p2t2-tester-a@test.local', 'h', 'standard', 'active'),
                ('{cls.viewer_a}', 'p2t2-viewer-a@test.local', 'h', 'standard', 'active'),
                ('{cls.auditor_id}', 'p2t2-auditor@test.local', 'h', 'auditor', 'active'),
                ('{cls.owner_b}', 'p2t2-owner-b@test.local', 'h', 'standard', 'active');

            INSERT INTO public.projects (id, slug, name, status, scope_hash, created_by) VALUES
                ('{cls.proj_a}', 'p2t2-project-a', 'P2T2 Alpha', 'active', '{cls.scope_hash_a}', '{cls.admin_id}'),
                ('{cls.proj_b}', 'p2t2-project-b', 'P2T2 Beta', 'active', '{cls.scope_hash_b}', '{cls.admin_id}');

            INSERT INTO public.project_members (project_id, user_id, role) VALUES
                ('{cls.proj_a}', '{cls.owner_a}', 'project_owner'),
                ('{cls.proj_a}', '{cls.tester_a}', 'tester'),
                ('{cls.proj_a}', '{cls.viewer_a}', 'viewer'),
                ('{cls.proj_b}', '{cls.owner_b}', 'project_owner');

            INSERT INTO public.encryption_keys (key_id, scope, project_id, wrapped_dek, status) VALUES
                ('{cls.key_a}', 'project', '{cls.proj_a}', decode('001122', 'hex'), 'active'),
                ('{cls.key_b}', 'project', '{cls.proj_b}', decode('334455', 'hex'), 'active');
            """
        )

        # Upgrade populated 0010 DB -> 0011 via least-privilege migrator role.
        _run(
            [
                "docker",
                "compose",
                "--profile",
                "migrate",
                "run",
                "--rm",
                "--no-deps",
                "-e",
                f"POSTGRES_DB={TEST_DB}",
                "migrator",
                "alembic",
                "upgrade",
                "head",
            ]
        )

    @classmethod
    def tearDownClass(cls) -> None:
        _psql_super(
            f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{TEST_DB}' AND pid <> pg_backend_pid();"
            f" DROP DATABASE IF EXISTS {TEST_DB};",
            db="postgres",
            check=False,
        )

    def test_01_upgrade_preserves_existing_data_and_roundtrips_downgrade(self) -> None:
        ver = _psql_super("SELECT version_num FROM public.alembic_version LIMIT 1;").stdout.decode().strip()
        self.assertEqual(ver, "0013")
        self.assertEqual(int(_psql_super("SELECT count(*) FROM public.users;").stdout.decode().strip()), self.pre_users + 6)
        self.assertEqual(int(_psql_super("SELECT count(*) FROM public.projects;").stdout.decode().strip()), self.pre_projects + 2)
        self.assertEqual(int(_psql_super("SELECT count(*) FROM public.audit_events;").stdout.decode().strip()), self.pre_audit)
        chain_after = _psql_super("SELECT integrity_status, checked_count FROM public.verify_audit_chain();").stdout.decode().strip()
        self.assertEqual(chain_after, self.pre_chain)

        # Pre-existing projects receive safe Phase 2 defaults.
        defaults = _psql_super(
            "SELECT count(*) FROM public.projects WHERE allow_invalid_upstream_tls = false AND cardinality(custom_redacted_headers) = 0;"
        ).stdout.decode().strip()
        self.assertEqual(int(defaults), self.pre_projects + 2)

        # Verify downgrade 0010 -> upgrade 0011 preserves data cleanly on the isolated DB.
        _run(
            [
                "docker",
                "compose",
                "--profile",
                "migrate",
                "run",
                "--rm",
                "--no-deps",
                "-e",
                f"POSTGRES_DB={TEST_DB}",
                "migrator",
                "alembic",
                "downgrade",
                "0010",
            ]
        )
        self.assertEqual(_psql_super("SELECT version_num FROM public.alembic_version LIMIT 1;").stdout.decode().strip(), "0010")
        self.assertEqual(int(_psql_super("SELECT count(*) FROM public.projects;").stdout.decode().strip()), self.pre_projects + 2)
        _run(
            [
                "docker",
                "compose",
                "--profile",
                "migrate",
                "run",
                "--rm",
                "--no-deps",
                "-e",
                f"POSTGRES_DB={TEST_DB}",
                "migrator",
                "alembic",
                "upgrade",
                "head",
            ]
        )
        self.assertEqual(_psql_super("SELECT version_num FROM public.alembic_version LIMIT 1;").stdout.decode().strip(), "0013")

    def test_02_force_rls_and_least_privilege_grants_on_all_7_tables(self) -> None:
        tables = (
            "project_cas",
            "intercept_settings",
            "intercept_items",
            "match_replace_rules",
            "proxy_history",
            "proxy_ws_messages",
            "project_storage_usage",
        )
        sql_list = ", ".join(f"'{t}'" for t in tables)
        rows = _psql_super(
            f"""
            SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
            FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relname IN ({sql_list})
            ORDER BY c.relname;
            """
        ).stdout.decode().strip().splitlines()
        self.assertEqual(len(rows), 7)
        for line in rows:
            name, rls_on, rls_forced = line.split("|")
            self.assertEqual((rls_on, rls_forced), ("t", "t"), f"Missing FORCE RLS on {name}")

        # Zero privileges for audit_append on Phase 2 traffic tables.
        for t in tables:
            privs = _psql_super(
                f"SELECT pg_catalog.has_table_privilege('audit_append', 'public.{t}', 'SELECT'), "
                f"pg_catalog.has_table_privilege('audit_append', 'public.{t}', 'INSERT');"
            ).stdout.decode().strip()
            self.assertEqual(privs, "f|f", f"audit_append must have zero access to {t}")

        # app_rw has no DELETE on project_cas, intercept_settings, or project_storage_usage.
        for t in ("project_cas", "intercept_settings", "project_storage_usage"):
            can_del = _psql_super(
                f"SELECT pg_catalog.has_table_privilege('app_rw', 'public.{t}', 'DELETE');"
            ).stdout.decode().strip()
            self.assertEqual(can_del, "f", f"app_rw should not have DELETE on {t}")

        # PUBLIC has zero privileges on all 7 tables and sequence.
        for t in tables:
            pub = _psql_super(
                f"SELECT pg_catalog.has_table_privilege('public', 'public.{t}', 'SELECT');"
            ).stdout.decode().strip()
            self.assertEqual(pub, "f", f"PUBLIC must have zero SELECT on {t}")

    def test_03_rls_cross_project_and_role_isolation_on_all_7_tables(self) -> None:
        ca_a, ca_b = str(uuid.uuid4()), str(uuid.uuid4())
        it_a, it_b = str(uuid.uuid4()), str(uuid.uuid4())
        mr_a, mr_b = str(uuid.uuid4()), str(uuid.uuid4())
        h_a, h_b = str(uuid.uuid4()), str(uuid.uuid4())
        ws_a, ws_b = str(uuid.uuid4()), str(uuid.uuid4())
        fp_a, fp_b = "1" * 64, "2" * 64

        _psql_super(
            f"""
            INSERT INTO public.project_cas
                (id, project_id, key_id, status, common_name, cert_pem, cert_fingerprint_sha256,
                 encrypted_private_key, not_before, not_after, created_by)
            VALUES
                ('{ca_a}', '{self.proj_a}', '{self.key_a}', 'active', 'CA-A', 'PEM-A', '{fp_a}', decode('aa', 'hex'), now(), now() + interval '365 days', '{self.admin_id}'),
                ('{ca_b}', '{self.proj_b}', '{self.key_b}', 'active', 'CA-B', 'PEM-B', '{fp_b}', decode('bb', 'hex'), now(), now() + interval '365 days', '{self.admin_id}');

            INSERT INTO public.intercept_settings (project_id) VALUES ('{self.proj_a}'), ('{self.proj_b}');

            INSERT INTO public.intercept_items
                (id, project_id, user_id, item_kind, target_host, target_port, scheme, url_redacted,
                 scope_hash_at_capture, expires_at)
            VALUES
                ('{it_a}', '{self.proj_a}', '{self.tester_a}', 'http_request', 'a.example', 443, 'https', 'https://a.example/', '{self.scope_hash_a}', now() + interval '120 seconds'),
                ('{it_b}', '{self.proj_b}', '{self.owner_b}', 'http_request', 'b.example', 443, 'https', 'https://b.example/', '{self.scope_hash_b}', now() + interval '120 seconds');

            INSERT INTO public.match_replace_rules
                (id, project_id, name, target_part, match_mode, pattern, replacement, created_by, updated_by)
            VALUES
                ('{mr_a}', '{self.proj_a}', 'rule-a', 'request_header', 'literal', 'foo', 'bar', '{self.tester_a}', '{self.tester_a}'),
                ('{mr_b}', '{self.proj_b}', 'rule-b', 'request_header', 'literal', 'baz', 'qux', '{self.owner_b}', '{self.owner_b}');

            INSERT INTO public.proxy_history
                (id, project_id, user_id, protocol, method, scheme, host, port, path_redacted, url_redacted, key_id)
            VALUES
                ('{h_a}', '{self.proj_a}', '{self.tester_a}', 'h2', 'GET', 'https', 'a.example', 443, '/a', 'https://a.example/a', '{self.key_a}'),
                ('{h_b}', '{self.proj_b}', '{self.owner_b}', 'h2', 'GET', 'https', 'b.example', 443, '/b', 'https://b.example/b', '{self.key_b}');

            INSERT INTO public.proxy_ws_messages
                (id, history_id, project_id, seq_no, direction, opcode, key_id, preview_redacted, search_text_redacted)
            VALUES
                ('{ws_a}', '{h_a}', '{self.proj_a}', 1, 'client_to_server', 'text', '{self.key_a}', 'hello-a', 'hello-a'),
                ('{ws_b}', '{h_b}', '{self.proj_b}', 1, 'client_to_server', 'text', '{self.key_b}', 'hello-b', 'hello-b');

            INSERT INTO public.project_storage_usage (project_id) VALUES ('{self.proj_a}'), ('{self.proj_b}');
            """
        )

        # Partial unique index allows only 1 active CA per project.
        dup_ca = _psql_super(
            f"""
            INSERT INTO public.project_cas
                (id, project_id, key_id, status, common_name, cert_pem, cert_fingerprint_sha256,
                 encrypted_private_key, not_before, not_after, created_by)
            VALUES
                ('{uuid.uuid4()}', '{self.proj_a}', '{self.key_a}', 'active', 'CA-A2', 'PEM', '{fp_a}', decode('cc', 'hex'), now(), now() + interval '10 days', '{self.admin_id}');
            """,
            check=False,
        )
        self.assertNotEqual(dup_ca.returncode, 0)

        # Composite FK blocks a WS message in Project B referencing a history row in Project A.
        cross_fk = _psql_super(
            f"""
            INSERT INTO public.proxy_ws_messages
                (id, history_id, project_id, seq_no, direction, opcode, key_id)
            VALUES ('{uuid.uuid4()}', '{h_a}', '{self.proj_b}', 99, 'client_to_server', 'text', '{self.key_b}');
            """,
            check=False,
        )
        self.assertNotEqual(cross_fk.returncode, 0)

        count_sql = """
            SELECT
              (SELECT count(*) FROM public.project_cas),
              (SELECT count(*) FROM public.intercept_settings),
              (SELECT count(*) FROM public.intercept_items),
              (SELECT count(*) FROM public.match_replace_rules),
              (SELECT count(*) FROM public.proxy_history),
              (SELECT count(*) FROM public.proxy_ws_messages),
              (SELECT count(*) FROM public.project_storage_usage);
        """

        # No context set -> fail-closed 0 rows everywhere.
        self.assertEqual(_psql_app_rw([count_sql]).stdout.decode().strip(), "0|0|0|0|0|0|0")
        # Auditor -> 0 rows everywhere.
        self.assertEqual(
            _psql_app_rw(["SET LOCAL app.platform_role = 'auditor'", count_sql]).stdout.decode().strip(),
            "0|0|0|0|0|0|0",
        )
        # Admin -> sees both projects (2 each).
        self.assertEqual(
            _psql_app_rw(["SET LOCAL app.platform_role = 'admin'", count_sql]).stdout.decode().strip(),
            "2|2|2|2|2|2|2",
        )
        # Project Owner A -> sees strictly 1 row per table (Project A only).
        self.assertEqual(
            _psql_app_rw(
                [
                    "SET LOCAL app.platform_role = 'standard'",
                    f"SET LOCAL app.current_project_id = '{self.proj_a}'",
                    "SET LOCAL app.project_role = 'project_owner'",
                    count_sql,
                ]
            ).stdout.decode().strip(),
            "1|1|1|1|1|1|1",
        )
        # Tester A -> sees strictly 1 row per table (Project A only).
        self.assertEqual(
            _psql_app_rw(
                [
                    "SET LOCAL app.platform_role = 'standard'",
                    f"SET LOCAL app.current_project_id = '{self.proj_a}'",
                    "SET LOCAL app.project_role = 'tester'",
                    count_sql,
                ]
            ).stdout.decode().strip(),
            "1|1|1|1|1|1|1",
        )
        # Viewer A -> 0 on CA/intercept_settings/intercept_items; 1 on match_replace/history/ws/storage.
        self.assertEqual(
            _psql_app_rw(
                [
                    "SET LOCAL app.platform_role = 'standard'",
                    f"SET LOCAL app.current_project_id = '{self.proj_a}'",
                    "SET LOCAL app.project_role = 'viewer'",
                    count_sql,
                ]
            ).stdout.decode().strip(),
            "0|0|0|1|1|1|1",
        )

        # Cross-project insert as Project Owner A into Project B fails under FORCE RLS.
        bad_ins = _psql_app_rw(
            [
                "SET LOCAL app.platform_role = 'standard'",
                f"SET LOCAL app.current_project_id = '{self.proj_a}'",
                "SET LOCAL app.project_role = 'project_owner'",
                f"INSERT INTO public.proxy_history (id, project_id, user_id, protocol, method, scheme, host, port, path_redacted, url_redacted, key_id) "
                f"VALUES ('{uuid.uuid4()}', '{self.proj_b}', '{self.owner_a}', 'h2', 'GET', 'https', 'b.example', 443, '/', 'https://b.example/', '{self.key_b}')",
            ],
            check=False,
        )
        self.assertNotEqual(bad_ins.returncode, 0)

        # Tester A cannot rotate/insert CA; Viewer A cannot insert match_replace_rules or proxy_history.
        bad_tester_ca = _psql_app_rw(
            [
                "SET LOCAL app.platform_role = 'standard'",
                f"SET LOCAL app.current_project_id = '{self.proj_a}'",
                "SET LOCAL app.project_role = 'tester'",
                f"INSERT INTO public.project_cas (id, project_id, key_id, status, common_name, cert_pem, cert_fingerprint_sha256, encrypted_private_key, not_before, not_after, created_by) "
                f"VALUES ('{uuid.uuid4()}', '{self.proj_a}', '{self.key_a}', 'rotated', 'CA-T', 'PEM', '{fp_a}', decode('dd', 'hex'), now(), now() + interval '10 days', '{self.tester_a}')",
            ],
            check=False,
        )
        self.assertNotEqual(bad_tester_ca.returncode, 0)

        bad_viewer_hist = _psql_app_rw(
            [
                "SET LOCAL app.platform_role = 'standard'",
                f"SET LOCAL app.current_project_id = '{self.proj_a}'",
                "SET LOCAL app.project_role = 'viewer'",
                f"INSERT INTO public.proxy_history (id, project_id, user_id, protocol, method, scheme, host, port, path_redacted, url_redacted, key_id) "
                f"VALUES ('{uuid.uuid4()}', '{self.proj_a}', '{self.viewer_a}', 'h2', 'GET', 'https', 'a.example', 443, '/', 'https://a.example/', '{self.key_a}')",
            ],
            check=False,
        )
        self.assertNotEqual(bad_viewer_hist.returncode, 0)

        # Clean up inserted test rows? No need, isolated temp DB dropped in tearDownClass.

    def test_04_redacted_only_fts_search_and_unsafe_bodies_not_indexed(self) -> None:
        salt = derive_project_redaction_salt(b"s" * 32, uuid.UUID(self.proj_a))
        ex_ok = redact_http_exchange(
            raw_url="https://a.example/api?password=urlsecret99&view=invoicealpha9981",
            headers=[
                ("Authorization", "Bearer bearersec88"),
                ("X-Corp-Key", "corpcustom77"),
                ("Content-Type", "application/json"),
            ],
            raw_body=b'{"item":"invoicealpha9981","apiKey":"jsonkeysec66","aws":"AKIAIOSFODNN7EXAMPLE"}',
            salt=salt,
            custom_redacted_headers=["X-Corp-Key"],
        )
        self.assertTrue(ex_ok.body.safe_to_index)

        ex_xml = redact_http_exchange(
            raw_url="https://a.example/xml",
            headers=[("Content-Type", "application/xml")],
            raw_body=b'<!DOCTYPE r [<!ENTITY e "xxesecret55">]><r><marker>xxemarker44</marker>&e;</r>',
            salt=salt,
        )
        self.assertFalse(ex_xml.body.safe_to_index)
        self.assertIsNone(ex_xml.body.preview_redacted)
        self.assertEqual(ex_xml.body.parse_status, "xml_blocked")

        ex_gz = redact_http_exchange(
            raw_url="https://a.example/gz",
            headers=[("Content-Type", "application/json"), ("Content-Encoding", "gzip")],
            raw_body=gzip.compress(b'{"secret":"gzsecret33","marker":"gzmarker22"}'),
            salt=salt,
        )
        self.assertFalse(ex_gz.body.safe_to_index)
        self.assertIsNone(ex_gz.body.preview_redacted)
        self.assertEqual(ex_gz.body.parse_status, "compressed")

        h_ok, h_xml, h_gz = str(uuid.uuid4()), str(uuid.uuid4()), str(uuid.uuid4())

        def _esc(val: str | None) -> str:
            if val is None:
                return "NULL"
            return "'" + val.replace("'", "''") + "'"

        _psql_app_rw(
            [
                "SET LOCAL app.platform_role = 'standard'",
                f"SET LOCAL app.current_project_id = '{self.proj_a}'",
                "SET LOCAL app.project_role = 'tester'",
                f"INSERT INTO public.proxy_history (id, project_id, user_id, protocol, method, scheme, host, port, path_redacted, url_redacted, body_parse_status, key_id, request_preview_redacted, search_text_redacted) VALUES "
                f"('{h_ok}', '{self.proj_a}', '{self.tester_a}', 'h2', 'POST', 'https', 'a.example', 443, '/api', {_esc(ex_ok.url_redacted)}, '{ex_ok.body.parse_status}', '{self.key_a}', {_esc(ex_ok.body.preview_redacted)}, {_esc(ex_ok.search_text_redacted)}), "
                f"('{h_xml}', '{self.proj_a}', '{self.tester_a}', 'h2', 'POST', 'https', 'a.example', 443, '/xml', {_esc(ex_xml.url_redacted)}, '{ex_xml.body.parse_status}', '{self.key_a}', {_esc(ex_xml.body.preview_redacted)}, {_esc(ex_xml.search_text_redacted)}), "
                f"('{h_gz}', '{self.proj_a}', '{self.tester_a}', 'h2', 'POST', 'https', 'a.example', 443, '/gz', {_esc(ex_gz.url_redacted)}, '{ex_gz.body.parse_status}', '{self.key_a}', {_esc(ex_gz.body.preview_redacted)}, {_esc(ex_gz.search_text_redacted)})",
            ]
        )

        # Benign marker is indexed and searchable.
        found = _psql_app_rw(
            [
                "SET LOCAL app.platform_role = 'standard'",
                f"SET LOCAL app.current_project_id = '{self.proj_a}'",
                "SET LOCAL app.project_role = 'viewer'",
                "SELECT id FROM public.proxy_history WHERE search_tsv @@ pg_catalog.to_tsquery('simple', 'invoicealpha9981')",
            ]
        ).stdout.decode().strip()
        self.assertEqual(found, h_ok)

        # None of the secrets or unparseable/compressed body markers appear in search_tsv.
        for forbidden in (
            "urlsecret99",
            "bearersec88",
            "corpcustom77",
            "jsonkeysec66",
            "AKIAIOSFODNN7EXAMPLE",
            "xxesecret55",
            "xxemarker44",
            "gzsecret33",
            "gzmarker22",
        ):
            hits = _psql_app_rw(
                [
                    "SET LOCAL app.platform_role = 'standard'",
                    f"SET LOCAL app.current_project_id = '{self.proj_a}'",
                    "SET LOCAL app.project_role = 'viewer'",
                    f"SELECT count(*) FROM public.proxy_history WHERE search_tsv @@ pg_catalog.plainto_tsquery('simple', '{forbidden}')",
                ]
            ).stdout.decode().strip()
            self.assertEqual(hits, "0", f"Forbidden token indexed in search_tsv: {forbidden}")

    def test_06_inline_blobs_force_rls_grants_and_constraints(self) -> None:
        rls = _psql_super(
            "SELECT c.relrowsecurity, c.relforcerowsecurity "
            "FROM pg_catalog.pg_class c "
            "JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'public' AND c.relname = 'proxy_history_inline_blobs';"
        ).stdout.decode().strip()
        self.assertEqual(rls, "t|t")

        privs = _psql_super(
            "SELECT pg_catalog.has_table_privilege('public', 'public.proxy_history_inline_blobs', 'SELECT'), "
            "pg_catalog.has_table_privilege('audit_append', 'public.proxy_history_inline_blobs', 'SELECT'), "
            "pg_catalog.has_table_privilege('app_rw', 'public.proxy_history_inline_blobs', 'UPDATE'), "
            "pg_catalog.has_table_privilege('app_rw', 'public.proxy_history_inline_blobs', 'SELECT'), "
            "pg_catalog.has_table_privilege('app_rw', 'public.proxy_history_inline_blobs', 'INSERT'), "
            "pg_catalog.has_table_privilege('app_rw', 'public.proxy_history_inline_blobs', 'DELETE');"
        ).stdout.decode().strip()
        self.assertEqual(privs, "f|f|f|t|t|t")

        h_a, h_b = str(uuid.uuid4()), str(uuid.uuid4())
        bk_a, bk_b = f"inline:{uuid.uuid4()}", f"inline:{uuid.uuid4()}"
        _psql_super(
            f"INSERT INTO public.proxy_history (id, project_id, user_id, protocol, method, scheme, host, port, path_redacted, url_redacted, body_parse_status, key_id) VALUES "
            f"('{h_a}', '{self.proj_a}', '{self.tester_a}', 'h2', 'GET', 'https', 'a.example', 443, '/i', 'https://a.example/i', 'parsed', '{self.key_a}'), "
            f"('{h_b}', '{self.proj_b}', '{self.owner_b}', 'h2', 'GET', 'https', 'b.example', 443, '/i', 'https://b.example/i', 'parsed', '{self.key_b}');"
        )
        # Tester in A can insert and read A's blob.
        _psql_app_rw(
            [
                "SET LOCAL app.platform_role = 'standard'",
                f"SET LOCAL app.current_project_id = '{self.proj_a}'",
                "SET LOCAL app.project_role = 'tester'",
                f"INSERT INTO public.proxy_history_inline_blobs (blob_key, project_id, history_id, part, ciphertext) VALUES ('{bk_a}', '{self.proj_a}', '{h_a}', 'request', decode('aabb', 'hex'))",
            ]
        )
        # Owner in B can insert B's blob, cannot see A's blob.
        seen_b = _psql_app_rw(
            [
                "SET LOCAL app.platform_role = 'standard'",
                f"SET LOCAL app.current_project_id = '{self.proj_b}'",
                "SET LOCAL app.project_role = 'project_owner'",
                f"INSERT INTO public.proxy_history_inline_blobs (blob_key, project_id, history_id, part, ciphertext) VALUES ('{bk_b}', '{self.proj_b}', '{h_b}', 'request', decode('ccdd', 'hex'))",
                "SELECT blob_key FROM public.proxy_history_inline_blobs",
            ]
        ).stdout.decode().strip().splitlines()
        self.assertEqual(seen_b, [bk_b])
        # Viewer in A cannot read raw ciphertext rows.
        seen_v = _psql_app_rw(
            [
                "SET LOCAL app.platform_role = 'standard'",
                f"SET LOCAL app.current_project_id = '{self.proj_a}'",
                "SET LOCAL app.project_role = 'viewer'",
                "SELECT blob_key FROM public.proxy_history_inline_blobs",
            ]
        ).stdout.decode().strip()
        self.assertEqual(seen_v, "")
        # Auditor cannot read raw ciphertext rows across projects.
        seen_aud = _psql_app_rw(
            [
                "SET LOCAL app.platform_role = 'auditor'",
                "SELECT blob_key FROM public.proxy_history_inline_blobs",
            ]
        ).stdout.decode().strip()
        self.assertEqual(seen_aud, "")
        # Cross-project composite FK rejected even for superuser.
        fk_fail = _psql_super(
            f"INSERT INTO public.proxy_history_inline_blobs (blob_key, project_id, history_id, part, ciphertext) "
            f"VALUES ('inline:{uuid.uuid4()}', '{self.proj_a}', '{h_b}', 'request', decode('ee', 'hex'));",
            check=False,
        )
        self.assertNotEqual(fk_fail.returncode, 0)
        # Tester cannot delete; project_owner in A can delete only A.
        _psql_app_rw(
            [
                "SET LOCAL app.platform_role = 'standard'",
                f"SET LOCAL app.current_project_id = '{self.proj_a}'",
                "SET LOCAL app.project_role = 'tester'",
                f"DELETE FROM public.proxy_history_inline_blobs WHERE blob_key = '{bk_a}'",
            ]
        )
        self.assertEqual(
            _psql_super(f"SELECT count(*) FROM public.proxy_history_inline_blobs WHERE blob_key = '{bk_a}';").stdout.decode().strip(),
            "1",
        )
        # Check size cap (> 66560 bytes rejected).
        cap_fail = _psql_super(
            f"INSERT INTO public.proxy_history_inline_blobs (blob_key, project_id, history_id, part, ciphertext) "
            f"VALUES ('inline:{uuid.uuid4()}', '{self.proj_a}', '{h_a}', 'response', pg_catalog.repeat('a', 66561)::pg_catalog.bytea);",
            check=False,
        )
        self.assertNotEqual(cap_fail.returncode, 0)


if __name__ == "__main__":
    unittest.main()
