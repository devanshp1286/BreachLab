"""Integration tests for Task 3 audit service, concurrency, tamper detection, rollback, and redaction.

Runs inside an isolated container against temporary DB `breachlab_task3_test` so the
primary `breachlab` database remains clean.
"""

from __future__ import annotations

import json
import os
import subprocess
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TEST_DB = "breachlab_task3_test"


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


def _run_in_backend(python_code: str, *, db: str = TEST_DB) -> subprocess.CompletedProcess[str]:
    return _run(
        [
            "docker",
            "compose",
            "exec",
            "-T",
            "-e",
            f"POSTGRES_DB={db}",
            "backend",
            "python",
            "-c",
            python_code,
        ]
    )


class Task3AuditServiceIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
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
        cls.proj_a = str(uuid.uuid4())
        cls.proj_b = str(uuid.uuid4())
        _psql_super(
            f"""
            INSERT INTO public.users (id, email, password_hash, platform_role, status)
            VALUES ('{cls.admin_id}', 'admin@t3.local', 'h', 'admin', 'active');

            INSERT INTO public.projects (id, slug, name, description, status, scope_hash, created_by) VALUES
                ('{cls.proj_a}', 't3-alpha', 'T3 Alpha', 'original-alpha', 'active', repeat('a', 64), '{cls.admin_id}'),
                ('{cls.proj_b}', 't3-bravo', 'T3 Bravo', 'original-bravo', 'active', repeat('b', 64), '{cls.admin_id}');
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

    def test_01_concurrent_appends_separate_connections_produce_unbroken_chain(self) -> None:
        code = f"""
import json, uuid
from concurrent.futures import ThreadPoolExecutor
from app.db.session import DatabaseConfig, build_engine
from app.db.rls import set_rls_context
from app.services.audit import AuditEventInput, append_audit_event, verify_audit_chain

cfg = DatabaseConfig.load_for_role('app_rw')
engine = build_engine(cfg, pool_size=12, max_overflow=4)
proj_a = uuid.UUID('{self.proj_a}')
proj_b = uuid.UUID('{self.proj_b}')
admin_id = uuid.UUID('{self.admin_id}')

def worker(idx: int):
    # Separate connection per thread; alternate project_a, project_b, and global.
    seqs = []
    targets = [proj_a, proj_b, None]
    for j in range(3):
        pid = targets[(idx + j) % 3]
        with engine.begin() as conn:
            set_rls_context(conn, user_id=admin_id, project_id=pid, platform_role='standard', project_role='project_owner' if pid else None)
            res = append_audit_event(
                conn,
                AuditEventInput(
                    actor_user_id=admin_id,
                    actor_role='project_owner' if pid else 'admin',
                    action='scope.tightened' if pid else 'auth.login',
                    target_resource_type='project' if pid else 'user',
                    target_resource_id=str(pid or admin_id),
                    project_id=pid,
                    outcome='success',
                    metadata={{'worker': idx, 'iter': j}},
                ),
            )
            seqs.append(res.seq_no)
    return seqs

with ThreadPoolExecutor(max_workers=12) as pool:
    results = list(pool.map(worker, range(12)))

all_seqs = sorted(s for chunk in results for s in chunk)
assert all_seqs == list(range(1, 37)), f'Expected 1..36, got {{all_seqs}}'

with engine.begin() as conn:
    v = verify_audit_chain(conn)
assert v.integrity_status == 'OK' and v.checked_count == 36 and v.head_seq_no == 36, v
print(json.dumps({{'status': v.integrity_status, 'count': v.checked_count, 'head': v.head_seq_no}}))
engine.dispose()
"""
        res = _run_in_backend(code)
        data = json.loads(res.stdout.strip().splitlines()[-1])
        self.assertEqual(data, {"status": "OK", "count": 36, "head": 36})

    def test_02_no_secrets_in_audit_metadata_and_rls_listing(self) -> None:
        secret_pw = "PlaintextDbPasswordNeverLog987!"
        secret_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMSJ9.abcdef123456"
        secret_aws = "AKIA1234567890ABCDEF"
        secret_totp = "JBSWY3DPEHPK3PXP"
        code = f"""
import json, uuid
from app.config import Settings
from app.db.session import DatabaseConfig, build_engine
from app.db.rls import set_rls_context
from app.services.audit import AuditEventInput, append_audit_event, list_audit_events

settings = Settings.load()
engine = build_engine(DatabaseConfig.load_for_role('app_rw'))
proj_a = uuid.UUID('{self.proj_a}')
proj_b = uuid.UUID('{self.proj_b}')
admin_id = uuid.UUID('{self.admin_id}')

with engine.begin() as conn:
    res = append_audit_event(
        conn,
        AuditEventInput(
            actor_user_id=admin_id,
            actor_role='admin',
            action='auth.secret_probe',
            target_resource_type='project',
            target_resource_id=str(proj_a),
            project_id=proj_a,
            outcome='success',
            reason_code='PROBE_OK',
            metadata={{
                'password': '{secret_pw}',
                'Authorization': 'Bearer ' + '{secret_jwt}',
                'note': 'aws=' + '{secret_aws}' + ' totp=' + 'otpauth://totp/x?secret={secret_totp}',
                'safe_field': 'keep-me',
            }},
        ),
        hmac_salt=settings.audit_hmac_key,
    )
    seq = res.seq_no

# Admin sees all projects + global.
with engine.begin() as conn:
    set_rls_context(conn, user_id=admin_id, platform_role='admin')
    admin_rows = list_audit_events(conn, limit=100)
assert any(r['project_id'] == str(proj_b) for r in admin_rows)
assert any(r['project_id'] is None for r in admin_rows)

# Project owner of A sees ONLY project_a rows.
with engine.begin() as conn:
    set_rls_context(conn, user_id=admin_id, project_id=proj_a, platform_role='standard', project_role='project_owner')
    owner_a_rows = list_audit_events(conn, limit=100)
assert owner_a_rows and all(r['project_id'] == str(proj_a) for r in owner_a_rows)

# Tester sees 0 rows.
with engine.begin() as conn:
    set_rls_context(conn, user_id=admin_id, project_id=proj_a, platform_role='standard', project_role='tester')
    assert list_audit_events(conn, limit=100) == []

# Unset sees 0 rows.
with engine.begin() as conn:
    assert list_audit_events(conn, limit=100) == []

print(json.dumps({{'seq': seq}}))
engine.dispose()
"""
        res = _run_in_backend(code)
        seq = json.loads(res.stdout.strip().splitlines()[-1])["seq"]
        raw_meta = _psql_super(f"SELECT metadata::text FROM public.audit_events WHERE seq_no = {seq};").stdout.strip()
        for forbidden in (secret_pw, secret_jwt, secret_aws, secret_totp):
            self.assertNotIn(forbidden, raw_meta)
        self.assertIn("keep-me", raw_meta)
        self.assertIn("[REDACTED:", raw_meta)

    def test_03_rollback_mutation_when_audit_write_fails(self) -> None:
        # Install a temporary failing trigger on public.audit_events to simulate a real DB audit write failure.
        _psql_super(
            """
            CREATE FUNCTION public._test_fail_audit_insert()
            RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                RAISE EXCEPTION 'simulated audit storage failure';
            END; $$;
            CREATE TRIGGER trg_test_fail_audit_insert
                BEFORE INSERT ON public.audit_events
                FOR EACH ROW
                WHEN (NEW.action = 'project.fail_audit_probe')
                EXECUTE FUNCTION public._test_fail_audit_insert();
            """
        )
        try:
            code = f"""
import uuid
from sqlalchemy import text
from app.db.session import DatabaseConfig, build_engine
from app.db.rls import set_rls_context
from app.services.audit import AuditEventInput, AuditWriteError, append_audit_event

engine = build_engine(DatabaseConfig.load_for_role('app_rw'))
proj_a = uuid.UUID('{self.proj_a}')
admin_id = uuid.UUID('{self.admin_id}')

caught = False
try:
    with engine.begin() as conn:
        set_rls_context(conn, user_id=admin_id, project_id=proj_a, platform_role='admin')
        conn.execute(
            text("UPDATE public.projects SET description = 'mutated-should-rollback' WHERE id = :pid"),
            {{'pid': str(proj_a)}},
        )
        append_audit_event(
            conn,
            AuditEventInput(
                actor_user_id=admin_id,
                actor_role='admin',
                action='project.fail_audit_probe',
                target_resource_type='project',
                target_resource_id=str(proj_a),
                project_id=proj_a,
                outcome='success',
            ),
        )
except AuditWriteError:
    caught = True
assert caught, 'Expected AuditWriteError to be raised'
print('ROLLBACK_TRIGGERED')
engine.dispose()
"""
            res = _run_in_backend(code)
            self.assertIn("ROLLBACK_TRIGGERED", res.stdout)
            desc = _psql_super(f"SELECT description FROM public.projects WHERE id = '{self.proj_a}';").stdout.strip()
            self.assertEqual(desc, "original-alpha")
            cnt = _psql_super("SELECT count(*) FROM public.audit_events WHERE action = 'project.fail_audit_probe';").stdout.strip()
            self.assertEqual(cnt, "0")
        finally:
            _psql_super(
                """
                DROP TRIGGER IF EXISTS trg_test_fail_audit_insert ON public.audit_events;
                DROP FUNCTION IF EXISTS public._test_fail_audit_insert();
                """,
                check=False,
            )

    def test_04_detect_edited_deleted_and_truncated_tail_events_and_external_checkpoint(self) -> None:
        # Step 1: Create an external HMAC-signed checkpoint at current head.
        cp_code = """
import json
from app.config import Settings
from app.db.session import DatabaseConfig, build_engine
from app.db.rls import set_rls_context
from app.services.audit import create_signed_checkpoint

settings = Settings.load()
engine = build_engine(DatabaseConfig.load_for_role('app_rw'))
with engine.begin() as conn:
    cp = create_signed_checkpoint(conn, hmac_key=settings.audit_hmac_key)
print(json.dumps(cp.to_dict()))
engine.dispose()
"""
        cp_json = _run_in_backend(cp_code).stdout.strip().splitlines()[-1]
        cp = json.loads(cp_json)
        head_seq = cp["seq_no"]
        self.assertGreaterEqual(head_seq, 37)

        # Pick a middle row belonging to project_b to test cross-RLS tamper detection.
        mid_row = _psql_super(
            f"SELECT seq_no, action FROM public.audit_events WHERE project_id = '{self.proj_b}' AND seq_no < {head_seq} ORDER BY seq_no LIMIT 1;"
        ).stdout.strip()
        mid_seq_str, orig_action = mid_row.split("|")
        mid_seq = int(mid_seq_str)

        # (a) Detect EDITED audit event.
        _psql_super(
            f"""
            ALTER TABLE public.audit_events DISABLE TRIGGER trg_audit_events_no_update_delete;
            UPDATE public.audit_events SET action = 'edited.tamper' WHERE seq_no = {mid_seq};
            ALTER TABLE public.audit_events ENABLE TRIGGER trg_audit_events_no_update_delete;
            """
        )
        try:
            edit_res = _run_in_backend(
                f"""
import json, uuid
from app.db.session import DatabaseConfig, build_engine
from app.db.rls import set_rls_context
from app.services.audit import verify_audit_chain

engine = build_engine(DatabaseConfig.load_for_role('app_rw'))
with engine.begin() as conn:
    set_rls_context(conn, project_id=uuid.UUID('{self.proj_a}'), platform_role='standard', project_role='project_owner')
    v = verify_audit_chain(conn)
print(json.dumps({{'status': v.integrity_status, 'seq': v.first_invalid_seq_no, 'reason': v.failure_reason}}))
engine.dispose()
"""
            )
            edit_data = json.loads(edit_res.stdout.strip().splitlines()[-1])
            self.assertEqual(edit_data, {"status": "FAILED", "seq": mid_seq, "reason": "EVENT_HASH_MISMATCH"})
        finally:
            _psql_super(
                f"""
                ALTER TABLE public.audit_events DISABLE TRIGGER trg_audit_events_no_update_delete;
                UPDATE public.audit_events SET action = '{orig_action}' WHERE seq_no = {mid_seq};
                ALTER TABLE public.audit_events ENABLE TRIGGER trg_audit_events_no_update_delete;
                """
            )

        # (b) Detect DELETED middle audit event (save row JSON, delete, verify, restore).
        saved_row = _psql_super(
            f"SELECT row_to_json(t) FROM (SELECT * FROM public.audit_events WHERE seq_no = {mid_seq}) t;"
        ).stdout.strip()
        _psql_super(
            f"""
            ALTER TABLE public.audit_events DISABLE TRIGGER trg_audit_events_no_update_delete;
            DELETE FROM public.audit_events WHERE seq_no = {mid_seq};
            ALTER TABLE public.audit_events ENABLE TRIGGER trg_audit_events_no_update_delete;
            """
        )
        try:
            del_res = _run_in_backend(
                """
import json
from app.db.session import DatabaseConfig, build_engine
from app.services.audit import verify_audit_chain

engine = build_engine(DatabaseConfig.load_for_role('app_rw'))
with engine.begin() as conn:
    v = verify_audit_chain(conn)
print(json.dumps({'status': v.integrity_status, 'seq': v.first_invalid_seq_no, 'reason': v.failure_reason}))
engine.dispose()
"""
            )
            del_data = json.loads(del_res.stdout.strip().splitlines()[-1])
            self.assertEqual(del_data, {"status": "FAILED", "seq": mid_seq, "reason": "SEQ_NO_GAP_OR_DUPLICATE"})
        finally:
            escaped = saved_row.replace("'", "''")
            _psql_super(
                f"INSERT INTO public.audit_events SELECT * FROM json_populate_record(NULL::public.audit_events, '{escaped}'::json);"
            )

        # (c1) Detect TRUNCATED TAIL when audit_chain_head is NOT rewound.
        _psql_super(
            f"""
            ALTER TABLE public.audit_events DISABLE TRIGGER trg_audit_events_no_update_delete;
            DELETE FROM public.audit_events WHERE seq_no = {head_seq};
            ALTER TABLE public.audit_events ENABLE TRIGGER trg_audit_events_no_update_delete;
            """
        )
        tail_res = _run_in_backend(
            """
import json
from app.db.session import DatabaseConfig, build_engine
from app.services.audit import verify_audit_chain

engine = build_engine(DatabaseConfig.load_for_role('app_rw'))
with engine.begin() as conn:
    v = verify_audit_chain(conn)
print(json.dumps({'status': v.integrity_status, 'seq': v.first_invalid_seq_no, 'reason': v.failure_reason}))
engine.dispose()
"""
        )
        tail_data = json.loads(tail_res.stdout.strip().splitlines()[-1])
        self.assertEqual(tail_data, {"status": "FAILED", "seq": head_seq, "reason": "CHAIN_HEAD_MISMATCH"})

        # (c2) Rewind audit_chain_head too (simulating full DBA/snapshot rollback):
        # internal verify_audit_chain() alone CANNOT detect this, MUST return OK;
        # external HMAC-signed checkpoint CATCHES IT as EXTERNAL_CHECKPOINT_TAIL_TRUNCATED!
        prev_seq = head_seq - 1
        prev_hash = _psql_super(f"SELECT event_hash FROM public.audit_events WHERE seq_no = {prev_seq};").stdout.strip()
        _psql_super(
            f"UPDATE public.audit_chain_head SET last_seq_no = {prev_seq}, last_event_hash = '{prev_hash}' WHERE id = 1;"
        )
        rewind_res = _run_in_backend(
            f"""
import json
from app.config import Settings
from app.db.session import DatabaseConfig, build_engine
from app.services.audit import verify_audit_chain, verify_against_external_checkpoint

settings = Settings.load()
engine = build_engine(DatabaseConfig.load_for_role('app_rw'))
cp = json.loads({cp_json!r})
with engine.begin() as conn:
    internal_v = verify_audit_chain(conn)
    ext_v = verify_against_external_checkpoint(conn, cp, hmac_key=settings.audit_hmac_key)
    tampered_cp = dict(cp, hmac_sig='0' * 64)
    bad_sig_v = verify_against_external_checkpoint(conn, tampered_cp, hmac_key=settings.audit_hmac_key)
print(json.dumps({{
    'internal_status': internal_v.integrity_status,
    'external_status': ext_v.integrity_status,
    'external_seq': ext_v.first_invalid_seq_no,
    'external_reason': ext_v.failure_reason,
    'bad_sig_reason': bad_sig_v.failure_reason,
}}))
engine.dispose()
"""
        )
        rw = json.loads(rewind_res.stdout.strip().splitlines()[-1])
        self.assertEqual(rw["internal_status"], "OK")  # Limitation proven!
        self.assertEqual(rw["external_status"], "FAILED")
        self.assertEqual(rw["external_seq"], head_seq)
        self.assertEqual(rw["external_reason"], "EXTERNAL_CHECKPOINT_TAIL_TRUNCATED")
        self.assertEqual(rw["bad_sig_reason"], "EXTERNAL_CHECKPOINT_SIGNATURE_INVALID")


if __name__ == "__main__":
    unittest.main()
