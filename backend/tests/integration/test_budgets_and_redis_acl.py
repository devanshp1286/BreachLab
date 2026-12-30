"""Integration tests for Phase 2 Task 3: breachlab_proxy Redis ACL, Lua budgets/leases & Budget API."""

from __future__ import annotations

import json
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TEST_DB = "breachlab_p2t3_test"


def _run(cmd: list[str], *, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, cwd=str(ROOT), input=input_text, capture_output=True, text=True, check=False)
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


def _run_in_backend(code: str, *, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    cmd = ["docker", "compose", "exec", "-T", "-e", f"POSTGRES_DB={TEST_DB}"]
    if extra_env:
        for k, v in extra_env.items():
            cmd.extend(["-e", f"{k}={v}"])
    cmd.extend(["backend", "python", "-c", code])
    return _run(cmd)


def _proxy_pw() -> str:
    return (ROOT / "secrets" / "redis_proxy_password").read_text(encoding="utf-8").strip()


def _harness(body: str) -> str:
    return f"""
import asyncio, json, os, threading, time, urllib.error, urllib.request, uuid
import redis, uvicorn, websockets
from datetime import datetime, timedelta, timezone
from sqlalchemy import text
from app.config import Settings
from app.crypto import hash_token
from app.db.rls import set_rls_context
from app.db.session import DatabaseConfig, build_engine
from app.main import create_app
from app.services.audit_aggregator import AuditNoiseAggregator
from app.services.budgets import (
    ACQUIRE_LEASE_LUA,
    BCFG_GLOBAL_KEY,
    BudgetLimits,
    GLOBAL_KS_KEY,
    RESERVE_BUDGET_LUA,
    RedisBudgetClient,
    _encode_csv_cfg,
    _project_cfg_redis_key,
    _project_ks_redis_key,
    _target_tag,
    hydrate_global_and_projects_to_redis,
)
from app.services.sessions import create_session, utc_now
from egress_guard.errors import BudgetExceededError, KillSwitchActiveError, StateUnavailableError

settings = Settings.load()
engine = build_engine(DatabaseConfig(settings.postgres_host, settings.postgres_port, '{TEST_DB}', settings.postgres_user, settings.postgres_password))
r_app = redis.Redis(host=settings.redis_host, port=settings.redis_port, username=settings.redis_username, password=settings.redis_password, decode_responses=True, socket_timeout=3.0)
r_proxy = redis.Redis(host=settings.redis_host, port=settings.redis_port, username='breachlab_proxy', password=os.environ['TEST_PROXY_REDIS_PW'], decode_responses=True, socket_timeout=3.0)
origin = settings.allowed_origins[0]

def cleanup_redis_prefix(*prefixes):
    for pfx in prefixes:
        for k in list(r_app.scan_iter(pfx)):
            r_app.delete(k)

def start_srv(app, port):
    cfg = uvicorn.Config(app, host='127.0.0.1', port=port, log_level='warning')
    srv = uvicorn.Server(cfg)
    th = threading.Thread(target=srv.run, daemon=True)
    th.start()
    for _ in range(50):
        if srv.started: return srv, th
        time.sleep(0.05)
    raise RuntimeError('server failed to start')

def stop_srv(srv, th):
    srv.should_exit = True
    th.join(timeout=5.0)

def req(port, method, path, *, headers=None, payload=None):
    hdrs = dict(headers or {{}})
    data = None
    if payload is not None:
        data = json.dumps(payload).encode('utf-8')
        hdrs['Content-Type'] = 'application/json'
    r = urllib.request.Request(f'http://127.0.0.1:{{port}}{{path}}', data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode('utf-8'))
    except urllib.error.HTTPError as e:
        raw = e.read().decode('utf-8')
        return e.code, (json.loads(raw) if raw else {{}})

def create_enrolled_user(email, platform_role='standard', *, step_up_age_s=0):
    pw = 'Str0ng-P@ssw0rd-' + uuid.uuid4().hex[:8]
    with engine.begin() as conn:
        set_rls_context(conn, platform_role='admin')
        uid = uuid.uuid4()
        from app.crypto.passwords import hash_password
        conn.execute(
            text("INSERT INTO public.users (id, email, password_hash, platform_role, status) VALUES (:id, :e, :h, :r, 'active')"),
            {{'id': str(uid), 'e': email, 'h': hash_password(pw), 'r': platform_role}},
        )
        now = utc_now()
        step_at = now - timedelta(seconds=step_up_age_s)
        issued = create_session(
            conn,
            r_app,
            user_id=uid,
            platform_role=platform_role,
            salt=settings.session_hash_salt,
            state='active',
            ip_address='127.0.0.1',
            user_agent='test',
            mfa_verified_at=now,
            step_up_at=step_at if step_up_age_s is not None else None,
        )
    hdrs = {{
        'Cookie': f'__Host-bl_session={{issued.session_token}}',
        'X-CSRF-Token': issued.csrf_token,
        'Origin': origin,
    }}
    return uid, hdrs

prev_gks = r_app.get('global:kill_switch')
prev_bcfg = r_app.get('bcfg:global')
try:
{body}
finally:
    if prev_gks is None:
        r_app.delete('global:kill_switch')
    else:
        r_app.set('global:kill_switch', prev_gks)
    if prev_bcfg is None:
        r_app.delete('bcfg:global')
    else:
        r_app.set('bcfg:global', prev_bcfg)
    r_proxy.close()
    r_app.close()
    engine.dispose()
"""


class BudgetsAndRedisAclTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _psql_super(
            f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{TEST_DB}' AND pid <> pg_backend_pid();"
            f" DROP DATABASE IF EXISTS {TEST_DB};"
            f" CREATE DATABASE {TEST_DB};",
            db="postgres",
        )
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

    def test_01_proxy_redis_acl_blocks_kill_switch_sessions_publish_and_admin(self) -> None:
        body = """
    pid = str(uuid.uuid4())
    cleanup_redis_prefix(f'proj:{pid}:*', f'bcfg:proj:{pid}', 'budget:acltest:*', 'conc:acltest:*')
    r_app.set('global:kill_switch', '0')
    r_app.set(f'proj:{pid}:kill_switch', '0')
    r_app.set(f'proj:{pid}:scope_hash', 'a' * 64)
    r_app.set('bcfg:global', '200,6000,500000,53687091200,200,50')
    r_app.set(f'bcfg:proj:{pid}', '50,1500,100000,10737418240,50,20')
    r_app.set('sess:deadbeef', '{"user_id":"secret"}')
    r_app.set('auth:ip:127.0.0.1', '3')

    # Allowed reads + PING + wrong password rejected.
    assert r_proxy.ping() is True
    assert r_proxy.get('global:kill_switch') == '0'
    assert r_proxy.get(f'proj:{pid}:kill_switch') == '0'
    assert r_proxy.get(f'proj:{pid}:scope_hash') == 'a' * 64
    assert r_proxy.get('bcfg:global') == '200,6000,500000,53687091200,200,50'

    bad_proxy = redis.Redis(host=settings.redis_host, port=settings.redis_port, username='breachlab_proxy', password='wrong-password-attempt-000000000000', decode_responses=True)
    try:
        try:
            bad_proxy.ping()
            raise AssertionError('Expected AuthenticationError for wrong proxy password')
        except redis.AuthenticationError:
            pass
    finally:
        bad_proxy.close()

    # Allowed Lua reserve & lease under breachlab_proxy.
    bc = RedisBudgetClient(r_proxy)
    res = bc.reserve_http(project_id=pid, user_id='u-acl', host='acl.example', port=443, byte_count=64)
    assert res.allowed is True
    lease = bc.acquire_lease(project_id=pid, user_id='u-acl', target_hp=('acl.example', 443), kind='http')
    assert bc.renew_lease(lease) is True
    bc.release_lease(lease)

    # Denied direct & Lua operations (must raise NoPermissionError / NOPERM).
    denied_ops = [
        ('set_global_ks', lambda: r_proxy.set('global:kill_switch', '0')),
        ('del_global_ks', lambda: r_proxy.delete('global:kill_switch')),
        ('set_proj_ks', lambda: r_proxy.set(f'proj:{pid}:kill_switch', '1')),
        ('incr_global_ks', lambda: r_proxy.incrby('global:kill_switch', 1)),
        ('lua_set_global_ks', lambda: r_proxy.eval("return redis.call('SET', KEYS[1], '0')", 1, 'global:kill_switch')),
        ('lua0_set_global_ks', lambda: r_proxy.eval("return redis.call('SET', 'global:kill_switch', '0')", 0)),
        ('lua0_set_proj_ks', lambda: r_proxy.eval(f"return redis.call('SET', 'proj:{pid}:kill_switch', '1')", 0)),
        ('set_bcfg_global', lambda: r_proxy.set('bcfg:global', '9999,9999,9999,9999,9999,9999')),
        ('del_bcfg_global', lambda: r_proxy.delete('bcfg:global')),
        ('set_bcfg_proj', lambda: r_proxy.set(f'bcfg:proj:{pid}', '9999,9999,9999,9999,9999,9999')),
        ('set_scope_hash', lambda: r_proxy.set(f'proj:{pid}:scope_hash', 'f' * 64)),
        ('del_scope_hash', lambda: r_proxy.delete(f'proj:{pid}:scope_hash')),
        ('lua_set_bcfg_global', lambda: r_proxy.eval("return redis.call('SET', KEYS[1], '1,1,1,1,1,1')", 1, 'bcfg:global')),
        ('lua0_set_bcfg_global', lambda: r_proxy.eval("return redis.call('SET', 'bcfg:global', '1,1,1,1,1,1')", 0)),
        ('get_session', lambda: r_proxy.get('sess:deadbeef')),
        ('mget_session', lambda: r_proxy.mget('sess:deadbeef', 'global:kill_switch')),
        ('lua_get_session', lambda: r_proxy.eval("return redis.call('GET', KEYS[1])", 1, 'sess:deadbeef')),
        ('lua0_get_session', lambda: r_proxy.eval("return redis.call('GET', 'sess:deadbeef')", 0)),
        ('get_auth_rl', lambda: r_proxy.get('auth:ip:127.0.0.1')),
        ('set_other_key', lambda: r_proxy.set('other:evil', '1')),
        ('keys_star', lambda: r_proxy.execute_command('KEYS', '*')),
        ('scan_0', lambda: r_proxy.execute_command('SCAN', '0')),
        ('pub_ks', lambda: r_proxy.publish('kill_switch:events', '{}')),
        ('pub_ws', lambda: r_proxy.publish('ws:revocations', '{}')),
        ('pub_scope', lambda: r_proxy.publish('scope:events', '{}')),
        ('lua_pub_ks', lambda: r_proxy.eval("return redis.call('PUBLISH', 'kill_switch:events', '{}')", 0)),
        ('flushall', lambda: r_proxy.execute_command('FLUSHALL')),
        ('config_get', lambda: r_proxy.execute_command('CONFIG', 'GET', '*')),
        ('acl_list', lambda: r_proxy.execute_command('ACL', 'LIST')),
        ('script_load', lambda: r_proxy.execute_command('SCRIPT', 'LOAD', 'return 1')),
        ('module_list', lambda: r_proxy.execute_command('MODULE', 'LIST')),
        ('client_list', lambda: r_proxy.execute_command('CLIENT', 'LIST')),
    ]
    for label, fn in denied_ops:
        try:
            fn()
            raise AssertionError(f'breachlab_proxy unexpectedly permitted: {label}')
        except redis.ResponseError as exc:
            msg = str(exc)
            assert isinstance(exc, redis.exceptions.NoPermissionError) or 'NOPERM' in msg or 'ACL failure' in msg, f'{label} returned unexpected error: {exc}'

    # Scoped SUBSCRIBE allowed on kill_switch:events; DENIED on ws:revocations & PSUBSCRIBE.
    ps_ok = r_proxy.pubsub()
    try:
        ps_ok.subscribe('kill_switch:events')
        msg = ps_ok.get_message(timeout=1.0)
        assert msg is not None and msg['type'] == 'subscribe', msg
    finally:
        ps_ok.close()

    for ch_cmd in (('SUBSCRIBE', 'ws:revocations'), ('PSUBSCRIBE', '*')):
        try:
            r_proxy.execute_command(*ch_cmd)
            raise AssertionError(f'breachlab_proxy unexpectedly permitted: {ch_cmd}')
        except redis.ResponseError as exc:
            assert isinstance(exc, redis.exceptions.NoPermissionError) or 'NOPERM' in str(exc), f'{ch_cmd} returned unexpected error: {exc}'

    r_app.delete('sess:deadbeef', 'auth:ip:127.0.0.1', f'proj:{pid}:kill_switch', f'proj:{pid}:scope_hash', f'bcfg:proj:{pid}')
    cleanup_redis_prefix(f'budget:p:{pid}:*', f'conc:http:proj:{pid}', f'budget:u:u-acl:*')
    print('PASS')
"""
        self.assertIn("PASS", _run_in_backend(_harness(body), extra_env={"TEST_PROXY_REDIS_PW": _proxy_pw()}).stdout)

    def test_02_parallel_bursts_and_no_cross_level_debit_on_rejection(self) -> None:
        body = """
    pid = str(uuid.uuid4())
    uid = f'u-{uuid.uuid4().hex[:8]}'
    host = f'burst-{uuid.uuid4().hex[:6]}.example'
    ttag = _target_tag(host, 443)
    cleanup_redis_prefix(f'budget:p:{pid}:*', f'budget:u:{uid}:*', f'budget:t:{ttag}:*', f'conc:*')

    r_app.set('global:kill_switch', '0')
    r_app.set(f'proj:{pid}:kill_switch', '0')
    r_app.set('bcfg:global', '200,6000,500000,1000000,20,10')
    r_app.set(f'bcfg:proj:{pid}', '5,100,1000,900,4,3')

    # Wait until start of fresh second so burst fits cleanly inside 1 s window.
    def align_sec():
        while (r_app.time()[1] / 1_000_000.0) > 0.15:
            time.sleep(0.02)

    bc = RedisBudgetClient(r_proxy, user_rps=20, user_rpm=600, target_rps=10, target_rpm=600, target_max_http_conn=3, target_max_ws_conn=2)

    # 1. Parallel burst of 30 threads against project_rps=5 -> strictly 5 allowed, 25 denied.
    align_sec()
    bar = threading.Barrier(30)
    outcomes = []
    lock = threading.Lock()
    def fire_proj(i):
        bar.wait(timeout=5.0)
        res = bc.reserve_http(project_id=pid, user_id=f'bu-{i}', host=f'h-{i}.example', port=443, byte_count=10)
        with lock: outcomes.append(res)
    ths = [threading.Thread(target=fire_proj, args=(i,)) for i in range(30)]
    for t in ths: t.start()
    for t in ths: t.join(timeout=10.0)
    allowed = [o for o in outcomes if o.allowed]
    denied = [o for o in outcomes if not o.allowed]
    assert len(allowed) == 5, f'Expected 5 allowed, got {len(allowed)}'
    assert len(denied) == 25 and all(d.scope == 'project_rps' and d.retry_after_seconds >= 1 for d in denied), denied

    # 2. Rejected request at target_rps MUST NOT debit global, project, or user counters!
    time.sleep(1.1)
    align_sec()
    bc_t = RedisBudgetClient(r_proxy, user_rps=20, user_rpm=600, target_rps=2, target_rpm=600)
    r_app.set(f'bcfg:proj:{pid}', '50,1500,100000,1000000,50,20')
    sec = r_app.time()[0]
    min_b = sec // 60
    day_b = sec // 86400
    g_rpd_before = int(r_app.get(f'budget:g:rpd:{day_b}') or 0)
    g_bytes_before = int(r_app.get(f'budget:g:bytes:{day_b}') or 0)
    p_rpm_before = int(r_app.get(f'budget:p:{pid}:rpm:{min_b}') or 0)
    u_rpm_before = int(r_app.get(f'budget:u:{uid}:rpm:{min_b}') or 0)

    for _ in range(2):
        assert bc_t.reserve_http(project_id=pid, user_id=uid, host=host, port=443, byte_count=50).allowed is True
    for _ in range(8):
        rej = bc_t.reserve_http(project_id=pid, user_id=uid, host=host, port=443, byte_count=50)
        assert rej.allowed is False and rej.scope == 'target_rps'

    assert int(r_app.get(f'budget:g:rpd:{day_b}') or 0) == g_rpd_before + 2
    assert int(r_app.get(f'budget:g:bytes:{day_b}') or 0) == g_bytes_before + 100
    assert int(r_app.get(f'budget:p:{pid}:rpm:{min_b}') or 0) == p_rpm_before + 2
    assert int(r_app.get(f'budget:u:{uid}:rpm:{min_b}') or 0) == u_rpm_before + 2

    # 3. Byte-limit rejection MUST NOT debit rps/rpm/rpd at any level.
    r_app.delete(f'budget:p:{pid}:bytes:{day_b}')
    p_rpd_before = int(r_app.get(f'budget:p:{pid}:rpd:{day_b}') or 0)
    r_app.set(f'bcfg:proj:{pid}', '50,1500,100000,900,50,20')
    align_sec()
    bar2 = threading.Barrier(12)
    b_res = []
    def fire_bytes(i):
        bar2.wait(timeout=5.0)
        r = bc_t.reserve_http(project_id=pid, user_id=f'byu-{i}', host=f'byh-{i}.example', port=443, byte_count=300)
        with lock: b_res.append(r)
    ths = [threading.Thread(target=fire_bytes, args=(i,)) for i in range(12)]
    for t in ths: t.start()
    for t in ths: t.join(timeout=10.0)
    b_ok = [x for x in b_res if x.allowed]
    b_no = [x for x in b_res if not x.allowed]
    assert len(b_ok) == 3 and len(b_no) == 9 and all(x.scope == 'project_bytes_day' for x in b_no), (len(b_ok), b_no)
    assert int(r_app.get(f'budget:p:{pid}:rpd:{day_b}') or 0) == p_rpd_before + 3

    # 4. Parallel WS frame burst (ws_conn_rps=5, ws_project_rps=8).
    r_app.set(f'bcfg:proj:{pid}', '50,1500,100000,1000000,50,20')
    bc_ws = RedisBudgetClient(r_proxy, ws_conn_frame_rps=5, ws_project_frame_rps=8)
    align_sec()
    bar3 = threading.Barrier(15)
    ws_out = []
    def fire_ws(i):
        bar3.wait(timeout=5.0)
        r = bc_ws.reserve_ws_frame(project_id=pid, user_id=uid, host=host, port=443, conn_id='c1', byte_count=10)
        with lock: ws_out.append(r)
    ths = [threading.Thread(target=fire_ws, args=(i,)) for i in range(15)]
    for t in ths: t.start()
    for t in ths: t.join(timeout=10.0)
    assert sum(1 for x in ws_out if x.allowed) == 5
    assert all(x.scope == 'ws_conn_rps' for x in ws_out if not x.allowed)

    # 5. Parallel concurrency burst (target_max_http_conn=3): rejected requests leave zero leaked leases in global/proj ZSETs.
    cleanup_redis_prefix('conc:*')
    bar4 = threading.Barrier(12)
    leases = []
    c_errs = []
    def acq():
        bar4.wait(timeout=5.0)
        try:
            l = bc.acquire_lease(project_id=pid, user_id=uid, target_hp=(host, 443), kind='http')
            with lock: leases.append(l)
        except BudgetExceededError as exc:
            with lock: c_errs.append(exc.scope)
    ths = [threading.Thread(target=acq) for _ in range(12)]
    for t in ths: t.start()
    for t in ths: t.join(timeout=10.0)
    assert len(leases) == 3 and len(c_errs) == 9 and all(s == 'target_http_conn' for s in c_errs), (len(leases), c_errs)
    assert r_app.zcard('conc:http:global') == 3
    assert r_app.zcard(f'conc:http:proj:{pid}') == 3
    for l in leases:
        bc.release_lease(l)
    assert r_app.zcard('conc:http:global') == 0

    cleanup_redis_prefix(f'budget:p:{pid}:*', f'budget:u:{uid}:*', f'budget:u:bu-*', f'budget:u:byu-*', f'budget:t:*', f'budget:wsc:*', f'budget:wsp:{pid}:*', f'proj:{pid}:kill_switch', f'bcfg:proj:{pid}', 'conc:*')
    print('PASS')
"""
        self.assertIn("PASS", _run_in_backend(_harness(body), extra_env={"TEST_PROXY_REDIS_PW": _proxy_pw()}).stdout)

    def test_03_lease_crash_release_long_stream_keepalive_and_window_boundaries(self) -> None:
        body = """
    pid = str(uuid.uuid4())
    uid = f'u-{uuid.uuid4().hex[:8]}'
    host = f'win-{uuid.uuid4().hex[:6]}.example'
    cleanup_redis_prefix(f'budget:p:{pid}:*', f'budget:u:{uid}:*', 'conc:*')
    r_app.set('global:kill_switch', '0')
    r_app.set(f'proj:{pid}:kill_switch', '0')
    r_app.set('bcfg:global', '200,6000,500000,1000000,10,10')
    r_app.set(f'bcfg:proj:{pid}', '3,100,1000,1000000,10,10')

    bc = RedisBudgetClient(r_proxy, target_max_http_conn=1, target_max_ws_conn=1, lease_ttl_ms=1000)

    # 1. Crash-release: acquire lease (1 s TTL), abandon without release/renew -> freed automatically after TTL.
    dead_lease = bc.acquire_lease(project_id=pid, user_id=uid, target_hp=(host, 443), kind='http', ttl_ms=1000)
    time.sleep(0.3)
    try:
        bc.acquire_lease(project_id=pid, user_id=uid, target_hp=(host, 443), kind='http', ttl_ms=1000)
        raise AssertionError('Expected busy slot before crash TTL expiry')
    except BudgetExceededError as exc:
        assert exc.scope == 'target_http_conn'
    time.sleep(0.95)
    # Expired lease must NOT be resurrectable by renew_lease.
    assert bc.renew_lease(dead_lease, ttl_ms=1000) is False
    # New acquire reaps crashed lease and succeeds!
    reaped_ok = bc.acquire_lease(project_id=pid, user_id=uid, target_hp=(host, 443), kind='http', ttl_ms=1000)
    bc.release_lease(reaped_ok)

    # 2. Keep-alive for long stream / WebSocket: heartbeat keeps slot held well past 2x TTL!
    ws_lease = bc.acquire_lease(project_id=pid, user_id=uid, target_hp=(host, 443), kind='ws', ttl_ms=1000)
    with bc.lease_heartbeat(ws_lease, ttl_ms=1000, interval_s=0.25) as lost_ev:
        time.sleep(2.2)
        assert not lost_ev.is_set(), 'Heartbeat lost live lease unexpectedly'
        try:
            bc.acquire_lease(project_id=pid, user_id=uid, target_hp=(host, 443), kind='ws', ttl_ms=1000)
            raise AssertionError('Expected live WS lease to stay held past 2x TTL')
        except BudgetExceededError as exc:
            assert exc.scope == 'target_ws_conn'
    bc.release_lease(ws_lease)
    # Immediately free after explicit release.
    ws_after = bc.acquire_lease(project_id=pid, user_id=uid, target_hp=(host, 443), kind='ws', ttl_ms=1000)
    bc.release_lease(ws_after)

    # 3. 1-second window boundary rollover (real Redis TIME clock).
    while (r_app.time()[1] / 1_000_000.0) > 0.15:
        time.sleep(0.02)
    for _ in range(3):
        assert bc.reserve_http(project_id=pid, user_id=uid, host=host, port=443, byte_count=1).allowed is True
    blk = bc.reserve_http(project_id=pid, user_id=uid, host=host, port=443, byte_count=1)
    assert blk.allowed is False and blk.scope == 'project_rps' and blk.retry_after_seconds == 1
    t_now = r_app.time()[0]
    while r_app.time()[0] == t_now:
        time.sleep(0.02)
    assert bc.reserve_http(project_id=pid, user_id=uid, host=host, port=443, byte_count=1).allowed is True

    # 4. 60-second minute & 86400-second UTC day window boundaries (previous bucket full must NOT block current).
    now_s = r_app.time()[0]
    min_b = now_s // 60
    day_b = now_s // 86400
    r_app.set(f'budget:p:{pid}:rpm:{min_b - 1}', '999999', ex=120)
    r_app.set(f'budget:p:{pid}:rpd:{day_b - 1}', '999999', ex=120)
    r_app.set(f'bcfg:proj:{pid}', '10,2,100,1000000,10,10')
    # Delete current minute/day counters from step 3 to test clean rollover isolation.
    r_app.delete(f'budget:p:{pid}:rpm:{min_b}', f'budget:p:{pid}:rpd:{day_b}', f'budget:p:{pid}:rps:{now_s}')
    assert bc.reserve_http(project_id=pid, user_id=uid, host=host, port=443, byte_count=1).allowed is True
    assert bc.reserve_http(project_id=pid, user_id=uid, host=host, port=443, byte_count=1).allowed is True
    blk_min = bc.reserve_http(project_id=pid, user_id=uid, host=host, port=443, byte_count=1)
    assert blk_min.allowed is False and blk_min.scope == 'project_rpm' and 1 <= blk_min.retry_after_seconds <= 60

    r_app.set(f'bcfg:proj:{pid}', '10,100,2,1000000,10,10')
    r_app.delete(f'budget:p:{pid}:rpd:{day_b}', f'budget:p:{pid}:rps:{r_app.time()[0]}')
    assert bc.reserve_http(project_id=pid, user_id=uid, host=host, port=443, byte_count=1).allowed is True
    assert bc.reserve_http(project_id=pid, user_id=uid, host=host, port=443, byte_count=1).allowed is True
    blk_day = bc.reserve_http(project_id=pid, user_id=uid, host=host, port=443, byte_count=1)
    assert blk_day.allowed is False and blk_day.scope == 'project_rpd' and 1 <= blk_day.retry_after_seconds <= 86400

    cleanup_redis_prefix(f'budget:p:{pid}:*', f'budget:u:{uid}:*', f'budget:t:*', f'proj:{pid}:kill_switch', f'bcfg:proj:{pid}', 'conc:*')
    print('PASS')
"""
        self.assertIn("PASS", _run_in_backend(_harness(body), extra_env={"TEST_PROXY_REDIS_PW": _proxy_pw()}).stdout)

    def test_04_budget_api_admin_step_up_only_audit_rollback_aggregation_and_ws_events(self) -> None:
        body = f"""
    test_settings = Settings(
        env='test',
        role='api',
        allowed_origins=settings.allowed_origins,
        dev_allow_insecure_localhost=False,
        postgres_host=settings.postgres_host,
        postgres_port=settings.postgres_port,
        postgres_db='{TEST_DB}',
        postgres_user=settings.postgres_user,
        postgres_password=settings.postgres_password,
        redis_host=settings.redis_host,
        redis_port=settings.redis_port,
        redis_username=settings.redis_username,
        redis_password=settings.redis_password,
        kek=settings.kek,
        audit_hmac_key=settings.audit_hmac_key,
        session_hash_salt=settings.session_hash_salt,
        platform_self_hosts=settings.platform_self_hosts,
        platform_reserved_cidrs=settings.platform_reserved_cidrs,
    )

    adm_id, h_adm = create_enrolled_user('bud-adm@test.local', 'admin', step_up_age_s=0)
    adm_stale_id, h_adm_stale = create_enrolled_user('bud-adm-stale@test.local', 'admin', step_up_age_s=900)
    aud_id, h_aud = create_enrolled_user('bud-aud@test.local', 'auditor', step_up_age_s=0)
    own_id, h_own = create_enrolled_user('bud-own@test.local', 'standard', step_up_age_s=0)
    tst_id, h_tst = create_enrolled_user('bud-tst@test.local', 'standard', step_up_age_s=0)
    vwr_id, h_vwr = create_enrolled_user('bud-vwr@test.local', 'standard', step_up_age_s=0)
    non_id, h_non = create_enrolled_user('bud-non@test.local', 'standard', step_up_age_s=0)

    srv, th = start_srv(create_app(settings_override=test_settings), 18131)
    try:
        # Create project via real API (also hydrates Redis).
        st_p, p_data = req(18131, 'POST', '/api/v1/projects', headers=h_adm, payload={{'slug': 'bud-proj-a', 'name': 'Budget Proj A'}})
        assert st_p == 201, (st_p, p_data)
        pid = p_data['project_id']
        assert r_app.get(f'proj:{{pid}}:kill_switch') == '0'
        assert r_app.get(f'bcfg:proj:{{pid}}') is not None

        for uid, role in ((own_id, 'project_owner'), (tst_id, 'tester'), (vwr_id, 'viewer')):
            st_m, _ = req(18131, 'POST', f'/api/v1/projects/{{pid}}/members', headers=h_adm, payload={{'user_id': str(uid), 'role': role}})
            assert st_m == 201

        new_glob = {{'rps': 150, 'rpm': 4500, 'rpd': 400000, 'bytes_per_day': 40_000_000_000, 'max_http_conn': 150, 'max_ws_conn': 40}}
        new_proj = {{'rps': 40, 'rpm': 1200, 'rpd': 50000, 'bytes_per_day': 5_000_000_000, 'max_http_conn': 25, 'max_ws_conn': 10}}

        # Unauthenticated -> 401.
        assert req(18131, 'GET', '/api/v1/admin/budgets')[0] == 401
        assert req(18131, 'PUT', '/api/v1/admin/budgets', payload=new_glob)[0] == 401

        # Global budgets GET/PUT RBAC + step-up.
        assert req(18131, 'GET', '/api/v1/admin/budgets', headers=h_adm)[0] == 200
        for h in (h_aud, h_own, h_tst, h_vwr, h_non):
            assert req(18131, 'GET', '/api/v1/admin/budgets', headers=h)[0] == 403
            assert req(18131, 'PUT', '/api/v1/admin/budgets', headers=h, payload=new_glob)[0] == 403
        st_stale, d_stale = req(18131, 'PUT', '/api/v1/admin/budgets', headers=h_adm_stale, payload=new_glob)
        assert st_stale == 403 and d_stale['error_code'] == 'STEP_UP_REQUIRED', (st_stale, d_stale)

        # Missing CSRF -> 403.
        bad_csrf = dict(h_adm); bad_csrf['X-CSRF-Token'] = 'wrong'
        assert req(18131, 'PUT', '/api/v1/admin/budgets', headers=bad_csrf, payload=new_glob)[0] == 403

        # Project budgets GET/PUT RBAC + step-up (ONLY Admin with fresh step-up can modify!).
        for h in (h_adm, h_own, h_tst, h_vwr):
            assert req(18131, 'GET', f'/api/v1/projects/{{pid}}/budgets', headers=h)[0] == 200
        assert req(18131, 'GET', f'/api/v1/projects/{{pid}}/budgets', headers=h_aud)[0] == 403
        assert req(18131, 'GET', f'/api/v1/projects/{{pid}}/budgets', headers=h_non)[0] == 404
        for h in (h_own, h_tst, h_vwr, h_aud, h_non):
            assert req(18131, 'PUT', f'/api/v1/projects/{{pid}}/budgets', headers=h, payload=new_proj)[0] == 403
        st_ps, d_ps = req(18131, 'PUT', f'/api/v1/projects/{{pid}}/budgets', headers=h_adm_stale, payload=new_proj)
        assert st_ps == 403 and d_ps['error_code'] == 'STEP_UP_REQUIRED'

        # Validation errors: ceiling exceeded, rpm < rps, rpd < rpm, extra field.
        assert req(18131, 'PUT', '/api/v1/admin/budgets', headers=h_adm, payload={{**new_glob, 'rps': 99999}})[0] == 422
        assert req(18131, 'PUT', f'/api/v1/projects/{{pid}}/budgets', headers=h_adm, payload={{**new_proj, 'rpm': 10}})[0] == 422
        assert req(18131, 'PUT', f'/api/v1/projects/{{pid}}/budgets', headers=h_adm, payload={{**new_proj, 'extra': 1}})[0] == 422

        # Live WS receives budget.updated and budget.exceeded!
        async def ws_flow():
            ws_hdrs = {{'Cookie': h_own['Cookie'], 'Origin': origin}}
            async with websockets.connect('ws://127.0.0.1:18131/ws', additional_headers=ws_hdrs) as ws:
                await ws.send(json.dumps({{'action': 'auth', 'csrf_token': h_own['X-CSRF-Token']}}))
                auth_ack = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
                assert auth_ack['type'] == 'auth.ok', auth_ack
                await ws.send(json.dumps({{'action': 'subscribe', 'channel': f'project:{{pid}}'}}))
                sub_ack = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
                assert sub_ack == {{'type': 'subscribed', 'channel': f'project:{{pid}}'}}, sub_ack

                # Trigger Admin PUT global & project budget from thread.
                st_g, _ = await asyncio.to_thread(req, 18131, 'PUT', '/api/v1/admin/budgets', headers=h_adm, payload=new_glob)
                assert st_g == 200
                st_u, d_u = await asyncio.to_thread(req, 18131, 'PUT', f'/api/v1/projects/{{pid}}/budgets', headers=h_adm, payload=new_proj)
                assert st_u == 200 and d_u['limits']['rps'] == 40
                assert r_app.get('bcfg:global') == '150,4500,400000,40000000000,150,40'
                assert r_app.get(f'bcfg:proj:{{pid}}') == '40,1200,50000,5000000000,25,10'

                # Project cannot exceed newly lowered global ceiling (150).
                st_ceil, d_ceil = await asyncio.to_thread(req, 18131, 'PUT', f'/api/v1/projects/{{pid}}/budgets', headers=h_adm, payload={{**new_proj, 'rps': 180}})
                assert st_ceil == 422 and d_ceil['error_code'] == 'BUDGET_CEILING_EXCEEDED'

                ev1 = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
                assert ev1['type'] == 'budget.updated' and ev1['project_id'] == pid, ev1

                # Aggregated budget.exceeded audit event + WS event.
                t = [100.0]
                bc_agg = RedisBudgetClient(r_proxy, aggregator=AuditNoiseAggregator(window_seconds=60.0, clock=lambda: t[0]))
                assert bc_agg.record_budget_exceeded(engine, r_app, project_id=uuid.UUID(pid), target_host='agg.example', budget_scope='project_rps') is True
                t[0] = 110.0
                assert bc_agg.record_budget_exceeded(engine, r_app, project_id=uuid.UUID(pid), target_host='agg.example', budget_scope='project_rps') is False
                t[0] = 120.0
                assert bc_agg.record_budget_exceeded(engine, r_app, project_id=uuid.UUID(pid), target_host='agg.example', budget_scope='project_rps') is False
                t[0] = 165.0
                assert bc_agg.record_budget_exceeded(engine, r_app, project_id=uuid.UUID(pid), target_host='agg.example', budget_scope='project_rps') is True

                ev2 = json.loads(await asyncio.wait_for(ws.recv(), timeout=3.0))
                assert ev2['type'] == 'budget.exceeded' and ev2['budget_scope'] == 'project_rps', ev2

        asyncio.run(ws_flow())

        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            sup_counts = conn.execute(
                text("SELECT suppressed_count FROM public.audit_events WHERE action = 'budget.exceeded' AND project_id = :p ORDER BY seq_no"),
                {{'p': pid}},
            ).scalars().all()
        assert sup_counts == [0, 2, 0], sup_counts
        # Confirm audit log recorded budget.updated.
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            upd_cnt = conn.execute(
                text("SELECT count(*) FROM public.audit_events WHERE action = 'budget.updated'"),
            ).scalar_one()
        assert upd_cnt == 2, upd_cnt

        # Verify audit-write failure rolls back budget update in DB and leaves Redis untouched.
        from unittest.mock import patch
        from app.services.audit import AuditWriteError
        with patch('app.services.budgets.append_audit_event', side_effect=AuditWriteError('simulated')):
            st_rb, d_rb = req(18131, 'PUT', f'/api/v1/projects/{{pid}}/budgets', headers=h_adm, payload={{**new_proj, 'rps': 12}})
        assert st_rb == 503 and d_rb['error_code'] == 'AUDIT_UNAVAILABLE', (st_rb, d_rb)
        with engine.begin() as conn:
            set_rls_context(conn, platform_role='admin')
            db_rps = conn.execute(
                text("SELECT rps FROM public.budget_configs WHERE scope_key = :sk"),
                {{'sk': f'project:{{pid}}'}},
            ).scalar_one()
        assert db_rps == 40, db_rps
        assert r_app.get(f'bcfg:proj:{{pid}}') == '40,1200,50000,5000000000,25,10'

        # Restore global Redis config to match defaults for subsequent tests.
        cleanup_redis_prefix(f'proj:{{pid}}:*', f'bcfg:proj:{{pid}}')
        print('PASS')
    finally:
        stop_srv(srv, th)
"""
        self.assertIn("PASS", _run_in_backend(_harness(body), extra_env={"TEST_PROXY_REDIS_PW": _proxy_pw()}).stdout)


if __name__ == "__main__":
    unittest.main()
