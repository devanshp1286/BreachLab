"""Permanent unit & Task 0 spike-catch regression tests for bl_proxy (offline, --network none)."""

from __future__ import annotations

import asyncio
import base64
import datetime
import importlib.metadata
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from egress_guard import PassthroughRule, ScopeRule
from mitmproxy import certs
from mitmproxy.connection import Server
from mitmproxy.proxy import commands
from mitmproxy.proxy.layers.http import _base as http_base, _http1, _http2
from mitmproxy.proxy.server import ConnectionIO

from bl_proxy import addon as bl_addon
from bl_proxy.ca_store import ProjectCACache
from bl_proxy.config import ProxyConfigError, ProxySettings
from bl_proxy.egress_adapter import (
    ADAPTER_STATE,
    _egress_guarded_open_connection,
    _register_transport,
    force_close_conn_id,
    install_adapter_hooks,
    unbind_client_conn,
)
from bl_proxy.errors import make_json_error, make_proxy_auth_required


def _make_rsa_root_ca(not_after_days: int = 365) -> tuple[str, str, rsa.RSAPrivateKey]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    now = datetime.datetime.now(datetime.timezone.utc)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "BreachLab Regression Root CA")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(subj)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=not_after_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode("ascii"),
        key,
    )


class SpikeCatchRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        install_adapter_hooks()

    def test_spike_catch_1_pinned_dependency_versions(self) -> None:
        """Spike catch #1: mitmproxy==12.3.2 coexists with hyperframe==6.1.0 & egress_guard pins."""
        expected = {
            "mitmproxy": "12.3.2",
            "hyperframe": "6.1.0",
            "h11": "0.16.0",
            "h2": "4.4.1",
            "hpack": "4.2.0",
            "wsproto": "1.3.2",
        }
        for pkg, ver in expected.items():
            self.assertEqual(importlib.metadata.version(pkg), ver, f"Pin drift for {pkg}")

    def test_spike_catch_2_readonly_dhparam_only_certstore(self) -> None:
        """Spike catch #2: CertStore.from_store works on read-only dhparam-only dir with zero CA keys on disk."""
        with tempfile.TemporaryDirectory() as td:
            conf = Path(td)
            dh = conf / "mitmproxy-dhparam.pem"
            dh.write_bytes(certs.DEFAULT_DHPARAM)
            os.chmod(dh, 0o444)
            os.chmod(conf, 0o555)
            try:
                store = certs.CertStore.from_store(str(conf), "mitmproxy", 2048)
                self.assertIsNotNone(store.dhparams)
                self.assertFalse((conf / "mitmproxy-ca.pem").exists())
                self.assertFalse((conf / "mitmproxy-ca-cert.pem").exists())
            finally:
                os.chmod(conf, 0o755)

    def test_spike_catch_3_connect_scope_and_h2_authority_field_check(self) -> None:
        """Spike catch #3: CONNECT allows path-scoped include rules while exact path/authority check stays strict."""
        rules = (
            ScopeRule("r-api", "include", "api.example", scheme="https", ports=(443,), path_prefix="/api"),
            ScopeRule("r-deny", "exclude", "blocked.example", scheme="https", ports=(443,), path_prefix="/"),
        )
        self.assertTrue(bl_addon._connect_target_might_be_in_scope("api.example", 443, rules))
        self.assertFalse(bl_addon._connect_target_might_be_in_scope("blocked.example", 443, rules))
        self.assertFalse(bl_addon._connect_target_might_be_in_scope("evil.example", 443, rules))

    def test_spike_catch_4_dual_transport_force_close(self) -> None:
        """Spike catch #4: force_close_conn_id closes BOTH client and upstream transports & cancels tasks."""
        cli_w = MagicMock()
        cli_h = MagicMock()
        srv_w = MagicMock()
        srv_h = MagicMock()
        cli_io = ConnectionIO(handler=cli_h, reader=MagicMock(), writer=cli_w)
        srv_io = ConnectionIO(handler=srv_h, reader=MagicMock(), writer=srv_w)
        cid = "test-dual-close-conn"
        try:
            _register_transport(cid, cli_io, project_id="proj-x")
            _register_transport(cid, srv_io, project_id="proj-x")
            closed = force_close_conn_id(cid)
            self.assertEqual(closed, 2)
            cli_w.close.assert_called_once()
            srv_w.close.assert_called_once()
            cli_h.cancel.assert_called_once()
            srv_h.cancel.assert_called_once()
        finally:
            unbind_client_conn(cid)

    def test_spike_catch_5_distinct_ecdsa_leaf_and_json_502_no_mitmproxy_header(self) -> None:
        """Spike catch #5: distinct ECDSA P-256 90 d leaf (capped at root) + JSON 502 replacing HTML/Server: mitmproxy."""
        ca_pem, ca_key_pem, ca_key = _make_rsa_root_ca(not_after_days=45)
        cache = ProjectCACache()
        cache.put_ca_material(project_id="p1", ca_id="ca1", cert_pem=ca_pem, private_key_pem=ca_key_pem)
        leaf = cache.get_or_issue_leaf(project_id="p1", common_name="app.example", sans=[x509.DNSName("app.example")])
        assert leaf is not None
        leaf_cert = leaf.cert.to_cryptography()
        self.assertIsInstance(leaf_cert.public_key(), ec.EllipticCurvePublicKey)
        self.assertEqual(leaf_cert.public_key().curve.name, "secp256r1")
        self.assertNotEqual(
            leaf.privatekey.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
            ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
        )
        # Capped at root CA expiry (45 d < 90 d).
        now = datetime.datetime.now(datetime.timezone.utc)
        self.assertLessEqual((leaf_cert.not_valid_after_utc - now).total_seconds(), 46 * 86400)
        self.assertFalse(leaf_cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)

        # JSON 502 error response overrides mitmproxy HTML & omits Server: mitmproxy.
        raw_h1 = _http1.make_error_response(502, "internal secret traceback 10.0.0.5")
        self.assertIn(b"application/json", raw_h1.lower())
        self.assertNotIn(b"mitmproxy", raw_h1.lower())
        self.assertNotIn(b"<html", raw_h1.lower())
        self.assertNotIn(b"10.0.0.5", raw_h1)
        for fn in (http_base.format_error, _http1.format_error, _http2.format_error):
            body = fn(502, "boom secret")
            self.assertIn(b'"error_code":"BAD_GATEWAY"', body)
            self.assertNotIn(b"boom secret", body)
            self.assertNotIn(b"<html", body.lower())
            tls_body = fn(502, "Certificate verify failed: internal secret")
            self.assertIn(b'"error_code":"UPSTREAM_TLS_ERROR"', tls_body)
            self.assertNotIn(b"internal secret", tls_body)

        resp_407 = make_proxy_auth_required()
        self.assertEqual(resp_407.status_code, 407)
        self.assertNotIn("server", resp_407.headers)
        resp_502 = make_json_error(502, "UPSTREAM_TLS_ERROR", "Upstream TLS verification failed.")
        self.assertEqual(resp_502.status_code, 502)
        self.assertNotIn("server", resp_502.headers)

    def test_spike_catch_6_package_module_addon_no_scriptloader_dataclass_error(self) -> None:
        """Spike catch #6: bl_proxy.addon imports cleanly as a package module with postponed annotations & dataclasses."""
        self.assertTrue(hasattr(bl_addon, "BreachLabProxyAddon"))
        self.assertTrue(hasattr(bl_addon, "_FlowMeta"))
        loader_src = Path("/opt/bl_proxy/addon_loader.py").read_text(encoding="utf-8")
        self.assertIn("from bl_proxy.addon import BreachLabProxyAddon", loader_src)

    def test_unticketed_tcp_and_udp_dials_blocked(self) -> None:
        class DummyHandler:
            def __init__(self) -> None:
                self.ev = None

            async def server_event(self, ev) -> None:
                self.ev = ev

            async def handle_hook(self, h) -> None:
                pass

        async def _run() -> None:
            h = DummyHandler()
            srv = Server(address=("allowed.example", 443))
            await _egress_guarded_open_connection(h, commands.OpenConnection(srv))
            self.assertEqual(srv.error, "NATIVE_DIAL_BLOCKED")
            srv_u = Server(address=("allowed.example", 443), transport_protocol="udp")
            await _egress_guarded_open_connection(h, commands.OpenConnection(srv_u))
            self.assertEqual(srv_u.error, "UDP_DIAL_BLOCKED")

        before_tcp = ADAPTER_STATE.counters["native_dial_blocked"]
        before_udp = ADAPTER_STATE.counters["udp_dial_blocked"]
        asyncio.run(_run())
        self.assertEqual(ADAPTER_STATE.counters["native_dial_blocked"], before_tcp + 1)
        self.assertEqual(ADAPTER_STATE.counters["udp_dial_blocked"], before_udp + 1)

    def test_config_validation_and_secret_extraction_and_passthrough_match(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sec = Path(td)
            tok = base64.b64encode(os.urandom(32)).decode("ascii")
            pw = os.urandom(32).hex()
            for name, content in (
                ("proxy_control_token", tok),
                ("redis_proxy_password", pw),
                ("internal_mtls_ca_cert", "DUMMY-CERT"),
                ("proxy_mtls_client_cert", "DUMMY-CERT"),
                ("proxy_mtls_client_key", "DUMMY-KEY"),
            ):
                p = sec / name
                p.write_text(content, encoding="utf-8")
                os.chmod(p, 0o400)
            cfg = ProxySettings.load({"SECRETS_DIR": str(sec), "INTERNAL_API_URL": "https://internal-api:8001"})
            self.assertNotIn(tok, repr(cfg))
            self.assertNotIn(pw, repr(cfg))
            self.assertTrue(cfg.websocket_enabled)
            self.assertTrue(cfg.passthrough_enabled)

            # Plain HTTP internal_api URL rejected.
            with self.assertRaises(ProxyConfigError):
                ProxySettings.load({"SECRETS_DIR": str(sec), "INTERNAL_API_URL": "http://internal-api:8001"})

            # World/group-readable secret rejected.
            os.chmod(sec / "proxy_control_token", 0o440)
            with self.assertRaises(ProxyConfigError):
                ProxySettings.load({"SECRETS_DIR": str(sec), "INTERNAL_API_URL": "https://internal-api:8001"})

        # Proxy-Authorization extraction ignores username and handles bad encodings safely.
        class _FakeFlow:
            def __init__(self, hdrs):
                self.request = type("R", (), {"headers": type("H", (), {"fields": hdrs})()})()

        good = base64.b64encode(b"ignored-user:my-secret-token").decode("ascii")
        self.assertEqual(
            bl_addon._extract_proxy_secret(_FakeFlow([(b"Proxy-Authorization", f"Basic {good}".encode())])),
            "my-secret-token",
        )
        self.assertIsNone(bl_addon._extract_proxy_secret(_FakeFlow([])))
        self.assertIsNone(
            bl_addon._extract_proxy_secret(_FakeFlow([(b"Proxy-Authorization", b"Bearer nope")]))
        )
        self.assertIsNone(
            bl_addon._extract_proxy_secret(
                _FakeFlow([(b"Proxy-Authorization", f"Basic {good}".encode()), (b"Proxy-Authorization", f"Basic {good}".encode())])
            )
        )

        # Pass-through rule matching checks port precision.
        pt = (PassthroughRule("pt1", "*.cdn.example", (443,)),)
        self.assertTrue(bl_addon._matches_passthrough_host_port("a.cdn.example", 443, pt))
        self.assertFalse(bl_addon._matches_passthrough_host_port("a.cdn.example", 8443, pt))
        self.assertFalse(bl_addon._matches_passthrough_host_port("cdn.example", 443, pt))

    def test_durable_history_queue_full_and_unavailable_fail_closed_and_graceful_drain(self) -> None:
        """Durable history engine rejects new traffic when full/unhealthy and drains on shutdown."""
        from bl_proxy.control_client import ControlPlaneError
        from bl_proxy.state_sync import HistoryBeginJob, HistoryCompleteJob, ProxyStateCoordinator

        calls: list[str] = []

        class _FakeControl:
            def __init__(self) -> None:
                self.fail_complete = True
                self.healthy = False

            def persist_history_begin_batch(self, *, proxy_secret, items):
                calls.append(f"begin:{len(items)}")
                return {"recorded": [{"history_id": it["history_id"], "inserted": True} for it in items]}

            def persist_history_complete_batch(self, *, proxy_secret, items):
                if self.fail_complete:
                    raise ControlPlaneError(503, "CONTROL_PLANE_UNAVAILABLE", "down", retryable=True)
                calls.append(f"complete:{len(items)}")
                return {"completed": [{"history_id": it["history_id"], "updated": True} for it in items]}

            def persist_ws_messages_batch(self, *, proxy_secret, items):
                calls.append(f"ws:{len(items)}")
                return {"recorded": []}

            def ping_health(self):
                if not self.healthy:
                    raise ControlPlaneError(503, "DOWN", "down", retryable=True)
                return {"status": "ok"}

        with tempfile.TemporaryDirectory() as td:
            sec = Path(td)
            tok = base64.b64encode(os.urandom(32)).decode("ascii")
            pw = os.urandom(32).hex()
            for name, content in (
                ("proxy_control_token", tok),
                ("redis_proxy_password", pw),
                ("internal_mtls_ca_cert", "DUMMY-CERT"),
                ("proxy_mtls_client_cert", "DUMMY-CERT"),
                ("proxy_mtls_client_key", "DUMMY-KEY"),
            ):
                p = sec / name
                p.write_text(content, encoding="utf-8")
                os.chmod(p, 0o400)
            cfg = ProxySettings.load({"SECRETS_DIR": str(sec), "INTERNAL_API_URL": "https://internal-api:8001"})
            cfg = ProxySettings(
                **{
                    f.name: getattr(cfg, f.name)
                    for f in cfg.__dataclass_fields__.values()
                    if f.name not in {"history_begin_queue_size", "history_complete_queue_size", "history_complete_high_water", "history_begin_workers", "history_complete_workers", "history_ws_workers", "history_complete_coalesce_s"}
                },
                history_begin_queue_size=2,
                history_complete_queue_size=4,
                history_complete_high_water=2,
                history_begin_workers=1,
                history_complete_workers=1,
                history_ws_workers=1,
                history_complete_coalesce_s=0.05,
            )
            fake_ctrl = _FakeControl()
            coord = ProxyStateCoordinator(
                cfg,
                fake_ctrl,  # type: ignore[arg-type]
                ProjectCACache(),
                on_abort_project=lambda *_: 0,
                on_abort_all=lambda *_: 0,
            )
            # Mark accepting without connecting Redis pub/sub in offline unit test.
            coord._accepting = True

            # High-water backpressure blocks new traffic BEFORE forwarding.
            def _mk_comp(i: int) -> HistoryCompleteJob:
                return HistoryCompleteJob(f"00000000-0000-0000-0000-{i:012d}", "sec", "p1", "http://a/", None, False, 200, "text/plain", [], b"ok", False, 1, None)

            coord.enqueue_history_complete(_mk_comp(1))
            coord.enqueue_history_complete(_mk_comp(2))
            with self.assertRaises(ControlPlaneError) as cm:
                coord.check_can_forward("p1")
            self.assertEqual(cm.exception.error_code, "HISTORY_QUEUE_FULL")

            # Start workers: complete fails -> latches UNAVAILABLE and stashes item for retry.
            import threading, time

            cw = threading.Thread(target=coord._run_complete_worker, daemon=True)
            rw = threading.Thread(target=coord._run_history_recovery, daemon=True)
            cw.start()
            rw.start()
            time.sleep(0.25)
            self.assertFalse(coord.history_healthy)
            with self.assertRaises(ControlPlaneError) as cm2:
                coord.record_history_begin_sync(
                    HistoryBeginJob("00000000-0000-0000-0000-000000000099", "sec", "p1", "http/1.1", "GET", "http", "a", 80, "http://a/", [], b"", False, None, None, None, False)
                )
            self.assertEqual(cm2.exception.error_code, "HISTORY_UNAVAILABLE")

            # Backend recovers -> recovery drains retry buffer and clears latch.
            fake_ctrl.fail_complete = False
            fake_ctrl.healthy = True
            for _ in range(30):
                if coord.history_healthy:
                    break
                time.sleep(0.1)
            self.assertTrue(coord.history_healthy)
            self.assertIn("complete:2", calls)
            coord._stop_event.set()
            cw.join(timeout=2.0)
            rw.join(timeout=2.0)

    def test_pubsub_down_fails_closed_and_lost_message_ttl_under_5s(self) -> None:
        """If Redis pub/sub is down, proxy fails closed; cache TTL stays <= 2s (< 5s SLA) if a message is lost."""
        import base64
        import tempfile
        from bl_proxy.ca_store import ProjectCACache
        from bl_proxy.config import ProxySettings
        from bl_proxy.control_client import ControlPlaneError
        from bl_proxy.state_sync import ProxyStateCoordinator
        from egress_guard.errors import StateUnavailableError

        with tempfile.TemporaryDirectory() as td:
            sec = Path(td)
            tok = base64.b64encode(os.urandom(32)).decode("ascii")
            pw = os.urandom(32).hex()
            for name, content in (
                ("proxy_control_token", tok),
                ("redis_proxy_password", pw),
                ("internal_mtls_ca_cert", "DUMMY-CERT"),
                ("proxy_mtls_client_cert", "DUMMY-CERT"),
                ("proxy_mtls_client_key", "DUMMY-KEY"),
            ):
                p = sec / name
                p.write_text(content, encoding="utf-8")
                os.chmod(p, 0o400)
            cfg = ProxySettings.load({"SECRETS_DIR": str(sec), "INTERNAL_API_URL": "https://internal-api:8001"})
            self.assertLessEqual(cfg.auth_cache_ttl_s, 2.0)
            self.assertLessEqual(cfg.policy_cache_ttl_s, 2.0)

            class _FakeCtrl:
                pass

            coord = ProxyStateCoordinator(
                cfg,
                _FakeCtrl(),  # type: ignore[arg-type]
                ProjectCACache(),
                on_abort_project=lambda *_: 0,
                on_abort_all=lambda *_: 0,
            )
            # Subscription down (_pubsub_healthy == False) MUST fail closed on every auth/policy check.
            self.assertFalse(coord.pubsub_healthy)
            with self.assertRaises(ControlPlaneError) as cm_a:
                coord.authenticate("secret")
            self.assertEqual(cm_a.exception.status_code, 503)
            with self.assertRaises(ControlPlaneError) as cm_ac:
                coord.try_authenticate_cached("secret")
            self.assertEqual(cm_ac.exception.status_code, 503)
            with self.assertRaises(StateUnavailableError):
                coord.get_policy("secret", "p1")
            with self.assertRaises(StateUnavailableError):
                coord.try_get_policy_cached("p1")

    def test_history_capacity_updated_event_sets_and_clears_block(self) -> None:
        import base64
        import tempfile
        from bl_proxy.ca_store import ProjectCACache
        from bl_proxy.config import ProxySettings
        from bl_proxy.control_client import ControlPlaneError
        from bl_proxy.state_sync import ProxyStateCoordinator

        with tempfile.TemporaryDirectory() as td:
            sec = Path(td)
            tok = base64.b64encode(os.urandom(32)).decode("ascii")
            pw = os.urandom(32).hex()
            for name, content in (
                ("proxy_control_token", tok),
                ("redis_proxy_password", pw),
                ("internal_mtls_ca_cert", "DUMMY-CERT"),
                ("proxy_mtls_client_cert", "DUMMY-CERT"),
                ("proxy_mtls_client_key", "DUMMY-KEY"),
            ):
                p = sec / name
                p.write_text(content, encoding="utf-8")
                os.chmod(p, 0o400)
            cfg = ProxySettings.load({"SECRETS_DIR": str(sec), "INTERNAL_API_URL": "https://internal-api:8001"})

            class _FakeCtrl:
                pass

            coord = ProxyStateCoordinator(
                cfg,
                _FakeCtrl(),  # type: ignore[arg-type]
                ProjectCACache(),
                on_abort_project=lambda *_: 0,
                on_abort_all=lambda *_: 0,
            )
            coord._accepting = True
            coord._handle_event({"type": "history_capacity_updated", "project_id": "p1", "blocked": True})
            with self.assertRaises(ControlPlaneError) as cm:
                coord.check_can_forward("p1")
            self.assertEqual(cm.exception.error_code, "HISTORY_CAPACITY_FULL")
            coord.check_can_forward("p2")  # Other project unaffected.

            coord._handle_event({"type": "history_capacity_updated", "project_id": "p1", "blocked": False})
            coord.check_can_forward("p1")  # Cleared immediately after deletion frees space.


if __name__ == "__main__":
    unittest.main()
