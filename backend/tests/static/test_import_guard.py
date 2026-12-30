"""Static AST import guard banning raw outbound HTTP/TCP/WS clients outside egress_guard."""

from __future__ import annotations

import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]

BANNED_ROOT_MODULES = frozenset(
    {
        "httpx",
        "requests",
        "urllib3",
        "aiohttp",
        "httpcore",
        "socket",
        "ssl",
        "websockets",
        "websocket",
    }
)

BANNED_EXACT_MODULES = frozenset(
    {
        "http.client",
        "urllib.request",
        "urllib.urlopen",
    }
)


def _is_banned_module(name: str) -> bool:
    root = name.split(".", 1)[0]
    if root in BANNED_ROOT_MODULES:
        return True
    if name in BANNED_EXACT_MODULES or any(name.startswith(m + ".") for m in BANNED_EXACT_MODULES):
        return True
    return False


def scan_source(source: str, filename: str = "<string>") -> list[str]:
    tree = ast.parse(source, filename=filename)
    violations: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if _is_banned_module(alias.name):
                    violations.append(f"{filename}:{node.lineno}: forbidden import '{alias.name}'")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod and _is_banned_module(mod):
                violations.append(f"{filename}:{node.lineno}: forbidden from-import '{mod}'")
            for alias in node.names:
                full = f"{mod}.{alias.name}" if mod else alias.name
                if _is_banned_module(full):
                    violations.append(f"{filename}:{node.lineno}: forbidden import '{full}'")
        elif isinstance(node, ast.Call):
            # Catch dynamic __import__('httpx') or importlib.import_module('socket').
            func = node.func
            is_dyn_import = (
                (isinstance(func, ast.Name) and func.id == "__import__")
                or (isinstance(func, ast.Attribute) and func.attr == "import_module")
            )
            if is_dyn_import and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                target = node.args[0].value
                if _is_banned_module(target):
                    violations.append(f"{filename}:{node.lineno}: forbidden dynamic import '{target}'")
    return violations


class StaticImportGuardTests(unittest.TestCase):
    def test_backend_and_non_egress_packages_have_no_raw_egress_imports(self) -> None:
        targets: list[Path] = []
        backend_app = ROOT / "backend" / "app"
        if backend_app.exists():
            targets.extend(sorted(backend_app.rglob("*.py")))
        worker_main = ROOT / "backend" / "worker_main.py"
        if worker_main.exists():
            targets.append(worker_main)
        packages_dir = ROOT / "packages"
        if packages_dir.exists():
            for pkg in sorted(packages_dir.iterdir()):
                if pkg.name == "egress_guard" or not pkg.is_dir():
                    continue
                src_dir = pkg / "src"
                if src_dir.exists():
                    targets.extend(sorted(src_dir.rglob("*.py")))
        proxy_dir = ROOT / "proxy"
        # Allowlist strictly the two audited transport modules under proxy/:
        # - egress_adapter.py (ticketed pinned-IP dial + TLS hooks + DNS backend)
        # - control_client.py (mTLS client locked strictly to internal_api:8001)
        proxy_allowlist = {
            "proxy/src/bl_proxy/egress_adapter.py",
            "proxy/src/bl_proxy/control_client.py",
        }
        if proxy_dir.exists():
            for p in sorted(proxy_dir.rglob("*.py")):
                rel = str(p.relative_to(ROOT))
                if rel not in proxy_allowlist:
                    targets.append(p)

        self.assertGreater(len(targets), 10, "Expected to scan backend application files.")
        all_violations: list[str] = []
        for path in targets:
            all_violations.extend(scan_source(path.read_text(encoding="utf-8"), str(path.relative_to(ROOT))))
        self.assertEqual(all_violations, [], "Forbidden outbound client imports detected:\n" + "\n".join(all_violations))

    def test_guard_catches_static_and_dynamic_violations(self) -> None:
        self.assertTrue(scan_source("import httpx"))
        self.assertTrue(scan_source("from urllib import request"))
        self.assertTrue(scan_source("import http.client"))
        self.assertTrue(scan_source("import socket"))
        self.assertTrue(scan_source("import websockets"))
        self.assertTrue(scan_source("__import__('requests')"))
        self.assertTrue(scan_source("import importlib; importlib.import_module('aiohttp')"))
        # Allowed safe parsing imports.
        self.assertEqual(scan_source("from urllib.parse import urlsplit"), [])


if __name__ == "__main__":
    unittest.main()
