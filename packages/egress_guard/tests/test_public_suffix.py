"""Tests for the pinned offline Public Suffix List and wildcard scope/pass-through rejection."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from egress_guard import (
    PUBLIC_SUFFIX_LIST_SHA256,
    PassthroughRule,
    ScopeRule,
    ScopeViolationError,
    compile_passthrough_rule,
    compile_scope_rule,
    is_public_suffix,
    load_public_suffix_list,
)


class PublicSuffixTests(unittest.TestCase):
    def test_pinned_list_loads_and_matches_icann_private_and_exceptions(self) -> None:
        psl = load_public_suffix_list()
        self.assertEqual(psl.sha256, PUBLIC_SUFFIX_LIST_SHA256)
        self.assertGreater(len(psl.exact), 5000)

        for suffix in ("uk", "co.uk", "org.uk", "gov.uk", "com.au", "github.io", "s3.amazonaws.com", "foo.ck"):
            with self.subTest(suffix=suffix):
                self.assertTrue(is_public_suffix(suffix, psl=psl))

        for registrable in ("example.co.uk", "example.com", "app.github.io", "www.ck", "sub.example.com"):
            with self.subTest(registrable=registrable):
                self.assertFalse(is_public_suffix(registrable, psl=psl))

    def test_wildcard_scope_and_passthrough_reject_public_suffixes(self) -> None:
        for bad in ("*.co.uk", "*.org.uk", "*.com.au", "*.github.io", "*.s3.amazonaws.com", "*.foo.ck", "*.uk"):
            with self.subTest(scope=bad):
                with self.assertRaises(ScopeViolationError):
                    compile_scope_rule(ScopeRule("r1", "include", bad, ports=(443,)))
                with self.assertRaises(ScopeViolationError):
                    compile_passthrough_rule(PassthroughRule("p1", bad, ports=(443,)))

        for ok in ("*.example.co.uk", "*.example.com", "*.app.github.io", "*.www.ck"):
            with self.subTest(ok=ok):
                self.assertEqual(compile_scope_rule(ScopeRule("r1", "include", ok, ports=(443,))).kind, "wildcard_subdomain")
                self.assertTrue(compile_passthrough_rule(PassthroughRule("p1", ok, ports=(443,))).is_wildcard)

    def test_tampered_or_missing_list_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "missing.dat"
            with self.assertRaises(ScopeViolationError):
                load_public_suffix_list(missing)
            tampered = Path(td) / "tampered.dat"
            tampered.write_text("co.uk\n", encoding="utf-8")
            with self.assertRaises(ScopeViolationError):
                load_public_suffix_list(tampered)


if __name__ == "__main__":
    unittest.main()
