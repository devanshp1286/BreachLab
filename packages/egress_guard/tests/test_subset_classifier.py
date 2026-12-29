"""Unit tests for the deterministic fail-closed scope & lab-target subset classifier."""

from __future__ import annotations

import ipaddress
import unittest
from datetime import datetime, timedelta, timezone

from egress_guard import (
    LabTargetEntry,
    ScopeRule,
    classify_scope_change,
)

NOW = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)


def _lab(entry_id: str, cidr: str, ports: tuple[int, ...], *, days: int = 30, extra_seconds: int = 0) -> LabTargetEntry:
    return LabTargetEntry(
        entry_id=entry_id,
        project_id="p1",
        cidr=ipaddress.ip_network(cidr, strict=True),
        ports=frozenset(ports),
        label=f"lab-{entry_id}",
        expires_at=NOW + timedelta(days=days, seconds=extra_seconds),
    )


class ScopeSubsetClassifierTests(unittest.TestCase):
    def test_unchanged_reordered_and_canonical_equivalents(self) -> None:
        old = (
            ScopeRule("r1", "include", "app.example.com", ports=(443, 80)),
            ScopeRule("r2", "exclude", "admin.app.example.com", path_prefix="/secret"),
        )
        new = (
            ScopeRule("r9", "exclude", "ADMIN.APP.EXAMPLE.COM.", path_prefix="/secret"),
            ScopeRule("r8", "include", "app.example.com.", ports=(80, 443)),
        )
        res = classify_scope_change(old, new)
        self.assertEqual(res.classification, "unchanged")
        self.assertFalse(res.invalidates_authorizations)
        self.assertEqual(res.old_scope_hash, res.new_scope_hash)

    def test_tightening_cases_keep_authorizations_valid(self) -> None:
        cases = (
            (
                "remove_include",
                (ScopeRule("a", "include", "a.example.com"), ScopeRule("b", "include", "b.example.com")),
                (ScopeRule("a", "include", "a.example.com"),),
            ),
            (
                "narrow_wildcard_to_subdomain",
                (ScopeRule("a", "include", "*.example.com"),),
                (ScopeRule("a", "include", "*.sub.example.com"),),
            ),
            (
                "narrow_wildcard_to_exact",
                (ScopeRule("a", "include", "*.example.com"),),
                (ScopeRule("a", "include", "api.example.com"),),
            ),
            (
                "narrow_cidr",
                (ScopeRule("a", "include", "93.184.216.0/24", ports=(443,)),),
                (ScopeRule("a", "include", "93.184.216.0/25", ports=(443,)),),
            ),
            (
                "remove_port",
                (ScopeRule("a", "include", "app.example.com", ports=(80, 443, 8443)),),
                (ScopeRule("a", "include", "app.example.com", ports=(443,)),),
            ),
            (
                "narrow_path_prefix",
                (ScopeRule("a", "include", "app.example.com", path_prefix="/api"),),
                (ScopeRule("a", "include", "app.example.com", path_prefix="/api/v1"),),
            ),
            (
                "narrow_path_to_trailing_slash",
                (ScopeRule("a", "include", "app.example.com", path_prefix="/api"),),
                (ScopeRule("a", "include", "app.example.com", path_prefix="/api/"),),
            ),
            (
                "narrow_scheme_any_to_https",
                (ScopeRule("a", "include", "app.example.com", scheme=None, ports=(443,)),),
                (ScopeRule("a", "include", "app.example.com", scheme="https", ports=(443,)),),
            ),
            (
                "add_exclude",
                (ScopeRule("a", "include", "app.example.com"),),
                (
                    ScopeRule("a", "include", "app.example.com"),
                    ScopeRule("e", "exclude", "app.example.com", path_prefix="/admin"),
                ),
            ),
            (
                "strengthen_exclude_broader_path",
                (
                    ScopeRule("a", "include", "app.example.com"),
                    ScopeRule("e", "exclude", "app.example.com", path_prefix="/api/admin"),
                ),
                (
                    ScopeRule("a", "include", "app.example.com"),
                    ScopeRule("e", "exclude", "app.example.com", path_prefix="/api"),
                ),
            ),
            (
                "strengthen_exclude_all_ports",
                (
                    ScopeRule("a", "include", "app.example.com", ports=(80, 443)),
                    ScopeRule("e", "exclude", "app.example.com", ports=(80,)),
                ),
                (
                    ScopeRule("a", "include", "app.example.com", ports=(80, 443)),
                    ScopeRule("e", "exclude", "app.example.com", ports=()),
                ),
            ),
            (
                "split_ports_into_covered_subsets",
                (ScopeRule("a", "include", "app.example.com", ports=(80, 443)),),
                (
                    ScopeRule("a1", "include", "app.example.com", ports=(80,)),
                    ScopeRule("a2", "include", "app.example.com", ports=(443,)),
                ),
            ),
        )
        for name, old_r, new_r in cases:
            with self.subTest(case=name):
                res = classify_scope_change(old_r, new_r)
                self.assertEqual(res.classification, "tightening", res)
                self.assertFalse(res.invalidates_authorizations)
                self.assertNotEqual(res.old_scope_hash, res.new_scope_hash)

    def test_widening_cases_invalidate_authorizations(self) -> None:
        cases = (
            (
                "add_host",
                (ScopeRule("a", "include", "a.example.com"),),
                (ScopeRule("a", "include", "a.example.com"), ScopeRule("b", "include", "b.example.com")),
            ),
            (
                "wildcard_to_apex",
                (ScopeRule("a", "include", "*.example.com"),),
                (ScopeRule("a", "include", "*.example.com"), ScopeRule("b", "include", "example.com")),
            ),
            (
                "broaden_wildcard",
                (ScopeRule("a", "include", "*.sub.example.com"),),
                (ScopeRule("a", "include", "*.example.com"),),
            ),
            (
                "broaden_cidr",
                (ScopeRule("a", "include", "93.184.216.0/25", ports=(443,)),),
                (ScopeRule("a", "include", "93.184.216.0/24", ports=(443,)),),
            ),
            (
                "add_port",
                (ScopeRule("a", "include", "app.example.com", ports=(443,)),),
                (ScopeRule("a", "include", "app.example.com", ports=(443, 8443)),),
            ),
            (
                "broaden_path_prefix",
                (ScopeRule("a", "include", "app.example.com", path_prefix="/api/v1"),),
                (ScopeRule("a", "include", "app.example.com", path_prefix="/api"),),
            ),
            (
                "broaden_trailing_slash_to_bare",
                (ScopeRule("a", "include", "app.example.com", path_prefix="/api/"),),
                (ScopeRule("a", "include", "app.example.com", path_prefix="/api"),),
            ),
            (
                "broaden_path_prefix_segment_escape",
                (ScopeRule("a", "include", "app.example.com", path_prefix="/api"),),
                (ScopeRule("a", "include", "app.example.com", path_prefix="/api2"),),
            ),
            (
                "broaden_scheme_https_to_any",
                (ScopeRule("a", "include", "app.example.com", scheme="https", ports=(443,)),),
                (ScopeRule("a", "include", "app.example.com", scheme=None, ports=(443,)),),
            ),
            (
                "remove_exclude",
                (
                    ScopeRule("a", "include", "app.example.com"),
                    ScopeRule("e", "exclude", "app.example.com", path_prefix="/admin"),
                ),
                (ScopeRule("a", "include", "app.example.com"),),
            ),
            (
                "weaken_exclude_ports",
                (
                    ScopeRule("a", "include", "app.example.com", ports=(80, 443)),
                    ScopeRule("e", "exclude", "app.example.com", ports=()),
                ),
                (
                    ScopeRule("a", "include", "app.example.com", ports=(80, 443)),
                    ScopeRule("e", "exclude", "app.example.com", ports=(80,)),
                ),
            ),
            (
                "weaken_exclude_scheme",
                (
                    ScopeRule("a", "include", "app.example.com", ports=(80, 443)),
                    ScopeRule("e", "exclude", "app.example.com", scheme=None, ports=(80, 443)),
                ),
                (
                    ScopeRule("a", "include", "app.example.com", ports=(80, 443)),
                    ScopeRule("e", "exclude", "app.example.com", scheme="https", ports=(80, 443)),
                ),
            ),
        )
        for name, old_r, new_r in cases:
            with self.subTest(case=name):
                res = classify_scope_change(old_r, new_r)
                self.assertEqual(res.classification, "widening", res)
                self.assertTrue(res.invalidates_authorizations)

    def test_ambiguous_cases_fail_closed_and_invalidate(self) -> None:
        cases = (
            (
                "merge_two_cidrs_into_supernet",
                (
                    ScopeRule("a", "include", "93.184.216.0/25", ports=(443,)),
                    ScopeRule("b", "include", "93.184.216.128/25", ports=(443,)),
                ),
                (ScopeRule("m", "include", "93.184.216.0/24", ports=(443,)),),
            ),
            (
                "merge_two_single_port_rules",
                (
                    ScopeRule("a", "include", "app.example.com", ports=(80,)),
                    ScopeRule("b", "include", "app.example.com", ports=(443,)),
                ),
                (ScopeRule("m", "include", "app.example.com", ports=(80, 443)),),
            ),
            (
                "replace_hostname_with_ip_cidr",
                (ScopeRule("a", "include", "app.example.com", ports=(443,)),),
                (ScopeRule("b", "include", "93.184.216.34/32", ports=(443,)),),
            ),
            (
                "replace_ip_cidr_with_hostname",
                (ScopeRule("a", "include", "93.184.216.34/32", ports=(443,)),),
                (ScopeRule("b", "include", "app.example.com", ports=(443,)),),
            ),
            (
                "split_exclude_into_narrower_parts",
                (
                    ScopeRule("a", "include", "app.example.com"),
                    ScopeRule("e", "exclude", "app.example.com", path_prefix="/api"),
                ),
                (
                    ScopeRule("a", "include", "app.example.com"),
                    ScopeRule("e1", "exclude", "app.example.com", path_prefix="/api/v1"),
                    ScopeRule("e2", "exclude", "app.example.com", path_prefix="/api/v2"),
                ),
            ),
        )
        for name, old_r, new_r in cases:
            with self.subTest(case=name):
                res = classify_scope_change(old_r, new_r)
                self.assertEqual(res.classification, "ambiguous", res)
                self.assertTrue(res.invalidates_authorizations)

    def test_lab_target_classification(self) -> None:
        base_rules = (ScopeRule("r1", "include", "172.31.140.0/24", ports=(3000, 3001)),)
        lt_full = _lab("l1", "172.31.140.0/24", (3000, 3001), days=30)

        # Unchanged.
        self.assertEqual(classify_scope_change(base_rules, base_rules, (lt_full,), (lt_full,)).classification, "unchanged")
        # Tightening: shrink CIDR, remove port, shorten expiry, revoke.
        self.assertEqual(
            classify_scope_change(base_rules, base_rules, (lt_full,), (_lab("l1", "172.31.140.0/25", (3000,), days=15),)).classification,
            "tightening",
        )
        self.assertEqual(classify_scope_change(base_rules, base_rules, (lt_full,), ()).classification, "tightening")
        # Widening: add lab, extend expiry by 1s, add port, broaden CIDR.
        self.assertTrue(classify_scope_change(base_rules, base_rules, (), (lt_full,)).invalidates_authorizations)
        self.assertTrue(
            classify_scope_change(base_rules, base_rules, (lt_full,), (_lab("l1", "172.31.140.0/24", (3000, 3001), days=30, extra_seconds=1),)).invalidates_authorizations
        )
        self.assertTrue(
            classify_scope_change(base_rules, base_rules, (lt_full,), (_lab("l1", "172.31.140.0/24", (3000, 3001, 3002), days=30),)).invalidates_authorizations
        )
        # Ambiguous: merge two lab CIDRs into one supernet.
        l_a = _lab("la", "172.31.140.0/25", (3000,), days=30)
        l_b = _lab("lb", "172.31.140.128/25", (3000,), days=30)
        res_amb = classify_scope_change(base_rules, base_rules, (l_a, l_b), (_lab("lm", "172.31.140.0/24", (3000,), days=30),))
        self.assertEqual(res_amb.classification, "ambiguous")
        self.assertTrue(res_amb.invalidates_authorizations)


if __name__ == "__main__":
    unittest.main()
