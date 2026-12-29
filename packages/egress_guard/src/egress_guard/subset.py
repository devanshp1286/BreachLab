"""Deterministic fail-closed scope & lab-target subset classifier (SPEC.md §5.1.4 & §5.3).

Reuses egress_guard.scope_eval compilation and hashing directly (no duplicate parsing).
Any change that cannot be proven to be a strict subset of the prior authorized target
set is classified as 'widening' or 'ambiguous', both of which set
invalidates_authorizations=True (fail-closed).
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Literal, Sequence

from egress_guard.ip_policy import LabTargetEntry
from egress_guard.scope_eval import (
    CompiledScopeRule,
    ScopeRule,
    compile_scope_rule,
    compute_scope_hash,
)

Classification = Literal["unchanged", "tightening", "widening", "ambiguous"]


@dataclass(frozen=True, slots=True)
class ScopeChangeClassification:
    classification: Classification
    invalidates_authorizations: bool
    old_scope_hash: str
    new_scope_hash: str
    reasons: tuple[str, ...]
    added_includes: tuple[dict[str, Any], ...]
    removed_includes: tuple[dict[str, Any], ...]
    added_excludes: tuple[dict[str, Any], ...]
    removed_excludes: tuple[dict[str, Any], ...]
    added_lab_targets: tuple[dict[str, Any], ...]
    removed_lab_targets: tuple[dict[str, Any], ...]
    modified_lab_targets: tuple[dict[str, Any], ...]

    def to_diff_dict(self) -> dict[str, Any]:
        return {
            "added_includes": list(self.added_includes),
            "removed_includes": list(self.removed_includes),
            "added_excludes": list(self.added_excludes),
            "removed_excludes": list(self.removed_excludes),
            "added_lab_targets": list(self.added_lab_targets),
            "removed_lab_targets": list(self.removed_lab_targets),
            "modified_lab_targets": list(self.modified_lab_targets),
        }


def _norm_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None or dt.utcoffset() is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _rule_key(rule: CompiledScopeRule) -> str:
    return json.dumps(
        {
            "effect": rule.effect,
            "kind": rule.kind,
            "pattern": rule.normalized_pattern,
            "scheme": rule.scheme,
            "ports": list(rule.ports),
            "path_prefix": rule.path_prefix,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def _rule_dict(rule: CompiledScopeRule) -> dict[str, Any]:
    return {
        "rule_id": rule.rule_id,
        "effect": rule.effect,
        "kind": rule.kind,
        "pattern": rule.normalized_pattern,
        "scheme": rule.scheme,
        "ports": list(rule.ports),
        "path_prefix": rule.path_prefix,
    }


def _lab_spec_key(entry: LabTargetEntry) -> str:
    return json.dumps(
        {
            "cidr": str(entry.cidr),
            "ports": sorted(entry.ports),
            "expires_at": _norm_utc(entry.expires_at).isoformat(),
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def _lab_dict(entry: LabTargetEntry) -> dict[str, Any]:
    return {
        "entry_id": entry.entry_id,
        "cidr": str(entry.cidr),
        "ports": sorted(entry.ports),
        "label": entry.label,
        "expires_at": _norm_utc(entry.expires_at).isoformat(),
    }


def _path_prefix_covers(sup_prefix: str, sub_prefix: str) -> bool:
    """Return True iff every path matching sub_prefix also matches sup_prefix."""
    if sup_prefix == "/":
        return True
    if sub_prefix == "/":
        return False
    if sup_prefix == sub_prefix:
        return True
    if sup_prefix.endswith("/"):
        return sub_prefix.startswith(sup_prefix)
    return sub_prefix.startswith(sup_prefix + "/")


def _host_pattern_covers(sup: CompiledScopeRule, sub: CompiledScopeRule) -> bool:
    """Return True iff every host/IP matching sub also matches sup."""
    if sup.kind == "exact_host":
        return sub.kind == "exact_host" and sub.normalized_pattern == sup.normalized_pattern
    if sup.kind == "wildcard_subdomain":
        assert sup.base_domain is not None
        if sub.kind == "exact_host":
            assert sub.base_domain is not None
            return sub.base_domain.endswith("." + sup.base_domain)
        if sub.kind == "wildcard_subdomain":
            assert sub.base_domain is not None
            return sub.base_domain == sup.base_domain or sub.base_domain.endswith("." + sup.base_domain)
        return False
    if sup.kind == "ip_cidr":
        if sub.kind != "ip_cidr" or sup.network is None or sub.network is None:
            return False
        return sup.network.version == sub.network.version and sub.network.subnet_of(sup.network)
    return False


def _ports_cover(sup_ports: tuple[int, ...], sub_ports: tuple[int, ...]) -> bool:
    if sup_ports == ():
        return True
    if sub_ports == ():
        return False
    return set(sub_ports).issubset(set(sup_ports))


def _rule_covers(sup: CompiledScopeRule, sub: CompiledScopeRule) -> bool:
    """Return True iff every target/request matching sub is provably matched by sup."""
    if sup.scheme is not None and sup.scheme != sub.scheme:
        return False
    if not _ports_cover(sup.ports, sub.ports):
        return False
    if not _path_prefix_covers(sup.path_prefix, sub.path_prefix):
        return False
    return _host_pattern_covers(sup, sub)


def _is_ambiguous_uncovered_include(
    old_includes: Sequence[CompiledScopeRule],
    candidate: CompiledScopeRule,
) -> bool:
    """Detect complex overlapping/cross-kind/union diffs that must fail closed as 'ambiguous'."""
    if not old_includes:
        return False

    # Cross-kind replacement (hostname <-> IP/CIDR) cannot be proven subset without DNS.
    if candidate.kind == "ip_cidr":
        if any(o.kind in {"exact_host", "wildcard_subdomain"} for o in old_includes):
            return True
    else:
        if any(o.kind == "ip_cidr" for o in old_includes):
            return True

    # IP CIDR union or partial overlap against multiple old CIDRs.
    if candidate.kind == "ip_cidr" and candidate.network is not None:
        overlapping = [
            o
            for o in old_includes
            if o.kind == "ip_cidr" and o.network is not None and o.network.version == candidate.network.version and o.network.overlaps(candidate.network)
        ]
        if len(overlapping) >= 2:
            # Merging >=2 CIDRs (e.g. /25 + /25 -> /24) is ambiguous -> fail closed.
            try:
                collapsed = list(ipaddress.collapse_addresses([o.network for o in overlapping if o.network is not None]))
                if any(candidate.network.subnet_of(net) for net in collapsed):
                    return True
            except TypeError:
                return True
            return True
        if len(overlapping) == 1:
            o = overlapping[0]
            assert o.network is not None
            if not o.network.subnet_of(candidate.network) and not candidate.network.subnet_of(o.network):
                return True

    # Merging port sets across multiple rules matching the same host/scheme/path.
    same_host_scheme = [
        o
        for o in old_includes
        if _host_pattern_covers(o, candidate)
        and (o.scheme is None or o.scheme == candidate.scheme)
        and _path_prefix_covers(o.path_prefix, candidate.path_prefix)
    ]
    if len(same_host_scheme) >= 2:
        union_ports: set[int] = set()
        for o in same_host_scheme:
            if o.ports == ():
                return True
            union_ports.update(o.ports)
        if candidate.ports and set(candidate.ports).issubset(union_ports):
            return True

    return False


def _is_ambiguous_uncovered_exclude(
    new_excludes: Sequence[CompiledScopeRule],
    old_exc: CompiledScopeRule,
) -> bool:
    """Detect split/partially-overlapping exclude replacements (still invalidates authz)."""
    overlapping = 0
    for ne in new_excludes:
        same_kind_overlap = False
        if old_exc.kind == "ip_cidr" and ne.kind == "ip_cidr" and old_exc.network and ne.network:
            same_kind_overlap = old_exc.network.version == ne.network.version and old_exc.network.overlaps(ne.network)
        elif old_exc.kind != "ip_cidr" and ne.kind != "ip_cidr":
            same_kind_overlap = _host_pattern_covers(old_exc, ne) or _host_pattern_covers(ne, old_exc)
        if same_kind_overlap:
            overlapping += 1
    return overlapping >= 2


def _lab_covers(sup: LabTargetEntry, sub: LabTargetEntry) -> bool:
    if sup.cidr.version != sub.cidr.version:
        return False
    if not sub.cidr.subnet_of(sup.cidr):
        return False
    if not sub.ports.issubset(sup.ports):
        return False
    if _norm_utc(sub.expires_at) > _norm_utc(sup.expires_at):
        return False
    return True


def _is_ambiguous_uncovered_lab(old_labs: Sequence[LabTargetEntry], candidate: LabTargetEntry) -> bool:
    overlapping = [
        o for o in old_labs if o.cidr.version == candidate.cidr.version and o.cidr.overlaps(candidate.cidr)
    ]
    if len(overlapping) >= 2:
        return True
    return False


def classify_scope_change(
    old_rules: Sequence[ScopeRule | CompiledScopeRule],
    new_rules: Sequence[ScopeRule | CompiledScopeRule],
    old_lab_targets: Sequence[LabTargetEntry] = (),
    new_lab_targets: Sequence[LabTargetEntry] = (),
) -> ScopeChangeClassification:
    """Classify a scope + lab-target update fail-closed as unchanged/tightening/widening/ambiguous."""
    old_compiled = [r if isinstance(r, CompiledScopeRule) else compile_scope_rule(r) for r in old_rules]
    new_compiled = [r if isinstance(r, CompiledScopeRule) else compile_scope_rule(r) for r in new_rules]

    old_hash = compute_scope_hash(old_compiled, old_lab_targets)
    new_hash = compute_scope_hash(new_compiled, new_lab_targets)

    old_inc_map = {_rule_key(r): r for r in old_compiled if r.effect == "include"}
    new_inc_map = {_rule_key(r): r for r in new_compiled if r.effect == "include"}
    old_exc_map = {_rule_key(r): r for r in old_compiled if r.effect == "exclude"}
    new_exc_map = {_rule_key(r): r for r in new_compiled if r.effect == "exclude"}

    added_includes = tuple(_rule_dict(new_inc_map[k]) for k in sorted(new_inc_map.keys() - old_inc_map.keys()))
    removed_includes = tuple(_rule_dict(old_inc_map[k]) for k in sorted(old_inc_map.keys() - new_inc_map.keys()))
    added_excludes = tuple(_rule_dict(new_exc_map[k]) for k in sorted(new_exc_map.keys() - old_exc_map.keys()))
    removed_excludes = tuple(_rule_dict(old_exc_map[k]) for k in sorted(old_exc_map.keys() - new_exc_map.keys()))

    old_lab_by_id = {lt.entry_id: lt for lt in old_lab_targets}
    new_lab_by_id = {lt.entry_id: lt for lt in new_lab_targets}

    added_labs_list: list[dict[str, Any]] = []
    removed_labs_list: list[dict[str, Any]] = []
    modified_labs_list: list[dict[str, Any]] = []

    for eid in sorted(new_lab_by_id.keys() - old_lab_by_id.keys()):
        added_labs_list.append(_lab_dict(new_lab_by_id[eid]))
    for eid in sorted(old_lab_by_id.keys() - new_lab_by_id.keys()):
        removed_labs_list.append(_lab_dict(old_lab_by_id[eid]))
    for eid in sorted(old_lab_by_id.keys() & new_lab_by_id.keys()):
        if _lab_spec_key(old_lab_by_id[eid]) != _lab_spec_key(new_lab_by_id[eid]):
            modified_labs_list.append({"before": _lab_dict(old_lab_by_id[eid]), "after": _lab_dict(new_lab_by_id[eid])})

    old_includes = list(old_inc_map.values())
    new_includes = list(new_inc_map.values())
    old_excludes = list(old_exc_map.values())
    new_excludes = list(new_exc_map.values())

    rules_changed = bool(added_includes or removed_includes or added_excludes or removed_excludes)
    labs_changed = bool(added_labs_list or removed_labs_list or modified_labs_list)

    if not rules_changed and not labs_changed and old_hash == new_hash:
        return ScopeChangeClassification(
            classification="unchanged",
            invalidates_authorizations=False,
            old_scope_hash=old_hash,
            new_scope_hash=new_hash,
            reasons=(),
            added_includes=(),
            removed_includes=(),
            added_excludes=(),
            removed_excludes=(),
            added_lab_targets=(),
            removed_lab_targets=(),
            modified_lab_targets=(),
        )

    reasons: list[str] = []
    saw_ambiguous = False
    saw_widening = False

    # 1. Every new include rule must be provably covered by at least one single old include rule.
    for k in sorted(new_inc_map.keys() - old_inc_map.keys()):
        nr = new_inc_map[k]
        if not any(_rule_covers(orr, nr) for orr in old_includes):
            if _is_ambiguous_uncovered_include(old_includes, nr):
                saw_ambiguous = True
                reasons.append(f"AMBIGUOUS_INCLUDE:{nr.normalized_pattern}")
            else:
                saw_widening = True
                reasons.append(f"WIDENED_INCLUDE:{nr.normalized_pattern}")

    # 2. Every old exclude rule must remain provably covered by at least one single new exclude rule.
    for k in sorted(old_exc_map.keys() - new_exc_map.keys()):
        oe = old_exc_map[k]
        if not any(_rule_covers(ne, oe) for ne in new_excludes):
            if _is_ambiguous_uncovered_exclude(new_excludes, oe):
                saw_ambiguous = True
                reasons.append(f"AMBIGUOUS_EXCLUDE:{oe.normalized_pattern}")
            else:
                saw_widening = True
                reasons.append(f"REMOVED_OR_WEAKENED_EXCLUDE:{oe.normalized_pattern}")

    # 3. Every active new lab target must be provably covered by at least one single old active lab target.
    for lt in sorted(new_lab_targets, key=lambda e: e.entry_id):
        if not any(_lab_covers(old_lt, lt) for old_lt in old_lab_targets):
            if _is_ambiguous_uncovered_lab(old_lab_targets, lt):
                saw_ambiguous = True
                reasons.append(f"AMBIGUOUS_LAB_TARGET:{lt.cidr}")
            else:
                saw_widening = True
                reasons.append(f"WIDENED_OR_ADDED_LAB_TARGET:{lt.cidr}")

    if saw_ambiguous:
        cls: Classification = "ambiguous"
        invalidates = True
    elif saw_widening:
        cls = "widening"
        invalidates = True
    else:
        cls = "tightening"
        invalidates = False
        if removed_includes:
            reasons.append("REMOVED_OR_NARROWED_INCLUDE")
        if added_excludes:
            reasons.append("ADDED_EXCLUDE")
        if removed_labs_list or modified_labs_list:
            reasons.append("REMOVED_OR_NARROWED_LAB_TARGET")
        if not reasons:
            reasons.append("CANONICAL_SCOPE_UPDATED")

    return ScopeChangeClassification(
        classification=cls,
        invalidates_authorizations=invalidates,
        old_scope_hash=old_hash,
        new_scope_hash=new_hash,
        reasons=tuple(reasons),
        added_includes=added_includes,
        removed_includes=removed_includes,
        added_excludes=added_excludes,
        removed_excludes=removed_excludes,
        added_lab_targets=tuple(added_labs_list),
        removed_lab_targets=tuple(removed_labs_list),
        modified_lab_targets=tuple(modified_labs_list),
    )
