"""Deterministic fail-closed scope rule compilation, evaluation, and scope hashing."""

from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import dataclass
from datetime import timezone
from typing import Literal, Sequence

from egress_guard.canonicalize import ALLOWED_SCHEMES, CanonicalUrl, canonicalize_host, canonicalize_path
from egress_guard.errors import InvalidUrlError, ScopeViolationError
from egress_guard.ip_policy import IPNetwork, LabTargetEntry, unwrap_embedded_ips
from egress_guard.public_suffix import is_public_suffix

DEFAULT_INCLUDE_PORTS = (80, 443)


@dataclass(frozen=True, slots=True)
class ScopeRule:
    rule_id: str
    effect: Literal["include", "exclude"]
    host_pattern: str
    scheme: str | None = None
    ports: tuple[int, ...] = ()
    path_prefix: str = "/"


@dataclass(frozen=True, slots=True)
class CompiledScopeRule:
    rule_id: str
    effect: Literal["include", "exclude"]
    kind: Literal["exact_host", "wildcard_subdomain", "ip_cidr"]
    normalized_pattern: str
    base_domain: str | None
    network: IPNetwork | None
    scheme: str | None
    ports: tuple[int, ...]
    path_prefix: str


@dataclass(frozen=True, slots=True)
class ScopeDecision:
    allowed: bool
    matched_rule_id: str | None
    reason_code: str


def exact_punycode_hosts(rules: Sequence[ScopeRule | CompiledScopeRule]) -> frozenset[str]:
    """Return exact non-wildcard punycode hostnames explicitly permitted by include rules."""
    hosts: set[str] = set()
    for r in rules:
        if isinstance(r, CompiledScopeRule):
            if r.effect == "include" and r.kind == "exact_host" and "xn--" in r.normalized_pattern:
                hosts.add(r.normalized_pattern)
        elif r.effect == "include" and isinstance(r.host_pattern, str):
            if r.host_pattern != r.host_pattern.strip():
                continue
            raw = r.host_pattern.lower().rstrip(".")
            if raw and "*" not in raw and "/" not in raw and "xn--" in raw:
                hosts.add(raw)
    return frozenset(hosts)


def compile_scope_rule(rule: ScopeRule) -> CompiledScopeRule:
    """Strictly validate and compile a single include/exclude scope rule; reject ambiguous wildcards."""
    if not isinstance(rule.rule_id, str) or not rule.rule_id.strip():
        raise ScopeViolationError("Scope rule must have a non-empty rule_id.")
    if rule.effect not in {"include", "exclude"}:
        raise ScopeViolationError("Scope rule effect must be 'include' or 'exclude'.")

    norm_scheme: str | None = None
    if rule.scheme is not None:
        if not isinstance(rule.scheme, str) or rule.scheme != rule.scheme.strip():
            raise ScopeViolationError("Scope rule scheme must not contain leading or trailing whitespace.")
        norm_scheme = rule.scheme.lower()
        if norm_scheme not in ALLOWED_SCHEMES:
            raise ScopeViolationError("Scope rule scheme is not allowed.")

    if not isinstance(rule.ports, (tuple, list)):
        raise ScopeViolationError("Scope rule ports must be a sequence of integers.")
    port_set: set[int] = set()
    for p in rule.ports:
        if not isinstance(p, int) or isinstance(p, bool) or not (1 <= p <= 65535):
            raise ScopeViolationError("Scope rule ports must be integers in 1-65535.")
        port_set.add(p)
    # Exclude rules with empty ports match ALL ports; include rules default to standard 80/443 only.
    norm_ports = tuple(sorted(port_set)) if port_set else (() if rule.effect == "exclude" else DEFAULT_INCLUDE_PORTS)

    try:
        norm_path = canonicalize_path(rule.path_prefix)
    except InvalidUrlError as exc:
        raise ScopeViolationError(f"Invalid scope rule path_prefix: {exc.message}") from exc

    if not isinstance(rule.host_pattern, str) or not rule.host_pattern:
        raise ScopeViolationError("Scope rule host_pattern must not be empty.")
    if rule.host_pattern != rule.host_pattern.strip() or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in rule.host_pattern):
        raise ScopeViolationError("Scope rule host_pattern must not contain whitespace or control characters.")
    raw_pattern = rule.host_pattern

    # Handle anchored subdomain wildcard (*.example.com).
    if "*" in raw_pattern:
        if not raw_pattern.startswith("*.") or raw_pattern.count("*") != 1:
            raise ScopeViolationError("Only anchored leading subdomain wildcards ('*.example.com') are allowed.")
        suffix = raw_pattern[2:]
        try:
            canon_base, is_ip, _, _ = canonicalize_host(suffix, allow_bracketed_ipv6=False)
        except InvalidUrlError as exc:
            raise ScopeViolationError(f"Invalid wildcard domain pattern: {exc.message}") from exc
        if is_ip:
            raise ScopeViolationError("Wildcard IP patterns are forbidden.")
        labels = canon_base.split(".")
        if len(labels) < 2:
            raise ScopeViolationError("Single-label TLD wildcard patterns (e.g., '*.com') are forbidden.")
        if is_public_suffix(canon_base):
            raise ScopeViolationError(f"Wildcard patterns on public suffixes (e.g., '*.{canon_base}') are forbidden.")
        return CompiledScopeRule(
            rule_id=rule.rule_id.strip(),
            effect=rule.effect,
            kind="wildcard_subdomain",
            normalized_pattern=f"*.{canon_base}",
            base_domain=canon_base,
            network=None,
            scheme=norm_scheme,
            ports=norm_ports,
            path_prefix=norm_path,
        )

    # Handle CIDR or exact IP literal.
    if "/" in raw_pattern:
        try:
            net = ipaddress.ip_network(raw_pattern, strict=True)
        except ValueError as exc:
            raise ScopeViolationError("Invalid IP/CIDR scope rule pattern.") from exc
        if net.prefixlen == 0:
            raise ScopeViolationError("Global /0 CIDR scope rules are forbidden.")
        return CompiledScopeRule(
            rule_id=rule.rule_id.strip(),
            effect=rule.effect,
            kind="ip_cidr",
            normalized_pattern=str(net),
            base_domain=None,
            network=net,
            scheme=norm_scheme,
            ports=norm_ports,
            path_prefix=norm_path,
        )

    raw_exact_puny = frozenset({raw_pattern.lower().rstrip(".")}) if "xn--" in raw_pattern.lower() else frozenset()
    try:
        canon_host, is_ip, ip_ver, _ = canonicalize_host(
            raw_pattern,
            allow_bracketed_ipv6=True,
            allowed_punycode_hosts=raw_exact_puny,
        )
    except InvalidUrlError:
        # Allow unbracketed canonical IPv6 literals in scope rules (e.g. "2001:db8::1").
        if ":" in raw_pattern and "%" not in raw_pattern:
            try:
                ip6 = ipaddress.IPv6Address(raw_pattern)
            except ValueError as exc:
                raise ScopeViolationError("Invalid host_pattern in scope rule.") from exc
            net6 = ipaddress.ip_network(f"{ip6}/128", strict=True)
            return CompiledScopeRule(
                rule_id=rule.rule_id.strip(),
                effect=rule.effect,
                kind="ip_cidr",
                normalized_pattern=str(net6),
                base_domain=None,
                network=net6,
                scheme=norm_scheme,
                ports=norm_ports,
                path_prefix=norm_path,
            )
        raise ScopeViolationError("Invalid or ambiguous host_pattern in scope rule.")

    if is_ip:
        prefix = 32 if ip_ver == 4 else 128
        net_single = ipaddress.ip_network(f"{canon_host}/{prefix}", strict=True)
        return CompiledScopeRule(
            rule_id=rule.rule_id.strip(),
            effect=rule.effect,
            kind="ip_cidr",
            normalized_pattern=str(net_single),
            base_domain=None,
            network=net_single,
            scheme=norm_scheme,
            ports=norm_ports,
            path_prefix=norm_path,
        )

    return CompiledScopeRule(
        rule_id=rule.rule_id.strip(),
        effect=rule.effect,
        kind="exact_host",
        normalized_pattern=canon_host,
        base_domain=canon_host,
        network=None,
        scheme=norm_scheme,
        ports=norm_ports,
        path_prefix=norm_path,
    )


def _path_matches_prefix(path: str, prefix: str) -> bool:
    if prefix == "/":
        return path.startswith("/")
    if prefix.endswith("/"):
        return path.startswith(prefix)
    return path == prefix or path.startswith(prefix + "/")


def _matches_rule(
    rule: CompiledScopeRule,
    url: CanonicalUrl,
    resolved_ips: Sequence[ipaddress.IPv4Address | ipaddress.IPv6Address],
) -> bool:
    if rule.scheme is not None and rule.scheme != url.scheme:
        return False
    if rule.ports and url.port not in rule.ports:
        return False
    if not _path_matches_prefix(url.path, rule.path_prefix):
        return False

    if rule.kind == "exact_host":
        return not url.is_ip_literal and url.host == rule.normalized_pattern
    if rule.kind == "wildcard_subdomain":
        assert rule.base_domain is not None
        if url.is_ip_literal:
            return False
        # Strictly subdomain match only: api.example.com matches *.example.com;
        # example.com, example.com.evil.com, and notexample.com do NOT.
        return url.host.endswith("." + rule.base_domain)
    if rule.kind == "ip_cidr":
        assert rule.network is not None
        if url.is_ip_literal:
            url_ip = ipaddress.ip_address(url.host)
            if rule.effect == "exclude":
                return any(
                    cand.version == rule.network.version and cand in rule.network
                    for cand in unwrap_embedded_ips(url_ip)
                )
            return url_ip.version == rule.network.version and url_ip in rule.network
        if rule.effect == "exclude":
            return any(
                cand.version == rule.network.version and cand in rule.network
                for ip in resolved_ips
                for cand in unwrap_embedded_ips(ip)
            )
        if resolved_ips:
            return all(ip.version == rule.network.version and ip in rule.network for ip in resolved_ips)
        return False
    return False


def _evaluate_single_url_scope(
    url: CanonicalUrl,
    compiled: Sequence[CompiledScopeRule],
    parsed_ips: Sequence[ipaddress.IPv4Address | ipaddress.IPv6Address],
) -> ScopeDecision:
    # Pass 1: excludes ALWAYS override includes.
    for rule in compiled:
        if rule.effect == "exclude" and _matches_rule(rule, url, parsed_ips):
            raise ScopeViolationError(f"Target excluded by scope rule '{rule.rule_id}'.")

    # Pass 2: at least one include rule must match.
    for rule in compiled:
        if rule.effect == "include" and _matches_rule(rule, url, parsed_ips):
            return ScopeDecision(allowed=True, matched_rule_id=rule.rule_id, reason_code="ALLOWED")

    raise ScopeViolationError("Target does not match any project include rule.")


def evaluate_scope(
    url: CanonicalUrl,
    rules: Sequence[ScopeRule | CompiledScopeRule],
    *,
    resolved_ips: Sequence[str] = (),
) -> ScopeDecision:
    """Evaluate canonical URL (and resolved IPs) against scope rules; excludes always win.

    When `url` carries encoded traversal testing paths (`url.traversal_check_paths`),
    EVERY pre-traversal prefix, intermediate resolved stack path, and final normalized
    path MUST pass exclude and include rules unambiguously; otherwise access is denied.
    """
    if not rules:
        raise ScopeViolationError("Project has no scope rules configured.")

    compiled = [r if isinstance(r, CompiledScopeRule) else compile_scope_rule(r) for r in rules]
    parsed_ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for raw_ip in resolved_ips:
        try:
            parsed_ips.append(ipaddress.ip_address(raw_ip))
        except ValueError as exc:
            raise ScopeViolationError("Invalid resolved IP passed to scope evaluator.") from exc

    final_decision = _evaluate_single_url_scope(url, compiled, parsed_ips)

    for candidate_path in url.traversal_check_paths:
        if candidate_path == url.path:
            continue
        candidate_url = CanonicalUrl(
            scheme=url.scheme,
            host=url.host,
            port=url.port,
            path=candidate_path,
            query=url.query,
            is_ip_literal=url.is_ip_literal,
            ip_version=url.ip_version,
            had_trailing_dot=url.had_trailing_dot,
        )
        _evaluate_single_url_scope(candidate_url, compiled, parsed_ips)

    return final_decision


def compute_scope_hash(
    rules: Sequence[ScopeRule | CompiledScopeRule],
    lab_targets: Sequence[LabTargetEntry] = (),
) -> str:
    """Produce deterministic SHA-256 hash of canonicalized scope rules and bound lab targets."""
    compiled = [r if isinstance(r, CompiledScopeRule) else compile_scope_rule(r) for r in rules]
    rule_items = sorted(
        [
            {
                "effect": r.effect,
                "kind": r.kind,
                "pattern": r.normalized_pattern,
                "scheme": r.scheme,
                "ports": list(r.ports),
                "path_prefix": r.path_prefix,
            }
            for r in compiled
        ],
        key=lambda d: json.dumps(d, sort_keys=True, separators=(",", ":")),
    )
    lab_items = sorted(
        [
            {
                "entry_id": lt.entry_id,
                "cidr": str(lt.cidr),
                "ports": sorted(lt.ports),
                "expires_at": (
                    lt.expires_at.astimezone(timezone.utc)
                    if lt.expires_at.tzinfo is not None
                    else lt.expires_at.replace(tzinfo=timezone.utc)
                ).isoformat(),
            }
            for lt in lab_targets
        ],
        key=lambda d: json.dumps(d, sort_keys=True, separators=(",", ":")),
    )
    canonical = json.dumps(
        {"rules": rule_items, "lab_targets": lab_items},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()
