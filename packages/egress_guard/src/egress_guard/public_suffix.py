"""Pinned offline Public Suffix List (PSL) loader and wildcard-suffix validator.

Uses a vendored MPL-2.0 snapshot of public_suffix_list.dat verified by SHA-256 at load time
with zero runtime network access. Any missing, unreadable, or tampered list fails closed.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from egress_guard.errors import ScopeViolationError

PUBLIC_SUFFIX_LIST_PATH = Path(__file__).resolve().parent / "data" / "public_suffix_list.dat"
PUBLIC_SUFFIX_LIST_SHA256 = "02074b85e6f1454055b82aa7812bcea05f6afd9076e9a60ae1eb30ad61a26881"


@dataclass(frozen=True, slots=True)
class PublicSuffixData:
    exact: frozenset[str]
    wildcards: frozenset[str]
    exceptions: frozenset[str]
    sha256: str


def _to_ascii_domain(raw: str) -> str:
    labels = []
    for lbl in raw.split("."):
        if all(ord(c) < 128 for c in lbl):
            labels.append(lbl.lower())
        else:
            labels.append(lbl.encode("idna").decode("ascii").lower())
    return ".".join(labels)


def load_public_suffix_list(
    path: Path | None = None,
    *,
    expected_sha256: str | None = PUBLIC_SUFFIX_LIST_SHA256,
) -> PublicSuffixData:
    """Load and verify the pinned offline Public Suffix List file (fail-closed)."""
    target = path or PUBLIC_SUFFIX_LIST_PATH
    try:
        raw_bytes = target.read_bytes()
    except OSError as exc:
        raise ScopeViolationError("Pinned offline public suffix list is missing or unreadable.") from exc

    digest = hashlib.sha256(raw_bytes).hexdigest()
    if expected_sha256 is not None and digest != expected_sha256:
        raise ScopeViolationError("Pinned offline public suffix list integrity check failed.")

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ScopeViolationError("Pinned offline public suffix list is corrupt.") from exc

    exact: set[str] = set()
    wildcards: set[str] = set()
    exceptions: set[str] = set()

    for line in text.splitlines():
        entry = line.strip()
        if not entry or entry.startswith("//"):
            continue
        if entry.startswith("!"):
            exceptions.add(_to_ascii_domain(entry[1:].rstrip(".")))
        elif entry.startswith("*."):
            wildcards.add(_to_ascii_domain(entry[2:].rstrip(".")))
        else:
            exact.add(_to_ascii_domain(entry.rstrip(".")))

    if not exact:
        raise ScopeViolationError("Pinned offline public suffix list is empty.")

    return PublicSuffixData(
        exact=frozenset(exact),
        wildcards=frozenset(wildcards),
        exceptions=frozenset(exceptions),
        sha256=digest,
    )


@lru_cache(maxsize=1)
def _default_psl() -> PublicSuffixData:
    return load_public_suffix_list()


def is_public_suffix(domain: str, *, psl: PublicSuffixData | None = None) -> bool:
    """Return True if `domain` is a public suffix (ICANN or PRIVATE) or single-label TLD.

    Implements PSL exact, wildcard (`*.x`), and exception (`!x`) precedence.
    """
    if not isinstance(domain, str):
        return True
    norm = domain.lower().rstrip(".")
    if not norm or norm != norm.strip() or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in norm):
        return True
    labels = norm.split(".")
    if len(labels) < 2 or any(not lbl for lbl in labels):
        return True

    data = psl if psl is not None else _default_psl()
    if norm in data.exceptions:
        return False
    if norm in data.exact:
        return True
    parent = norm.split(".", 1)[1]
    if parent in data.wildcards:
        return True
    return False
