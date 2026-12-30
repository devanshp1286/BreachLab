"""Strict deny-by-default URL, host, port, path, and header/authority canonicalization."""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from typing import Sequence

from egress_guard.errors import HeaderIntegrityError, InvalidUrlError

ALLOWED_SCHEMES = frozenset({"http", "https", "ws", "wss"})
DEFAULT_PORTS = {"http": 80, "ws": 80, "https": 443, "wss": 443}
MAX_URL_LENGTH = 8192
MAX_HOST_LENGTH = 253
MAX_LABEL_LENGTH = 63

_SCHEME_PREFIX_RE = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://")
_ASCII_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_STRICT_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}\Z")
_STRICT_HEX2_RE = re.compile(r"^[0-9A-Fa-f]{2}\Z")
_DOUBLE_PCT_RE = re.compile(r"%25[0-9A-Fa-f]{2}", re.IGNORECASE)
_ENCODED_SLASH_RE = re.compile(r"%2f", re.IGNORECASE)
_ENCODED_BACKSLASH_RE = re.compile(r"%5c", re.IGNORECASE)
_ENCODED_DOT_RE = re.compile(r"%2e", re.IGNORECASE)
_OBFUSCATED_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)\Z", re.IGNORECASE)
_CANONICAL_OCTET_RE = re.compile(r"^(?:0|[1-9][0-9]{0,2})\Z")
_ALLOWED_QUERY_BAD_ENC = re.compile(r"%(?:00|0d|0a)", re.IGNORECASE)
_ENCODED_SEMICOLON_RE = re.compile(r"%3b", re.IGNORECASE)
_CONTENT_LEN_RE = re.compile(r"^[0-9]+\Z")
_HTTP_METHOD_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,32}\Z")
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")
_UNRESERVED_BYTES = frozenset(
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_~"
)


@dataclass(frozen=True, slots=True)
class CanonicalUrl:
    scheme: str
    host: str
    port: int
    path: str
    query: str
    is_ip_literal: bool
    ip_version: int | None
    had_trailing_dot: bool
    raw_path: str | None = None
    traversal_check_paths: tuple[str, ...] = ()

    @property
    def wire_path(self) -> str:
        """Return original bytes-equivalent path ONLY when encoded traversal passed scope dual-check."""
        return self.raw_path if self.raw_path is not None else self.path

    @property
    def origin(self) -> tuple[str, str, int]:
        return (self.scheme, self.host, self.port)

    @property
    def formatted_authority(self) -> str:
        host_part = f"[{self.host}]" if self.ip_version == 6 else self.host
        return f"{host_part}:{self.port}"

    def to_url_string(self) -> str:
        q = f"?{self.query}" if self.query else ""
        return f"{self.scheme}://{self.formatted_authority}{self.path}{q}"


def _reject_invisible_or_control(text: str, *, field_name: str, allow_space: bool = False) -> None:
    for ch in text:
        code = ord(ch)
        if allow_space and code == 0x20:
            continue
        if code <= 0x20 or code == 0x7F:
            raise InvalidUrlError("URL_AMBIGUOUS", f"{field_name} contains a forbidden whitespace or control character.")
        cat = unicodedata.category(ch)
        if cat in {"Cc", "Cf", "Cs", "Zl", "Zp", "Zs"}:
            raise InvalidUrlError("URL_AMBIGUOUS", f"{field_name} contains a forbidden invisible, space, or format character.")


def _reject_invalid_percent_escapes(text: str, *, field_name: str) -> None:
    idx = 0
    length = len(text)
    while idx < length:
        if text[idx] == "%":
            if idx + 2 >= length or not _STRICT_HEX2_RE.fullmatch(text[idx + 1 : idx + 3]):
                raise InvalidUrlError("URL_AMBIGUOUS", f"{field_name} contains a malformed percent-escape.")
            idx += 3
        else:
            idx += 1
    if _DOUBLE_PCT_RE.search(text):
        raise InvalidUrlError("URL_AMBIGUOUS", f"{field_name} contains forbidden double percent-encoding.")


def _detect_script_bucket(ch: str) -> str:
    name = unicodedata.name(ch, "")
    if "LATIN" in name:
        return "LATIN"
    if "CYRILLIC" in name:
        return "CYRILLIC"
    if "GREEK" in name:
        return "GREEK"
    if "HEBREW" in name:
        return "HEBREW"
    if "ARABIC" in name:
        return "ARABIC"
    if "CJK" in name or "HIRAGANA" in name or "KATAKANA" in name or "HANGUL" in name:
        return "CJK"
    if ch.isdigit() or ch == "-":
        return "COMMON"
    return "OTHER"


def _check_unicode_and_punycode_label(label: str, *, full_host: str, allowed_punycode_hosts: frozenset[str]) -> None:
    if any(ord(c) > 127 for c in label):
        raise InvalidUrlError("UNICODE_HOST_FORBIDDEN", "Non-ASCII Unicode characters are forbidden in hostnames.")
    if label.startswith("xn--"):
        try:
            decoded = label.encode("ascii").decode("idna")
        except UnicodeError as exc:
            raise InvalidUrlError("UNICODE_HOST_FORBIDDEN", "Malformed punycode hostname label.") from exc
        if not decoded or unicodedata.normalize("NFKC", decoded) != decoded:
            raise InvalidUrlError("UNICODE_HOST_FORBIDDEN", "Ambiguous punycode hostname label rejected.")
        for ch in decoded:
            cat = unicodedata.category(ch)
            if cat in {"Cc", "Cf", "Cs", "Mn", "Mc", "Me", "So", "Sk"}:
                raise InvalidUrlError("UNICODE_HOST_FORBIDDEN", "Forbidden Unicode character in punycode label.")
        # Deny ALL punycode hosts unless that exact canonical hostname is explicitly in scope.
        if full_host not in allowed_punycode_hosts:
            raise InvalidUrlError(
                "UNICODE_HOST_FORBIDDEN",
                "Punycode hostnames are denied unless that exact host is explicitly in scope.",
            )


def _parse_ipv4_or_reject_obfuscated(host: str) -> str | None:
    """Return canonical IPv4 string if strictly valid dotted-quad; raise if obfuscated IP; else None."""
    labels = host.split(".")
    # Canonical dotted-quad: exactly 4 labels, each decimal 0..255 with no leading zeros.
    if len(labels) == 4 and all(_CANONICAL_OCTET_RE.fullmatch(lbl) for lbl in labels):
        vals = [int(lbl, 10) for lbl in labels]
        if all(0 <= v <= 255 for v in vals):
            return str(ipaddress.IPv4Address(host))
        raise InvalidUrlError("OBFUSCATED_IP_FORBIDDEN", "Out-of-range IPv4 literal rejected.")

    # Reject single-integer decimal/hex/octal IPs, shorthand 127.1 / 127.0.1, dotted octal/hex,
    # or any hostname whose trailing label is purely numeric / hex (never a valid public TLD).
    if all(_OBFUSCATED_LABEL_RE.fullmatch(lbl) for lbl in labels):
        raise InvalidUrlError("OBFUSCATED_IP_FORBIDDEN", "Obfuscated or non-canonical IP literal rejected.")
    if labels and _OBFUSCATED_LABEL_RE.fullmatch(labels[-1]):
        raise InvalidUrlError("OBFUSCATED_IP_FORBIDDEN", "Ambiguous numeric/hex final hostname label rejected.")
    return None


def canonicalize_host(
    raw_host: str,
    *,
    allow_bracketed_ipv6: bool = True,
    allowed_punycode_hosts: frozenset[str] = frozenset(),
) -> tuple[str, bool, int | None, bool]:
    """Validate and canonicalize a hostname or IP literal.

    Returns (canonical_host, is_ip_literal, ip_version, had_trailing_dot).
    """
    if not isinstance(raw_host, str) or not raw_host:
        raise InvalidUrlError("URL_AMBIGUOUS", "Host must not be empty.")
    _reject_invisible_or_control(raw_host, field_name="Host")
    if any(ch.isspace() for ch in raw_host):
        raise InvalidUrlError("URL_AMBIGUOUS", "Host contains whitespace.")
    if any(ch in raw_host for ch in ("@", "\\", "/", "?", "#", ";", ",", "%")):
        if "@" in raw_host:
            raise InvalidUrlError("URL_USERINFO_FORBIDDEN", "Userinfo or '@' character in host is forbidden.")
        raise InvalidUrlError("URL_AMBIGUOUS", "Host contains forbidden delimiter or encoding.")

    # Check non-ASCII BEFORE lowercasing (prevents Kelvin sign U+212A -> 'k' folding, etc.).
    if any(ord(c) > 127 for c in raw_host):
        raise InvalidUrlError("UNICODE_HOST_FORBIDDEN", "Non-ASCII Unicode characters are forbidden in hostnames.")

    if raw_host.startswith("[") or raw_host.endswith("]"):
        if not allow_bracketed_ipv6 or not (raw_host.startswith("[") and raw_host.endswith("]")):
            raise InvalidUrlError("URL_AMBIGUOUS", "Malformed IPv6 bracket notation.")
        inner = raw_host[1:-1]
        if not inner or "%" in inner or " " in inner:
            raise InvalidUrlError("URL_AMBIGUOUS", "Invalid IPv6 literal or zone identifier.")
        try:
            ip6 = ipaddress.IPv6Address(inner)
        except ValueError as exc:
            raise InvalidUrlError("URL_AMBIGUOUS", "Invalid IPv6 address literal.") from exc
        return (str(ip6), True, 6, False)

    lowered = raw_host.lower()
    if ":" in lowered:
        raise InvalidUrlError("URL_AMBIGUOUS", "Unbracketed colon in host is forbidden.")

    had_trailing_dot = False
    if lowered.endswith(".."):
        raise InvalidUrlError("URL_AMBIGUOUS", "Multiple trailing dots in hostname are forbidden.")
    if lowered.endswith("."):
        had_trailing_dot = True
        lowered = lowered[:-1]

    if not lowered or lowered.startswith(".") or ".." in lowered:
        raise InvalidUrlError("URL_AMBIGUOUS", "Empty or malformed hostname label.")
    if len(lowered) > MAX_HOST_LENGTH:
        raise InvalidUrlError("URL_AMBIGUOUS", "Hostname exceeds maximum length.")

    ipv4 = _parse_ipv4_or_reject_obfuscated(lowered)
    if ipv4 is not None:
        if had_trailing_dot:
            raise InvalidUrlError("URL_AMBIGUOUS", "Trailing dot on an IPv4 literal is forbidden.")
        return (ipv4, True, 4, False)

    allowed_norm = frozenset(h.strip().lower().rstrip(".") for h in allowed_punycode_hosts if h)
    labels = lowered.split(".")
    for lbl in labels:
        if len(lbl) > MAX_LABEL_LENGTH or not _ASCII_LABEL_RE.fullmatch(lbl):
            raise InvalidUrlError("URL_AMBIGUOUS", "Invalid hostname label syntax.")
        _check_unicode_and_punycode_label(lbl, full_host=lowered, allowed_punycode_hosts=allowed_norm)

    return (lowered, False, None, had_trailing_dot)


def _parse_port(port_str: str) -> int:
    if not _STRICT_PORT_RE.fullmatch(port_str):
        raise InvalidUrlError("URL_AMBIGUOUS", "Invalid port specification.")
    port = int(port_str, 10)
    if not (1 <= port <= 65535):
        raise InvalidUrlError("URL_AMBIGUOUS", "Port must be between 1 and 65535.")
    return port


def _split_host_and_port(
    authority: str,
    *,
    scheme: str,
    allowed_punycode_hosts: frozenset[str] = frozenset(),
) -> tuple[str, bool, int | None, bool, int]:
    if not authority:
        raise InvalidUrlError("URL_AMBIGUOUS", "URL authority must not be empty.")
    if "@" in authority:
        raise InvalidUrlError("URL_USERINFO_FORBIDDEN", "URL userinfo ('@') is strictly forbidden.")
    if "%" in authority:
        raise InvalidUrlError("URL_AMBIGUOUS", "Percent-encoding inside URL authority is forbidden.")
    if any(ch in authority for ch in ("\\", ";", ",")) or any(ch.isspace() for ch in authority):
        raise InvalidUrlError("URL_AMBIGUOUS", "Forbidden character inside URL authority.")
    if any(ord(c) > 127 for c in authority):
        raise InvalidUrlError("UNICODE_HOST_FORBIDDEN", "Non-ASCII Unicode characters are forbidden in URL authority.")

    default_port = DEFAULT_PORTS[scheme]
    if authority.startswith("["):
        close_idx = authority.find("]")
        if close_idx == -1:
            raise InvalidUrlError("URL_AMBIGUOUS", "Unclosed IPv6 bracket in authority.")
        host_raw = authority[: close_idx + 1]
        rest = authority[close_idx + 1 :]
        if not rest:
            port = default_port
        elif rest.startswith(":"):
            port = _parse_port(rest[1:])
        else:
            raise InvalidUrlError("URL_AMBIGUOUS", "Unexpected characters after IPv6 literal.")
    else:
        colon_count = authority.count(":")
        if colon_count > 1:
            raise InvalidUrlError("URL_AMBIGUOUS", "Ambiguous multiple colons in URL authority.")
        if colon_count == 1:
            host_raw, port_raw = authority.split(":", 1)
            if not port_raw:
                raise InvalidUrlError("URL_AMBIGUOUS", "Empty port specification is forbidden.")
            port = _parse_port(port_raw)
        else:
            host_raw = authority
            port = default_port

    canon_host, is_ip, ip_ver, had_dot = canonicalize_host(host_raw, allowed_punycode_hosts=allowed_punycode_hosts)
    return canon_host, is_ip, ip_ver, had_dot, port


def _percent_decode_once(text: str) -> str:
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "%":
            out.append(chr(int(text[i + 1 : i + 3], 16)))
            i += 3
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _normalize_unreserved_percent_encoding(text: str) -> str:
    """Decode RFC 3986 unreserved percent-escapes (excluding '.', already forbidden)."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "%":
            val = int(text[i + 1 : i + 3], 16)
            if val in _UNRESERVED_BYTES:
                out.append(chr(val))
            else:
                out.append(text[i : i + 3].upper())
            i += 3
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def _parse_path_with_encoded_traversal(raw_path: str) -> tuple[str, str | None, tuple[str, ...]]:
    """Parse an explicitly opted-in testing path containing single-encoded dot-segments.

    Rejects double encoding, encoded slashes/backslashes, semicolons, control chars,
    mixed dot encodings (`.%2e`, `%2e.`), non-ASCII decoded bytes, and root escapes.
    Returns (normalized_path, raw_path_if_dot_segments_present, check_paths).
    """
    if raw_path == "" or raw_path == "/":
        return "/", None, ()
    if not raw_path.startswith("/"):
        raise InvalidUrlError("URL_AMBIGUOUS", "Path must start with '/'.")
    _reject_invisible_or_control(raw_path, field_name="Path")
    if any(ord(ch) > 0x7F for ch in raw_path):
        raise InvalidUrlError("URL_AMBIGUOUS", "Non-ASCII characters in path must be percent-encoded.")
    if "\\" in raw_path:
        raise InvalidUrlError("PATH_TRAVERSAL_BLOCKED", "Backslash in path is forbidden.")
    _reject_invalid_percent_escapes(raw_path, field_name="Path")
    if _ENCODED_BACKSLASH_RE.search(raw_path):
        raise InvalidUrlError("PATH_TRAVERSAL_BLOCKED", "Encoded backslash in path is forbidden.")
    if _ENCODED_SLASH_RE.search(raw_path):
        raise InvalidUrlError("PATH_TRAVERSAL_BLOCKED", "Encoded slash in path is forbidden.")
    if ";" in raw_path or _ENCODED_SEMICOLON_RE.search(raw_path):
        raise InvalidUrlError("PATH_TRAVERSAL_BLOCKED", "Semicolon matrix parameters in path are forbidden.")

    decoded = _percent_decode_once(raw_path)
    if any(ord(ch) > 0x7F for ch in decoded):
        raise InvalidUrlError("URL_AMBIGUOUS", "Encoded non-ASCII bytes in traversal path are ambiguous.")
    _reject_invisible_or_control(decoded, field_name="Decoded path", allow_space=True)
    if "\\" in decoded or ";" in decoded:
        raise InvalidUrlError("PATH_TRAVERSAL_BLOCKED", "Decoded backslash or semicolon in path is forbidden.")

    trailing_slash = raw_path.endswith("/")
    inner = raw_path[1:-1] if trailing_slash else raw_path[1:]
    segments = inner.split("/") if inner else []

    stack: list[str] = []
    check_paths: list[str] = []
    saw_dot_segment = False

    for seg in segments:
        if seg == "":
            raise InvalidUrlError("PATH_TRAVERSAL_BLOCKED", "Empty path segment ('//') is forbidden.")
        seg_low = seg.lower()
        if seg_low in {".", "%2e"}:
            if not saw_dot_segment:
                check_paths.append("/" + "/".join(stack) if stack else "/")
                saw_dot_segment = True
            check_paths.append("/" + "/".join(stack) if stack else "/")
            continue
        if seg_low in {"..", "%2e%2e"}:
            if not saw_dot_segment:
                check_paths.append("/" + "/".join(stack) if stack else "/")
                saw_dot_segment = True
            if not stack:
                raise InvalidUrlError("PATH_TRAVERSAL_BLOCKED", "Encoded path traversal escapes root directory.")
            stack.pop()
            check_paths.append("/" + "/".join(stack) if stack else "/")
            continue
        # Reject any other %2e (e.g., mixed `.%2e`, `%2e.`, `%2e%2e%2e`, filenames hiding encoded dots).
        if _ENCODED_DOT_RE.search(seg):
            raise InvalidUrlError("PATH_TRAVERSAL_BLOCKED", "Ambiguous encoded dot inside path segment is forbidden.")
        decoded_seg = _percent_decode_once(seg)
        if decoded_seg in {".", ".."} or decoded_seg.startswith(".;") or decoded_seg.startswith("..;"):
            raise InvalidUrlError("PATH_TRAVERSAL_BLOCKED", "Ambiguous dot-segment is forbidden.")
        stack.append(_normalize_unreserved_percent_encoding(seg))
        if saw_dot_segment:
            check_paths.append("/" + "/".join(stack))

    norm_path = "/" + "/".join(stack) if stack else "/"
    if trailing_slash and norm_path != "/":
        norm_path += "/"
    if not saw_dot_segment:
        return norm_path, None, ()

    if norm_path not in check_paths:
        check_paths.append(norm_path)
    deduped = tuple(dict.fromkeys(check_paths))
    return norm_path, raw_path, deduped


def canonicalize_path(raw_path: str, *, allow_encoded_traversal: bool = False) -> str:
    """Strictly validate and normalize request/rule path, denying all traversal & ambiguity."""
    if allow_encoded_traversal:
        norm_path, _, _ = _parse_path_with_encoded_traversal(raw_path)
        return norm_path
    if raw_path == "" or raw_path == "/":
        return "/"
    if not raw_path.startswith("/"):
        raise InvalidUrlError("URL_AMBIGUOUS", "Path must start with '/'.")
    _reject_invisible_or_control(raw_path, field_name="Path")
    if any(ord(ch) > 0x7F for ch in raw_path):
        raise InvalidUrlError("URL_AMBIGUOUS", "Non-ASCII characters in path must be percent-encoded.")
    if "\\" in raw_path:
        raise InvalidUrlError("PATH_TRAVERSAL_BLOCKED", "Backslash in path is forbidden.")
    _reject_invalid_percent_escapes(raw_path, field_name="Path")

    if _ENCODED_BACKSLASH_RE.search(raw_path):
        raise InvalidUrlError("PATH_TRAVERSAL_BLOCKED", "Encoded backslash in path is forbidden.")
    if _ENCODED_SLASH_RE.search(raw_path):
        raise InvalidUrlError("PATH_TRAVERSAL_BLOCKED", "Encoded slash in path is forbidden.")
    if _ENCODED_DOT_RE.search(raw_path):
        raise InvalidUrlError("PATH_TRAVERSAL_BLOCKED", "Encoded dot in path is forbidden.")
    if ";" in raw_path or _ENCODED_SEMICOLON_RE.search(raw_path):
        raise InvalidUrlError("PATH_TRAVERSAL_BLOCKED", "Semicolon matrix parameters in path are forbidden.")

    decoded = _percent_decode_once(raw_path)
    _reject_invisible_or_control(decoded, field_name="Decoded path", allow_space=True)
    if "\\" in decoded or ";" in decoded:
        raise InvalidUrlError("PATH_TRAVERSAL_BLOCKED", "Decoded backslash or semicolon in path is forbidden.")

    norm_path = _normalize_unreserved_percent_encoding(raw_path)

    # Reject empty interior segments (e.g., /api//admin). Single trailing slash is allowed.
    inner = norm_path[1:]
    if inner.endswith("/"):
        segments = inner[:-1].split("/") if inner[:-1] else []
    else:
        segments = inner.split("/")

    for seg in segments:
        if seg == "":
            raise InvalidUrlError("PATH_TRAVERSAL_BLOCKED", "Empty path segment ('//') is forbidden.")
        decoded_seg = _percent_decode_once(seg)
        if decoded_seg in {".", ".."} or decoded_seg.startswith(".;") or decoded_seg.startswith("..;"):
            raise InvalidUrlError("PATH_TRAVERSAL_BLOCKED", "Path traversal dot-segment is forbidden.")
        if ";" in decoded_seg and ("." in decoded_seg.split(";", 1)[0]):
            raise InvalidUrlError("PATH_TRAVERSAL_BLOCKED", "Ambiguous semicolon dot-segment is forbidden.")

    return norm_path


def _validate_query(raw_query: str) -> str:
    if not raw_query:
        return ""
    _reject_invisible_or_control(raw_query, field_name="Query")
    if any(ord(ch) > 0x7F for ch in raw_query):
        raise InvalidUrlError("URL_AMBIGUOUS", "Non-ASCII characters in query string must be percent-encoded.")
    if "\\" in raw_query:
        raise InvalidUrlError("URL_AMBIGUOUS", "Backslash in query string is forbidden.")
    _reject_invalid_percent_escapes(raw_query, field_name="Query")
    if _ALLOWED_QUERY_BAD_ENC.search(raw_query):
        raise InvalidUrlError("URL_AMBIGUOUS", "Encoded null or CRLF in query string is forbidden.")
    return raw_query


def canonicalize_url(
    raw_url: str,
    *,
    allowed_punycode_hosts: frozenset[str] = frozenset(),
    allow_encoded_traversal: bool = False,
) -> CanonicalUrl:
    """Parse and strictly canonicalize an outbound URL; deny anything ambiguous or unparseable."""
    if not isinstance(raw_url, str) or not raw_url:
        raise InvalidUrlError("URL_AMBIGUOUS", "URL must be a non-empty string.")
    if len(raw_url) > MAX_URL_LENGTH:
        raise InvalidUrlError("URL_AMBIGUOUS", "URL exceeds maximum length.")
    if raw_url != raw_url.strip():
        raise InvalidUrlError("URL_AMBIGUOUS", "Leading or trailing whitespace in URL is forbidden.")
    _reject_invisible_or_control(raw_url, field_name="URL")
    if "\\" in raw_url:
        raise InvalidUrlError("URL_AMBIGUOUS", "Backslash in URL is forbidden.")
    if _ENCODED_BACKSLASH_RE.search(raw_url):
        raise InvalidUrlError("URL_AMBIGUOUS", "Encoded backslash in URL is forbidden.")

    match = _SCHEME_PREFIX_RE.match(raw_url)
    if match is None:
        raise InvalidUrlError("SCHEME_NOT_ALLOWED", "URL must use an explicit http, https, ws, or wss scheme with '://'.")
    scheme = match.group(1).lower()
    if scheme not in ALLOWED_SCHEMES:
        raise InvalidUrlError("SCHEME_NOT_ALLOWED", "URL scheme is not allowed.")

    remainder = raw_url[match.end() :]
    if remainder.startswith("/"):
        raise InvalidUrlError("URL_AMBIGUOUS", "Extra leading slash after '://' is forbidden.")

    # Strip fragment only after rejecting raw control chars/backslashes; reject unparseable fragment escapes.
    frag_idx = remainder.find("#")
    if frag_idx != -1:
        frag = remainder[frag_idx + 1 :]
        _reject_invalid_percent_escapes(frag, field_name="Fragment")
        remainder = remainder[:frag_idx]

    # Split authority from path/query at first '/' or '?'.
    slash_idx = remainder.find("/")
    q_idx = remainder.find("?")
    cut_candidates = [idx for idx in (slash_idx, q_idx) if idx != -1]
    if cut_candidates:
        cut = min(cut_candidates)
        authority = remainder[:cut]
        tail = remainder[cut:]
    else:
        authority = remainder
        tail = ""

    canon_host, is_ip, ip_ver, had_dot, port = _split_host_and_port(
        authority,
        scheme=scheme,
        allowed_punycode_hosts=allowed_punycode_hosts,
    )

    if tail.startswith("?"):
        raw_path = ""
        raw_query = tail[1:]
    else:
        q_pos = tail.find("?")
        if q_pos != -1:
            raw_path = tail[:q_pos]
            raw_query = tail[q_pos + 1 :]
        else:
            raw_path = tail
            raw_query = ""

    raw_path_preserved: str | None = None
    traversal_checks: tuple[str, ...] = ()
    if allow_encoded_traversal:
        canon_path, raw_path_preserved, traversal_checks = _parse_path_with_encoded_traversal(raw_path)
    else:
        canon_path = canonicalize_path(raw_path)
    canon_query = _validate_query(raw_query)

    return CanonicalUrl(
        scheme=scheme,
        host=canon_host,
        port=port,
        path=canon_path,
        query=canon_query,
        is_ip_literal=is_ip,
        ip_version=ip_ver,
        had_trailing_dot=had_dot,
        raw_path=raw_path_preserved,
        traversal_check_paths=traversal_checks,
    )


def validate_http_method(method: str) -> str:
    """Validate HTTP method strictly against RFC 9110 token syntax and return uppercase."""
    if not isinstance(method, str) or not _HTTP_METHOD_RE.fullmatch(method):
        raise HeaderIntegrityError("INVALID_METHOD", "HTTP method contains forbidden characters or invalid length.")
    return method.upper()


def validate_request_headers(
    url: CanonicalUrl,
    headers: Sequence[tuple[str, str]],
    *,
    h2_authority: str | None = None,
    tls_sni: str | None = None,
    connect_host_port: tuple[str, int] | None = None,
    body_length: int | None = None,
) -> None:
    """Enforce Host / :authority / TLS SNI / CONNECT / framing header integrity."""
    host_values: list[str] = []
    cl_values: list[str] = []
    has_te = False

    for name, value in headers:
        if not isinstance(name, str) or not isinstance(value, str):
            raise HeaderIntegrityError("HEADER_MISMATCH", "Header names and values must be strings.")
        if not _HEADER_NAME_RE.fullmatch(name):
            raise HeaderIntegrityError("HEADER_MISMATCH", "Malformed header name.")
        if any(ord(c) <= 0x1F or ord(c) == 0x7F or ord(c) == 0x85 or ord(c) > 0xFF for c in value):
            raise HeaderIntegrityError("HEADER_MISMATCH", "Header value contains forbidden control or non-latin-1 characters.")
        low_name = name.lower()
        if low_name == "host":
            host_values.append(value.strip())
        elif low_name == "content-length":
            cl_values.append(value.strip())
        elif low_name == "transfer-encoding":
            has_te = True

    if len(host_values) > 1:
        raise HeaderIntegrityError("HEADER_MISMATCH", "Multiple Host headers are forbidden.")

    if has_te and cl_values:
        raise HeaderIntegrityError("HEADER_MISMATCH", "Conflicting Content-Length and Transfer-Encoding headers.")
    if has_te:
        raise HeaderIntegrityError(
            "HEADER_MISMATCH",
            "Transfer-Encoding header is forbidden; supply raw body bytes and optional matching Content-Length.",
        )

    if cl_values:
        if not all(_CONTENT_LEN_RE.fullmatch(v) for v in cl_values):
            raise HeaderIntegrityError("HEADER_MISMATCH", "Malformed Content-Length header.")
        if len(set(cl_values)) > 1:
            raise HeaderIntegrityError("HEADER_MISMATCH", "Conflicting Content-Length headers.")
        if body_length is not None and int(cl_values[0], 10) != body_length:
            raise HeaderIntegrityError("HEADER_MISMATCH", "Content-Length header does not match request body length.")

    exact_allowed = frozenset({url.host}) if "xn--" in url.host else frozenset()

    def _assert_authority_matches(raw_auth: str, label: str) -> None:
        try:
            a_host, _, _, _, a_port = _split_host_and_port(
                raw_auth,
                scheme=url.scheme,
                allowed_punycode_hosts=exact_allowed,
            )
        except InvalidUrlError as exc:
            raise HeaderIntegrityError("HEADER_MISMATCH", f"Invalid {label} value.") from exc
        if a_host != url.host:
            raise HeaderIntegrityError("HEADER_MISMATCH", f"{label} host does not match URL host.")
        if a_port != url.port:
            raise HeaderIntegrityError("HEADER_MISMATCH", f"{label} port does not match URL port.")

    if host_values:
        _assert_authority_matches(host_values[0], "Host")

    if h2_authority is not None:
        _assert_authority_matches(h2_authority.strip(), ":authority")

    if tls_sni is not None:
        if url.is_ip_literal:
            raise HeaderIntegrityError("HEADER_MISMATCH", "TLS SNI must not be overridden for an IP-literal URL.")
        try:
            sni_host, sni_is_ip, _, _ = canonicalize_host(
                tls_sni.strip(),
                allow_bracketed_ipv6=False,
                allowed_punycode_hosts=exact_allowed,
            )
        except InvalidUrlError as exc:
            raise HeaderIntegrityError("HEADER_MISMATCH", "Invalid TLS SNI hostname.") from exc
        if sni_is_ip or sni_host != url.host:
            raise HeaderIntegrityError("HEADER_MISMATCH", "TLS SNI does not match URL host.")

    if connect_host_port is not None:
        c_host_raw, c_port = connect_host_port
        try:
            c_host, _, _, _ = canonicalize_host(c_host_raw, allowed_punycode_hosts=exact_allowed)
        except InvalidUrlError as exc:
            raise HeaderIntegrityError("HEADER_MISMATCH", "Invalid CONNECT host.") from exc
        if c_host != url.host or c_port != url.port:
            raise HeaderIntegrityError("HEADER_MISMATCH", "CONNECT target does not match URL host/port.")
