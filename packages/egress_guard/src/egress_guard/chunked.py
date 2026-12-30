"""Strict bounded HTTP/1.1 chunked upload framing validation, decoding, and encoding."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence

from egress_guard.errors import EgressGuardError, HeaderIntegrityError

DEFAULT_MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MB
HARD_MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MB
MAX_CHUNK_LINE_BYTES = 64  # Bounded hex chunk-size line (prevents line-buffer DoS).
_STRICT_HEX_SIZE_RE = re.compile(rb"^[0-9A-Fa-f]{1,16}\Z")
_CONTENT_LEN_RE = re.compile(r"^[0-9]+\Z")
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+\Z")


def _check_max_bytes(max_bytes: int) -> int:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0 or max_bytes > HARD_MAX_UPLOAD_BYTES:
        raise ValueError(f"max_bytes must be an integer between 0 and {HARD_MAX_UPLOAD_BYTES}.")
    return max_bytes


def validate_upload_framing(
    headers: Sequence[tuple[str, str]],
    *,
    max_bytes: int = DEFAULT_MAX_UPLOAD_BYTES,
) -> tuple[str, int | None]:
    """Validate inbound upload framing strictly against RFC 9112 smuggling vectors.

    Returns ("chunked", None), ("content_length", n), or ("none", 0).
    Rejects CL+TE, duplicate/conflicting CL, multiple TE headers, any TE value other
    than exact 'chunked', non-digit/negative CL, and oversize CL.
    """
    limit = _check_max_bytes(max_bytes)
    cl_values: list[str] = []
    te_values: list[str] = []

    for name, value in headers:
        if not isinstance(name, str) or not isinstance(value, str):
            raise HeaderIntegrityError("INVALID_HEADER", "Header name and value must be strings.")
        if not _HEADER_NAME_RE.fullmatch(name):
            raise HeaderIntegrityError("INVALID_HEADER", "Header name contains forbidden characters.")
        if "\r" in value or "\n" in value or "\x00" in value:
            raise HeaderIntegrityError("CRLF_INJECTION", "Header value contains forbidden control characters.")
        low = name.lower()
        if low == "content-length":
            cl_values.append(value.strip())
        elif low == "transfer-encoding":
            te_values.append(value.strip().lower())

    if cl_values and te_values:
        raise HeaderIntegrityError(
            "FRAMING_CONFLICT",
            "Conflicting Content-Length and Transfer-Encoding headers are forbidden.",
        )

    if te_values:
        if len(te_values) != 1 or te_values[0] != "chunked":
            raise HeaderIntegrityError(
                "TRANSFER_ENCODING_FORBIDDEN",
                "Only a single 'Transfer-Encoding: chunked' header is allowed on streaming uploads.",
            )
        return ("chunked", None)

    if cl_values:
        if len(set(cl_values)) != 1:
            raise HeaderIntegrityError("FRAMING_CONFLICT", "Conflicting Content-Length headers are forbidden.")
        raw_cl = cl_values[0]
        if not _CONTENT_LEN_RE.fullmatch(raw_cl):
            raise HeaderIntegrityError("FRAMING_CONFLICT", "Malformed Content-Length header.")
        length = int(raw_cl, 10)
        if length > limit:
            raise EgressGuardError("REQUEST_TOO_LARGE", "Upload Content-Length exceeds maximum allowed size.", http_status=413)
        return ("content_length", length)

    return ("none", 0)


def iter_decoded_chunked_body(
    raw_chunks: Iterable[bytes],
    *,
    max_bytes: int = DEFAULT_MAX_UPLOAD_BYTES,
) -> Iterator[bytes]:
    """Incrementally decode RFC 9112 chunked transfer coding with strict anti-smuggling caps.

    Rejects:
    - chunk extensions (`;ext=val`) to prevent parser-differential smuggling
    - malformed / signed / whitespace-padded hex chunk sizes
    - oversized chunk-size lines (> 64 bytes)
    - non-empty trailer sections
    - missing terminating `0\\r\\n\\r\\n`
    - excess bytes after `0\\r\\n\\r\\n` (request smuggling)
    - cumulative decoded payload exceeding `max_bytes` (HTTP 413)
    """
    limit = _check_max_bytes(max_bytes)
    buf = bytearray()
    total_decoded = 0
    state = "size"
    remaining = 0
    done = False

    def _fail_bad(msg: str) -> None:
        raise HeaderIntegrityError("MALFORMED_CHUNKED_BODY", msg)

    for raw in raw_chunks:
        if not raw:
            continue
        if not isinstance(raw, (bytes, bytearray)):
            _fail_bad("Chunked stream must yield bytes.")
        if done:
            _fail_bad("Unexpected bytes after terminating zero chunk.")
        buf.extend(raw)

        while True:
            if state == "size":
                nl = buf.find(b"\r\n")
                if nl == -1:
                    if len(buf) > MAX_CHUNK_LINE_BYTES:
                        _fail_bad("Chunk-size line exceeds maximum length.")
                    # Reject bare LF in chunk-size line immediately.
                    if b"\n" in buf:
                        _fail_bad("Bare LF forbidden in chunk-size line.")
                    break
                if nl > MAX_CHUNK_LINE_BYTES:
                    _fail_bad("Chunk-size line exceeds maximum length.")
                size_line = bytes(buf[:nl])
                del buf[: nl + 2]
                if b";" in size_line:
                    _fail_bad("Chunk extensions are forbidden.")
                if not _STRICT_HEX_SIZE_RE.fullmatch(size_line):
                    _fail_bad("Malformed chunk size.")
                chunk_size = int(size_line, 16)
                if chunk_size == 0:
                    state = "trailer"
                else:
                    if total_decoded + chunk_size > limit:
                        raise EgressGuardError(
                            "REQUEST_TOO_LARGE",
                            "Chunked upload exceeds maximum allowed size.",
                            http_status=413,
                        )
                    remaining = chunk_size
                    state = "data"
            elif state == "data":
                if not buf:
                    break
                take = min(remaining, len(buf))
                piece = bytes(buf[:take])
                del buf[:take]
                remaining -= take
                total_decoded += take
                if piece:
                    yield piece
                if remaining == 0:
                    state = "data_crlf"
            elif state == "data_crlf":
                if len(buf) < 2:
                    break
                if buf[:2] != b"\r\n":
                    _fail_bad("Missing CRLF after chunk payload.")
                del buf[:2]
                state = "size"
            elif state == "trailer":
                if len(buf) < 2:
                    break
                if buf[:2] != b"\r\n":
                    _fail_bad("Chunked upload trailers are forbidden.")
                del buf[:2]
                done = True
                if buf:
                    _fail_bad("Unexpected bytes after terminating zero chunk.")
                break

    if not done:
        _fail_bad("Incomplete chunked upload stream (missing terminating zero chunk).")


def encode_chunked_stream(
    chunks: Iterable[bytes],
    *,
    max_bytes: int = DEFAULT_MAX_UPLOAD_BYTES,
) -> Iterator[bytes]:
    """Encode an iterable of body byte chunks as canonical RFC 9112 chunks with hard byte cap."""
    limit = _check_max_bytes(max_bytes)
    total = 0
    for chunk in chunks:
        if not chunk:
            continue
        if not isinstance(chunk, (bytes, bytearray)):
            raise HeaderIntegrityError("MALFORMED_CHUNKED_BODY", "Upload chunks must be bytes.")
        size = len(chunk)
        if total + size > limit:
            raise EgressGuardError(
                "REQUEST_TOO_LARGE",
                "Streaming upload exceeds maximum allowed size.",
                http_status=413,
            )
        total += size
        yield f"{size:x}\r\n".encode("ascii") + bytes(chunk) + b"\r\n"
    yield b"0\r\n\r\n"
