"""Authorization records and encrypted evidence API routes (Task 11)."""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from urllib.parse import quote

import redis
from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field, StrictInt
from sqlalchemy import Engine

from app.api.deps import get_db_engine, get_redis_sync, get_settings, require_active_session, require_csrf
from app.api.v1.scope import ScopeRulePayload
from app.config import Settings
from app.schemas.errors import AppError
from app.services.authorizations import (
    approve_authorization,
    authorize_evidence_upload_target,
    download_authorization_evidence,
    get_project_authorization,
    list_project_authorizations,
    reject_authorization,
    revoke_authorization,
    submit_authorization,
    upload_authorization_evidence,
)
from app.services.scope import MAX_SCOPE_RULES
from app.services.sessions import ActiveSession
from app.storage.evidence import MAX_EVIDENCE_FILE_BYTES

router = APIRouter(prefix="/api/v1/projects", tags=["authorizations"])

_MAX_MULTIPART_OVERHEAD = 65_536
_BOUNDARY_RE = re.compile(r"\A[0-9A-Za-z'()+_,\-./:=?]{1,70}\Z")
_DISP_PARAM_RE = re.compile(r'([A-Za-z0-9_-]+)=(?:"([^"\r\n]*)"|([^;\s\r\n]+))')


class SubmitAuthorizationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: list[ScopeRulePayload] = Field(min_length=1, max_length=MAX_SCOPE_RULES)
    start_at: datetime
    expires_at: datetime
    allowed_modes: list[str] = Field(min_length=1, max_length=8)
    external_authorizer: dict[str, str] | None = None


class ApproveAuthorizationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    expected_scope_version: StrictInt | None = Field(default=None, ge=0)
    expected_scope_hash: str | None = Field(default=None, min_length=64, max_length=64)
    external_authorizer: dict[str, str] | None = None


class ReasonRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=500)


def _client_ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _extract_boundary(content_type: str) -> bytes:
    parts = [p.strip() for p in content_type.split(";")]
    if not parts or parts[0].lower() != "multipart/form-data":
        raise AppError(422, "VALIDATION_ERROR", "Content-Type must be multipart/form-data.")
    boundaries = []
    for p in parts[1:]:
        if "=" not in p:
            continue
        k, v = p.split("=", 1)
        if k.strip().lower() == "boundary":
            val = v.strip()
            if val.startswith('"') and val.endswith('"') and len(val) >= 2:
                val = val[1:-1]
            boundaries.append(val)
    if len(boundaries) != 1 or not _BOUNDARY_RE.fullmatch(boundaries[0]):
        raise AppError(422, "VALIDATION_ERROR", "Missing or invalid multipart boundary.")
    return boundaries[0].encode("ascii")


async def _parse_single_file_multipart(request: Request) -> tuple[str, str | None, bytes]:
    """Stream-cap and strictly parse multipart/form-data containing exactly one 'file' part."""
    max_body = MAX_EVIDENCE_FILE_BYTES + _MAX_MULTIPART_OVERHEAD
    cl_header = request.headers.get("content-length")
    if cl_header is not None:
        if not cl_header.isdigit():
            raise AppError(400, "BAD_REQUEST", "Invalid Content-Length header.")
        if int(cl_header) > max_body:
            raise AppError(413, "PAYLOAD_TOO_LARGE", "Evidence upload exceeds the 10 MB limit.")

    boundary = _extract_boundary(request.headers.get("content-type", ""))
    buf = bytearray()
    async for chunk in request.stream():
        if len(buf) + len(chunk) > max_body:
            raise AppError(413, "PAYLOAD_TOO_LARGE", "Evidence upload exceeds the 10 MB limit.")
        buf.extend(chunk)
    raw = bytes(buf)

    delim = b"--" + boundary
    if not raw.startswith(delim):
        raise AppError(422, "VALIDATION_ERROR", "Malformed multipart body preamble.")
    segments = raw.split(delim)
    # segments[0] is empty before first delimiter; final segment must start with '--'.
    tail = segments[-1]
    if not (tail.startswith(b"--") and tail[2:].strip(b"\r\n") == b""):
        raise AppError(422, "VALIDATION_ERROR", "Missing multipart closing boundary.")

    file_parts: list[tuple[str, str | None, bytes]] = []
    for seg in segments[1:-1]:
        if seg.startswith(b"\r\n"):
            seg = seg[2:]
        else:
            raise AppError(422, "VALIDATION_ERROR", "Malformed multipart part delimiter.")
        if seg.endswith(b"\r\n"):
            seg = seg[:-2]
        else:
            raise AppError(422, "VALIDATION_ERROR", "Malformed multipart part trailer.")

        header_end = seg.find(b"\r\n\r\n")
        if header_end < 0:
            raise AppError(422, "VALIDATION_ERROR", "Malformed multipart part headers.")
        header_bytes = seg[:header_end]
        body_bytes = seg[header_end + 4 :]

        headers: dict[str, str] = {}
        for line in header_bytes.split(b"\r\n"):
            if b":" not in line or b"\n" in line or b"\r" in line:
                raise AppError(422, "VALIDATION_ERROR", "Malformed multipart header line.")
            k_raw, v_raw = line.split(b":", 1)
            k = k_raw.decode("latin-1").strip().lower()
            v = v_raw.decode("utf-8", errors="strict").strip()
            if k in headers:
                raise AppError(422, "VALIDATION_ERROR", "Duplicate multipart part header.")
            headers[k] = v

        disp = headers.get("content-disposition", "")
        if not disp.lower().startswith("form-data;"):
            raise AppError(422, "VALIDATION_ERROR", "Invalid Content-Disposition in multipart upload.")
        params = {}
        for m in _DISP_PARAM_RE.finditer(disp[len("form-data;") :]):
            pk = m.group(1).lower()
            pv = m.group(2) if m.group(2) is not None else m.group(3)
            if pk in params:
                raise AppError(422, "VALIDATION_ERROR", "Duplicate Content-Disposition parameter.")
            params[pk] = pv

        if params.get("name") != "file" or "filename" not in params:
            raise AppError(422, "VALIDATION_ERROR", "Upload must contain strictly one 'file' part with a filename.")
        file_parts.append((params["filename"], headers.get("content-type"), body_bytes))

    if len(file_parts) != 1:
        raise AppError(422, "VALIDATION_ERROR", "Upload must contain strictly one evidence file per request.")
    return file_parts[0]


@router.get("/{project_id}/authorizations")
def get_authorizations(
    project_id: uuid.UUID,
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return {"authorizations": list_project_authorizations(engine, actor=session, project_id=project_id)}


@router.get("/{project_id}/authorizations/{authz_id}")
def get_authorization(
    project_id: uuid.UUID,
    authz_id: uuid.UUID,
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return get_project_authorization(engine, actor=session, project_id=project_id, authz_id=authz_id)


@router.post("/{project_id}/authorizations", status_code=201)
def post_authorization(
    project_id: uuid.UUID,
    payload: SubmitAuthorizationRequest,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return submit_authorization(
        engine,
        actor=session,
        project_id=project_id,
        raw_target=[r.model_dump() for r in payload.target],
        start_at=payload.start_at,
        expires_at=payload.expires_at,
        allowed_modes=payload.allowed_modes,
        external_authorizer=payload.external_authorizer,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.post("/{project_id}/authorizations/{authz_id}/evidence", status_code=201)
async def post_authorization_evidence(
    project_id: uuid.UUID,
    authz_id: uuid.UUID,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    settings: Settings = Depends(get_settings),
) -> dict[str, object]:
    authorize_evidence_upload_target(engine, actor=session, project_id=project_id, authz_id=authz_id)
    filename, content_type, data = await _parse_single_file_multipart(request)
    return upload_authorization_evidence(
        engine,
        settings=settings,
        actor=session,
        project_id=project_id,
        authz_id=authz_id,
        filename=filename,
        content=data,
        declared_content_type=content_type,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.get("/{project_id}/authorizations/{authz_id}/evidence/{evidence_id}/download")
def get_authorization_evidence_download(
    project_id: uuid.UUID,
    authz_id: uuid.UUID,
    evidence_id: uuid.UUID,
    request: Request,
    session: ActiveSession = Depends(require_active_session),
    engine: Engine = Depends(get_db_engine),
    settings: Settings = Depends(get_settings),
) -> Response:
    data, mime_type, filename = download_authorization_evidence(
        engine,
        settings=settings,
        actor=session,
        project_id=project_id,
        authz_id=authz_id,
        evidence_id=evidence_id,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
    safe_ascii = re.sub(r"[^A-Za-z0-9._-]", "_", filename)
    return Response(
        content=data,
        media_type=mime_type,
        headers={
            "Content-Disposition": f"attachment; filename=\"{safe_ascii}\"; filename*=UTF-8''{quote(filename, safe='')}",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@router.post("/{project_id}/authorizations/{authz_id}/approve")
def post_approve_authorization(
    project_id: uuid.UUID,
    authz_id: uuid.UUID,
    payload: ApproveAuthorizationRequest,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
    settings: Settings = Depends(get_settings),
) -> dict[str, object]:
    return approve_authorization(
        engine,
        rclient,
        settings=settings,
        actor=session,
        project_id=project_id,
        authz_id=authz_id,
        expected_scope_version=payload.expected_scope_version,
        expected_scope_hash=payload.expected_scope_hash,
        external_authorizer=payload.external_authorizer,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.post("/{project_id}/authorizations/{authz_id}/reject")
def post_reject_authorization(
    project_id: uuid.UUID,
    authz_id: uuid.UUID,
    payload: ReasonRequest,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
) -> dict[str, object]:
    return reject_authorization(
        engine,
        actor=session,
        project_id=project_id,
        authz_id=authz_id,
        reason=payload.reason,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )


@router.post("/{project_id}/authorizations/{authz_id}/revoke")
def post_revoke_authorization(
    project_id: uuid.UUID,
    authz_id: uuid.UUID,
    payload: ReasonRequest,
    request: Request,
    session: ActiveSession = Depends(require_csrf),
    engine: Engine = Depends(get_db_engine),
    rclient: redis.Redis = Depends(get_redis_sync),
) -> dict[str, object]:
    return revoke_authorization(
        engine,
        rclient,
        actor=session,
        project_id=project_id,
        authz_id=authz_id,
        reason=payload.reason,
        actor_ip=_client_ip(request),
        user_agent=request.headers.get("user-agent"),
    )
