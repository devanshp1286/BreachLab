"""Authenticated, project-scoped WebSocket endpoint (first-frame CSRF; zero query-string CSRF)."""

from __future__ import annotations

import asyncio
import json
import uuid

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from sqlalchemy import text

from app.config import Settings
from app.db.rls import set_rls_context
from app.schemas.errors import AppError
from app.services.sessions import (
    cookie_name,
    validate_session,
    verify_csrf_token,
    verify_origin,
)
from app.services.ws_hub import (
    FORBIDDEN_WS_QUERY_PARAMS,
    WS_AUTH_TIMEOUT_SECONDS,
    WS_MAX_FRAME_BYTES,
    WS_PING_INTERVAL_SECONDS,
    WSConnection,
    WebSocketHub,
)

router = APIRouter(tags=["websocket"])


def _can_join_room(engine, *, user_id: uuid.UUID, platform_role: str, channel: str) -> bool:
    if channel == "admin:audit":
        return platform_role in {"admin", "auditor"}
    if not channel.startswith("project:"):
        return False
    raw_pid = channel[len("project:") :]
    try:
        pid = uuid.UUID(raw_pid)
    except ValueError:
        return False
    if platform_role == "auditor":
        return False
    with engine.begin() as conn:
        set_rls_context(conn, user_id=user_id, platform_role=platform_role)
        proj_row = conn.execute(
            text(
                """
                SELECT status
                  FROM public.projects
                 WHERE id = CAST(:pid AS pg_catalog.uuid)
                   AND status <> 'soft_deleted'
                """
            ),
            {"pid": str(pid)},
        ).one_or_none()
        if proj_row is None:
            return False
        if platform_role == "admin":
            return True
        set_rls_context(conn, user_id=user_id, project_id=pid, platform_role=platform_role)
        row = conn.execute(
            text(
                """
                SELECT 1
                  FROM public.project_members
                 WHERE project_id = CAST(:pid AS pg_catalog.uuid)
                   AND user_id = CAST(:uid AS pg_catalog.uuid)
                """
            ),
            {"pid": str(pid), "uid": str(user_id)},
        ).one_or_none()
        return row is not None


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket) -> None:
    app = websocket.app
    settings: Settings = app.state.settings
    engine = app.state.db_engine
    rclient = app.state.redis_sync
    hub: WebSocketHub = app.state.ws_hub

    # 1. Never accept CSRF or auth tokens in WebSocket query strings.
    for key in websocket.query_params.keys():
        if key.lower() in FORBIDDEN_WS_QUERY_PARAMS:
            await websocket.close(code=4403, reason="CSRF_IN_QUERY_FORBIDDEN")
            return

    # 2. Strict Origin header required on upgrade handshake.
    try:
        verify_origin(
            origin_header=websocket.headers.get("origin"),
            referer_header=None,
            allowed_origins=settings.allowed_origins,
            require_origin_header=True,
        )
    except AppError:
        await websocket.close(code=4403, reason="CSRF_INVALID")
        return

    # 3. Fail closed if WS revocation listener / Redis pub/sub is unhealthy.
    if not hub.healthy:
        await websocket.close(code=1011, reason="SERVICE_UNAVAILABLE")
        return

    # 4. Validate opaque session cookie against BOTH Redis and PostgreSQL.
    cname = cookie_name(dev_allow_insecure_localhost=settings.dev_allow_insecure_localhost)
    raw_token = websocket.cookies.get(cname)

    def _validate():
        with engine.begin() as conn:
            try:
                return validate_session(
                    conn,
                    rclient,
                    session_token=raw_token,
                    salt=settings.session_hash_salt,
                    require_state="active",
                    touch=False,
                )
            except AppError as exc:
                if exc.error_code == "SESSION_EXPIRED":
                    conn.commit()
                raise

    try:
        session = await asyncio.to_thread(_validate)
    except AppError as exc:
        code = 1011 if exc.status_code >= 500 else 4401
        await websocket.close(code=code, reason=exc.error_code)
        return
    except Exception:
        await websocket.close(code=1011, reason="SERVICE_UNAVAILABLE")
        return

    # 5. Accept and register (enforce max 10 concurrent WS connections per user).
    ws_conn = WSConnection(
        websocket=websocket,
        session_id=str(session.session_id),
        user_id=str(session.user_id),
        platform_role=session.platform_role,
    )
    await websocket.accept()
    if not await hub.register(ws_conn):
        await websocket.close(code=4429, reason="WS_CONN_LIMIT")
        return

    try:
        # 6. First frame MUST authenticate CSRF token within 5 s before any subscribe/event.
        try:
            first_raw = await asyncio.wait_for(websocket.receive_text(), timeout=WS_AUTH_TIMEOUT_SECONDS)
        except (asyncio.TimeoutError, WebSocketDisconnect):
            await websocket.close(code=4403, reason="CSRF_AUTH_TIMEOUT")
            return

        if len(first_raw.encode("utf-8")) > WS_MAX_FRAME_BYTES:
            await websocket.close(code=1009, reason="FRAME_TOO_LARGE")
            return

        try:
            first_msg = json.loads(first_raw)
        except json.JSONDecodeError:
            await websocket.close(code=4403, reason="CSRF_INVALID")
            return

        if not isinstance(first_msg, dict) or first_msg.get("action") != "auth":
            await websocket.close(code=4403, reason="CSRF_INVALID")
            return

        try:
            verify_csrf_token(
                presented_token=first_msg.get("csrf_token") if isinstance(first_msg.get("csrf_token"), str) else None,
                expected_csrf_hash=session.csrf_token_hash,
                salt=settings.session_hash_salt,
            )
        except AppError:
            await websocket.close(code=4403, reason="CSRF_INVALID")
            return

        await websocket.send_text(
            json.dumps({"type": "auth.ok", "session_id": ws_conn.session_id}, separators=(",", ":"))
        )

        # 7. Authenticated message & ping loop.
        while True:
            try:
                raw = await asyncio.wait_for(websocket.receive_text(), timeout=WS_PING_INTERVAL_SECONDS)
            except asyncio.TimeoutError:
                await websocket.send_text('{"type":"ping"}')
                continue

            if len(raw.encode("utf-8")) > WS_MAX_FRAME_BYTES:
                await websocket.close(code=1009, reason="FRAME_TOO_LARGE")
                return

            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                await websocket.send_text('{"type":"error","error_code":"BAD_REQUEST"}')
                continue

            if not isinstance(msg, dict):
                await websocket.send_text('{"type":"error","error_code":"BAD_REQUEST"}')
                continue

            action = msg.get("action")
            if action == "pong":
                continue
            if action == "subscribe":
                channel = msg.get("channel")
                if not isinstance(channel, str):
                    await websocket.close(code=4403, reason="FORBIDDEN_ROOM")
                    return
                try:
                    allowed = await asyncio.to_thread(
                        _can_join_room,
                        engine,
                        user_id=session.user_id,
                        platform_role=session.platform_role,
                        channel=channel,
                    )
                except Exception:
                    await websocket.close(code=1011, reason="SERVICE_UNAVAILABLE")
                    return
                if not allowed:
                    await websocket.close(code=4403, reason="FORBIDDEN_ROOM")
                    return
                await hub.join_room(ws_conn, channel)
                # Re-check membership/project status after joining to prevent concurrent revocation race.
                try:
                    still_allowed = await asyncio.to_thread(
                        _can_join_room,
                        engine,
                        user_id=session.user_id,
                        platform_role=session.platform_role,
                        channel=channel,
                    )
                except Exception:
                    await websocket.close(code=1011, reason="SERVICE_UNAVAILABLE")
                    return
                if not still_allowed:
                    await websocket.close(code=4403, reason="FORBIDDEN_ROOM")
                    return
                await websocket.send_text(
                    json.dumps({"type": "subscribed", "channel": channel}, separators=(",", ":"))
                )
            else:
                await websocket.send_text('{"type":"error","error_code":"BAD_REQUEST"}')
    except WebSocketDisconnect:
        pass
    finally:
        await hub.unregister(ws_conn)
