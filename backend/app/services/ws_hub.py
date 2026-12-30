"""Authenticated, project-scoped WebSocket hub with first-frame CSRF and <= 5 s revocation."""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from dataclasses import dataclass, field

import redis.asyncio as aioredis
from fastapi import WebSocket

from app.services.sessions import WS_REVOCATION_CHANNEL

logger = logging.getLogger("breachlab.ws")

MAX_WS_CONNS_PER_USER = 10
WS_PING_INTERVAL_SECONDS = 30.0
WS_AUTH_TIMEOUT_SECONDS = 5.0
WS_MAX_FRAME_BYTES = 262_144  # 256 KB

FORBIDDEN_WS_QUERY_PARAMS = frozenset(
    {"csrf", "csrf_token", "xsrf", "xsrf_token", "token", "auth", "access_token", "session", "session_id"}
)


@dataclass(eq=False)
class WSConnection:
    websocket: WebSocket
    session_id: str
    user_id: str
    platform_role: str
    rooms: set[str] = field(default_factory=set)


class WebSocketHub:
    """In-memory connection registry backed by Redis pub/sub revocation fan-out."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._by_user: dict[str, set[WSConnection]] = {}
        self._by_session: dict[str, set[WSConnection]] = {}
        self._by_room: dict[str, set[WSConnection]] = {}
        self._healthy: bool = True

    @property
    def healthy(self) -> bool:
        return self._healthy

    async def register(self, conn: WSConnection) -> bool:
        async with self._lock:
            existing = self._by_user.setdefault(conn.user_id, set())
            if len(existing) >= MAX_WS_CONNS_PER_USER:
                return False
            existing.add(conn)
            self._by_session.setdefault(conn.session_id, set()).add(conn)
            return True

    async def unregister(self, conn: WSConnection) -> None:
        async with self._lock:
            user_set = self._by_user.get(conn.user_id)
            if user_set is not None:
                user_set.discard(conn)
                if not user_set:
                    self._by_user.pop(conn.user_id, None)
            sess_set = self._by_session.get(conn.session_id)
            if sess_set is not None:
                sess_set.discard(conn)
                if not sess_set:
                    self._by_session.pop(conn.session_id, None)
            for room in list(conn.rooms):
                room_set = self._by_room.get(room)
                if room_set is not None:
                    room_set.discard(conn)
                    if not room_set:
                        self._by_room.pop(room, None)
            conn.rooms.clear()

    async def join_room(self, conn: WSConnection, room: str) -> None:
        async with self._lock:
            conn.rooms.add(room)
            self._by_room.setdefault(room, set()).add(conn)

    async def broadcast_room(self, room: str, event: dict[str, object]) -> None:
        payload = json.dumps(event, separators=(",", ":"))
        async with self._lock:
            targets = list(self._by_room.get(room, ()))
        for conn in targets:
            try:
                await conn.websocket.send_text(payload)
            except Exception:
                await self.unregister(conn)

    async def close_session(self, session_id: str, *, code: int = 4401, reason: str = "SESSION_REVOKED") -> int:
        async with self._lock:
            targets = list(self._by_session.get(session_id, ()))
        closed = 0
        for conn in targets:
            try:
                await conn.websocket.close(code=code, reason=reason)
                closed += 1
            except Exception:
                pass
            await self.unregister(conn)
        return closed

    async def close_user(self, user_id: str, *, code: int = 4401, reason: str = "SESSION_REVOKED") -> int:
        async with self._lock:
            targets = list(self._by_user.get(user_id, ()))
        closed = 0
        for conn in targets:
            try:
                await conn.websocket.close(code=code, reason=reason)
                closed += 1
            except Exception:
                pass
            await self.unregister(conn)
        return closed

    async def close_user_in_room(
        self,
        user_id: str,
        room: str,
        *,
        code: int = 4401,
        reason: str = "PROJECT_ACCESS_REVOKED",
    ) -> int:
        async with self._lock:
            targets = [c for c in self._by_room.get(room, ()) if c.user_id == user_id]
        closed = 0
        for conn in targets:
            try:
                await conn.websocket.close(code=code, reason=reason)
                closed += 1
            except Exception:
                pass
            await self.unregister(conn)
        return closed

    async def close_room(self, room: str, *, code: int = 4401, reason: str = "PROJECT_UNAVAILABLE") -> int:
        async with self._lock:
            targets = list(self._by_room.get(room, ()))
        closed = 0
        for conn in targets:
            try:
                await conn.websocket.close(code=code, reason=reason)
                closed += 1
            except Exception:
                pass
            await self.unregister(conn)
        return closed

    async def close_all(self, *, code: int = 1011, reason: str = "SERVICE_UNAVAILABLE") -> int:
        async with self._lock:
            targets = [c for conns in self._by_user.values() for c in conns]
        closed = 0
        for conn in targets:
            try:
                await conn.websocket.close(code=code, reason=reason)
                closed += 1
            except Exception:
                pass
            await self.unregister(conn)
        return closed

    async def run_revocation_listener(self, redis_client: aioredis.Redis, stop_event: asyncio.Event) -> None:
        """Listen on Redis pub/sub for revocation events; fail closed on Redis interruption."""
        while not stop_event.is_set():
            pubsub = redis_client.pubsub()
            try:
                await pubsub.subscribe(WS_REVOCATION_CHANNEL)
                self._healthy = True
                while not stop_event.is_set():
                    msg = await pubsub.get_message(ignore_subscribe_messages=True, timeout=0.5)
                    if msg is None:
                        continue
                    raw_data = msg.get("data")
                    if not isinstance(raw_data, str):
                        continue
                    try:
                        event = json.loads(raw_data)
                    except json.JSONDecodeError:
                        continue
                    etype = event.get("type")
                    if etype == "session_revoked" and isinstance(event.get("session_id"), str):
                        await self.close_session(event["session_id"])
                    elif etype == "user_revoked" and isinstance(event.get("user_id"), str):
                        await self.close_user(event["user_id"])
                    elif (
                        etype in {"project_member_revoked", "project_member_updated"}
                        and isinstance(event.get("user_id"), str)
                        and isinstance(event.get("project_id"), str)
                    ):
                        await self.close_user_in_room(
                            event["user_id"],
                            f"project:{event['project_id']}",
                            code=4401,
                            reason="PROJECT_ACCESS_REVOKED",
                        )
                    elif etype == "project_revoked" and isinstance(event.get("project_id"), str):
                        await self.close_room(
                            f"project:{event['project_id']}",
                            code=4401,
                            reason="PROJECT_UNAVAILABLE",
                        )
                    elif etype == "scope_invalidated" and isinstance(event.get("project_id"), str):
                        await self.close_room(
                            f"project:{event['project_id']}",
                            code=4401,
                            reason="SCOPE_CHANGED",
                        )
                    elif etype == "scope_tightened" and isinstance(event.get("project_id"), str):
                        await self.broadcast_room(
                            f"project:{event['project_id']}",
                            {
                                "type": "scope.tightened",
                                "project_id": event["project_id"],
                                "scope_version": event.get("scope_version"),
                                "scope_hash": event.get("scope_hash"),
                            },
                        )
                    elif etype == "passthrough_updated" and isinstance(event.get("project_id"), str):
                        await self.broadcast_room(
                            f"project:{event['project_id']}",
                            {
                                "type": "passthrough.updated",
                                "project_id": event["project_id"],
                                "passthrough_hash": event.get("passthrough_hash"),
                            },
                        )
                    elif etype == "authz_revoked" and isinstance(event.get("project_id"), str):
                        await self.close_room(
                            f"project:{event['project_id']}",
                            code=4401,
                            reason="AUTHZ_REVOKED",
                        )
                    elif etype == "authz_expired" and isinstance(event.get("project_id"), str):
                        await self.close_room(
                            f"project:{event['project_id']}",
                            code=4401,
                            reason="AUTHZ_EXPIRED",
                        )
                    elif etype == "authz_approved" and isinstance(event.get("project_id"), str):
                        await self.broadcast_room(
                            f"project:{event['project_id']}",
                            {
                                "type": "authz.approved",
                                "project_id": event["project_id"],
                                "authorization_id": event.get("authorization_id"),
                            },
                        )
                    elif etype == "budget_updated":
                        if isinstance(event.get("project_id"), str):
                            await self.broadcast_room(
                                f"project:{event['project_id']}",
                                {
                                    "type": "budget.updated",
                                    "scope_key": event.get("scope_key"),
                                    "project_id": event["project_id"],
                                    "limits": event.get("limits"),
                                },
                            )
                        else:
                            await self.broadcast_room(
                                "admin",
                                {
                                    "type": "budget.updated",
                                    "scope_key": event.get("scope_key"),
                                    "limits": event.get("limits"),
                                },
                            )
                    elif etype == "budget_exceeded" and isinstance(event.get("project_id"), str):
                        await self.broadcast_room(
                            f"project:{event['project_id']}",
                            {
                                "type": "budget.exceeded",
                                "project_id": event["project_id"],
                                "budget_scope": event.get("budget_scope"),
                                "target_host": event.get("target_host"),
                            },
                        )
                    elif etype == "ca_rotated" and isinstance(event.get("project_id"), str):
                        await self.broadcast_room(
                            f"project:{event['project_id']}",
                            {
                                "type": "ca.rotated",
                                "project_id": event["project_id"],
                                "old_ca_id": event.get("old_ca_id"),
                                "new_ca_id": event.get("new_ca_id"),
                                "cert_fingerprint_sha256": event.get("cert_fingerprint_sha256"),
                            },
                        )
                    elif etype == "tls_settings_updated" and isinstance(event.get("project_id"), str):
                        await self.broadcast_room(
                            f"project:{event['project_id']}",
                            {
                                "type": "proxy.tls_settings_updated",
                                "project_id": event["project_id"],
                                "allow_invalid_upstream_tls": bool(event.get("allow_invalid_upstream_tls", False)),
                            },
                        )
                    elif etype == "intercept_item_held" and isinstance(event.get("project_id"), str):
                        await self.broadcast_room(
                            f"project:{event['project_id']}",
                            {
                                "type": "intercept.item_held",
                                "project_id": event["project_id"],
                                "item_id": event.get("item_id"),
                                "item_kind": event.get("item_kind"),
                                "expires_at": event.get("expires_at"),
                            },
                        )
                    elif etype == "intercept_item_resolved" and isinstance(event.get("project_id"), str):
                        await self.broadcast_room(
                            f"project:{event['project_id']}",
                            {
                                "type": "intercept.item_resolved",
                                "project_id": event["project_id"],
                                "item_id": event.get("item_id"),
                                "status": event.get("status"),
                                "decision": event.get("decision"),
                            },
                        )
                    elif etype == "intercept_queue_full" and isinstance(event.get("project_id"), str):
                        await self.broadcast_room(
                            f"project:{event['project_id']}",
                            {
                                "type": "intercept.queue_full",
                                "project_id": event["project_id"],
                                "queue_cap": event.get("queue_cap"),
                            },
                        )
                    elif etype == "intercept_settings_updated" and isinstance(event.get("project_id"), str):
                        await self.broadcast_room(
                            f"project:{event['project_id']}",
                            {
                                "type": "intercept.settings_updated",
                                "project_id": event["project_id"],
                                "intercept_http_requests": bool(event.get("intercept_http_requests", False)),
                                "intercept_http_responses": bool(event.get("intercept_http_responses", False)),
                                "intercept_ws_messages": bool(event.get("intercept_ws_messages", False)),
                            },
                        )
                    elif etype == "proxy_abort_acknowledged" and isinstance(event.get("project_id"), str):
                        await self.broadcast_room(
                            f"project:{event['project_id']}",
                            {
                                "type": "proxy.abort_acknowledged",
                                "project_id": event["project_id"],
                                "trigger": event.get("trigger"),
                                "aborted_total": event.get("aborted_total"),
                                "elapsed_ms": event.get("elapsed_ms"),
                            },
                        )
                    elif (
                        etype
                        in {
                            "history.capacity_warning",
                            "history.capacity_blocked",
                            "history.capacity_resumed",
                            "history.items_deleted",
                        }
                        and isinstance(event.get("project_id"), str)
                    ):
                        await self.broadcast_room(f"project:{event['project_id']}", event)
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self._healthy = False
                logger.error("WS revocation listener error (%s); closing active sockets fail-closed.", type(exc).__name__)
                await self.close_all(code=1011, reason="SERVICE_UNAVAILABLE")
                await asyncio.sleep(1.0)
            finally:
                try:
                    await pubsub.aclose()
                except Exception:
                    pass
