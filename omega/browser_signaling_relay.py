"""Opt-in, stateless WebRTC signaling relay for browser federation peers.

The relay forwards only offer/answer/ICE envelopes. It never authenticates,
admits, signs for, or grants capabilities to peers; the browser data channel
performs the bilateral Ed25519 BASIC admission handshake.
"""
from __future__ import annotations

import asyncio
import json
import os
import re
import time
from collections import deque
from typing import Deque

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

router = APIRouter()
_rooms: dict[str, dict[str, WebSocket]] = {}
_rooms_lock = asyncio.Lock()
_ROOM_RE = re.compile(r"^[A-Za-z0-9_-]{1,96}$")
_MAX_ROOM_PEERS = 128
_MAX_SIGNAL_BYTES = 256 * 1024
_MAX_SIGNALS_PER_WINDOW = 120
_RATE_WINDOW_SECONDS = 10.0


def _enabled() -> bool:
    return os.environ.get("IAO_BROWSER_SIGNALING_RELAY_ENABLED", "").strip().lower() in {
        "1", "true", "yes", "on"
    }


def _allowed_origins() -> set[str]:
    raw = os.environ.get("IAO_CORS_ORIGINS", "https://alejandrofrigo.github.io")
    return {item.strip().rstrip("/") for item in raw.split(",") if item.strip()}


def _valid_peer_id(value: object) -> bool:
    return isinstance(value, str) and 20 <= len(value) <= 128 and value.isascii()


@router.websocket("/v1/browser-signaling/{room_id}")
async def browser_signaling_relay(websocket: WebSocket, room_id: str) -> None:
    """Forward bounded WebRTC signaling envelopes for one opt-in room."""
    if not _enabled():
        await websocket.close(code=1013, reason="BROWSER_SIGNALING_RELAY_DISABLED")
        return
    if not _ROOM_RE.fullmatch(room_id):
        await websocket.close(code=1008, reason="INVALID_ROOM_ID")
        return

    origin = websocket.headers.get("origin", "").rstrip("/")
    if origin and origin not in _allowed_origins():
        await websocket.close(code=1008, reason="ORIGIN_NOT_ALLOWED")
        return

    await websocket.accept()
    peer_id: str | None = None
    signal_times: Deque[float] = deque()

    try:
        try:
            raw_join = await asyncio.wait_for(websocket.receive_text(), timeout=10)
            if len(raw_join.encode("utf-8")) > 4096:
                raise ValueError("JOIN_TOO_LARGE")
            join = json.loads(raw_join)
        except (asyncio.TimeoutError, json.JSONDecodeError, ValueError):
            await websocket.close(code=1008, reason="INVALID_JOIN")
            return

        if not isinstance(join, dict) or join.get("type") != "join" or \
                join.get("room") != room_id or join.get("protocol") != "iaogpt-federation-v1" or \
                not _valid_peer_id(join.get("peerId")):
            await websocket.close(code=1008, reason="INVALID_JOIN")
            return

        peer_id = join["peerId"]
        async with _rooms_lock:
            members = _rooms.setdefault(room_id, {})
            if peer_id in members:
                await websocket.close(code=1008, reason="PEER_ALREADY_JOINED")
                return
            if len(members) >= _MAX_ROOM_PEERS:
                await websocket.close(code=1013, reason="ROOM_CAPACITY_REACHED")
                return
            existing = list(members.items())
            members[peer_id] = websocket

        for other_peer_id, other_socket in existing:
            try:
                await other_socket.send_json({
                    "type": "peer_join", "room": room_id, "peerId": peer_id
                })
                await websocket.send_json({
                    "type": "peer_join", "room": room_id, "peerId": other_peer_id
                })
            except Exception:
                continue

        while True:
            raw = await websocket.receive_text()
            now = time.monotonic()
            while signal_times and now - signal_times[0] > _RATE_WINDOW_SECONDS:
                signal_times.popleft()
            if len(signal_times) >= _MAX_SIGNALS_PER_WINDOW:
                await websocket.close(code=1013, reason="SIGNAL_RATE_LIMIT")
                return
            signal_times.append(now)

            if len(raw.encode("utf-8")) > _MAX_SIGNAL_BYTES:
                await websocket.close(code=1009, reason="SIGNAL_TOO_LARGE")
                return
            try:
                message = json.loads(raw)
            except json.JSONDecodeError:
                await websocket.close(code=1008, reason="INVALID_SIGNAL_JSON")
                return

            if not isinstance(message, dict) or message.get("type") != "signal" or \
                    message.get("room") != room_id or message.get("from") != peer_id or \
                    not isinstance(message.get("signalId"), str) or \
                    not isinstance(message.get("payload"), dict) or \
                    message["payload"].get("kind") not in {"offer", "answer", "ice"}:
                await websocket.close(code=1008, reason="INVALID_SIGNAL_ENVELOPE")
                return
            target = message.get("to")
            if target is not None and not _valid_peer_id(target):
                await websocket.close(code=1008, reason="INVALID_SIGNAL_TARGET")
                return

            async with _rooms_lock:
                recipients = [
                    (other_peer_id, other_socket)
                    for other_peer_id, other_socket in _rooms.get(room_id, {}).items()
                    if other_peer_id != peer_id and (target is None or other_peer_id == target)
                ]
            for _, other_socket in recipients:
                try:
                    await other_socket.send_json(message)
                except Exception:
                    continue

    except WebSocketDisconnect:
        pass
    except Exception:
        try:
            await websocket.close(code=1011, reason="SIGNAL_RELAY_ERROR")
        except Exception:
            pass
    finally:
        if peer_id is not None:
            async with _rooms_lock:
                members = _rooms.get(room_id, {})
                if members.get(peer_id) is websocket:
                    members.pop(peer_id, None)
                if not members:
                    _rooms.pop(room_id, None)
