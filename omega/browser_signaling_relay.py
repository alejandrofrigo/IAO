"""Opt-in, WebRTC signaling relay with bounded process-local replay protection for browser federation peers.

The relay forwards only offer/answer/ICE envelopes. It never authenticates,
admits, signs for, or grants capabilities to peers; the browser data channel
performs the bilateral Ed25519 BASIC admission handshake.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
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
_JOIN_NONCE_TTL_SECONDS = 120.0
_MAX_JOIN_NONCES = 100_000
_JOIN_NONCES: dict[str, float] = {}
_JOIN_NONCE_ORDER: Deque[tuple[str, float]] = deque()


def _enabled() -> bool:
    return os.environ.get("IAO_BROWSER_SIGNALING_RELAY_ENABLED", "").strip().lower() in {
        "1", "true", "yes", "on"
    }


def _allowed_origins() -> set[str]:
    raw = os.environ.get("IAO_CORS_ORIGINS", "https://alejandrofrigo.github.io")
    return {item.strip().rstrip("/") for item in raw.split(",") if item.strip()}


_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _libp2p_ed25519_peer_id(public_key: bytes) -> str:
    """Derive the canonical identity-multihash Peer ID for an Ed25519 key."""
    if len(public_key) != 32:
        raise ValueError("ED25519_PUBLIC_KEY_INVALID")
    protobuf_key = b"\\x08\\x01\\x12\\x20" + public_key
    multihash = b"\\x00" + bytes([len(protobuf_key)]) + protobuf_key
    zeros = len(multihash) - len(multihash.lstrip(b"\\x00"))
    number = int.from_bytes(multihash, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = _BASE58_ALPHABET[remainder] + encoded
    return "1" * zeros + (encoded or ("" if zeros else "1"))


def _valid_peer_id(value: object) -> bool:
    return isinstance(value, str) and 20 <= len(value) <= 128 and value.isascii()


def _verify_signed_join(join: object) -> tuple[str, str] | None:
    """Require proof of possession for the browser identity before room entry."""
    if not isinstance(join, dict):
        return None
    required = {"type", "room", "peerId", "protocol", "publicKey", "nonce", "issuedAt", "signature"}
    if set(join) != required or join.get("type") != "join" or join.get("protocol") != "iaogpt-federation-v1":
        return None
    peer_id = join.get("peerId")
    public_key_b64 = join.get("publicKey")
    nonce = join.get("nonce")
    issued_at = join.get("issuedAt")
    signature_b64 = join.get("signature")
    if (not _valid_peer_id(peer_id) or not isinstance(public_key_b64, str)
            or not isinstance(nonce, str) or not re.fullmatch(r"[A-Za-z0-9_-]{16,96}", nonce)
            or isinstance(issued_at, bool) or not isinstance(issued_at, (int, float))
            or abs(time.time() * 1000 - issued_at) > _JOIN_NONCE_TTL_SECONDS * 1000
            or not isinstance(signature_b64, str)):
        return None
    try:
        public_key = base64.b64decode(public_key_b64, validate=True)
        signature = base64.b64decode(signature_b64, validate=True)
        if len(public_key) != 32 or len(signature) != 64:
            return None
        expected_peer_id = _libp2p_ed25519_peer_id(public_key)
        if expected_peer_id != peer_id:
            return None
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        body = {key: value for key, value in join.items() if key != "signature"}
        canonical = json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, canonical)
    except Exception:
        return None
    return peer_id, nonce


def _consume_join_nonce(nonce: str, now: float | None = None) -> str | None:
    """Consume a fresh join nonce or return a stable fail-closed reason."""
    current = time.time() if now is None else now
    while _JOIN_NONCE_ORDER and _JOIN_NONCE_ORDER[0][1] <= current:
        expired_nonce, expired_at = _JOIN_NONCE_ORDER.popleft()
        if _JOIN_NONCES.get(expired_nonce) == expired_at:
            _JOIN_NONCES.pop(expired_nonce, None)
    if nonce in _JOIN_NONCES:
        return "JOIN_NONCE_REPLAYED"
    if len(_JOIN_NONCES) >= _MAX_JOIN_NONCES:
        return "JOIN_REPLAY_CACHE_CAPACITY"
    expires_at = current + _JOIN_NONCE_TTL_SECONDS
    _JOIN_NONCES[nonce] = expires_at
    _JOIN_NONCE_ORDER.append((nonce, expires_at))
    return None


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
    if origin not in _allowed_origins():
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

        verified_join = _verify_signed_join(join)
        if (verified_join is None or join.get("room") != room_id):
            await websocket.close(code=1008, reason="INVALID_OR_UNSIGNED_JOIN")
            return

        peer_id, nonce = verified_join
        async with _rooms_lock:
            nonce_error = _consume_join_nonce(nonce)
            if nonce_error == "JOIN_NONCE_REPLAYED":
                await websocket.close(code=1008, reason=nonce_error)
                return
            if nonce_error == "JOIN_REPLAY_CACHE_CAPACITY":
                await websocket.close(code=1013, reason=nonce_error)
                return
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
