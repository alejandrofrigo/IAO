from __future__ import annotations

import base64
import hashlib
import json
import time
from collections import deque

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from omega import browser_signaling_relay as relay
from omega.browser_signaling_relay import router


def _client() -> TestClient:
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def _join(room: str, seed: bytes) -> dict[str, str | int]:
    private_key = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed).digest())
    public_key = base64.b64encode(private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )).decode("ascii")
    body = {
        "type": "join",
        "room": room,
        "peerId": relay._libp2p_ed25519_peer_id(base64.b64decode(public_key)),
        "protocol": "iaogpt-federation-v1",
        "publicKey": public_key,
        "nonce": hashlib.sha256(seed + str(time.time_ns()).encode()).hexdigest(),
        "issuedAt": int(time.time() * 1000),
    }
    signature = private_key.sign(json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
    return {**body, "signature": base64.b64encode(signature).decode("ascii")}


def test_browser_signaling_relay_is_disabled_by_default(monkeypatch) -> None:
    monkeypatch.delenv("IAO_BROWSER_SIGNALING_RELAY_ENABLED", raising=False)
    with _client() as client:
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/v1/browser-signaling/test-room"):
                pass


def test_browser_signaling_relay_forwards_only_targeted_webrtc_envelopes(monkeypatch) -> None:
    monkeypatch.setenv("IAO_BROWSER_SIGNALING_RELAY_ENABLED", "true")
    monkeypatch.setenv("IAO_CORS_ORIGINS", "https://alejandrofrigo.github.io")
    room = "test-room"
    join_a = _join(room, b"peer-a")
    join_b = _join(room, b"peer-b")
    peer_a = str(join_a["peerId"])
    peer_b = str(join_b["peerId"])

    with _client() as client:
        with client.websocket_connect(
            f"/v1/browser-signaling/{room}",
            headers={"origin": "https://alejandrofrigo.github.io"},
        ) as a:
            a.send_json(join_a)
            with client.websocket_connect(
                f"/v1/browser-signaling/{room}",
                headers={"origin": "https://alejandrofrigo.github.io"},
            ) as b:
                b.send_json(join_b)
                assert a.receive_json() == {
                    "type": "peer_join", "room": room, "peerId": peer_b
                }
                assert b.receive_json() == {
                    "type": "peer_join", "room": room, "peerId": peer_a
                }

                envelope = {
                    "type": "signal",
                    "signalId": "signal-1",
                    "room": room,
                    "from": peer_a,
                    "to": peer_b,
                    "payload": {"kind": "offer", "description": {"type": "offer", "sdp": "opaque"}},
                }
                a.send_json(envelope)
                assert b.receive_json() == envelope


def test_browser_signaling_relay_rejects_forged_peer_id(monkeypatch) -> None:
    monkeypatch.setenv("IAO_BROWSER_SIGNALING_RELAY_ENABLED", "true")
    join = _join("test-room", b"peer-a")
    join["peerId"] = "forged-peer-id-0123456789"

    with _client() as client:
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(
                "/v1/browser-signaling/test-room",
                headers={"origin": "https://alejandrofrigo.github.io"},
            ) as socket:
                socket.send_json(join)
                socket.receive_json()


def test_browser_signaling_relay_rejects_replayed_join_nonce(monkeypatch) -> None:
    monkeypatch.setenv("IAO_BROWSER_SIGNALING_RELAY_ENABLED", "true")
    join = _join("test-room", b"peer-a")
    observer_join = _join("test-room", b"peer-observer")

    monkeypatch.setenv("IAO_CORS_ORIGINS", "https://alejandrofrigo.github.io")
    with _client() as client:
        with client.websocket_connect(
            "/v1/browser-signaling/test-room",
            headers={"origin": "https://alejandrofrigo.github.io"},
        ) as original:
            original.send_json(join)
            # A second member's peer_join notification proves the server has
            # processed and recorded the original nonce before replaying it.
            with client.websocket_connect(
                "/v1/browser-signaling/test-room",
                headers={"origin": "https://alejandrofrigo.github.io"},
            ) as observer:
                observer.send_json(observer_join)
                assert original.receive_json() == {
                    "type": "peer_join", "room": "test-room",
                    "peerId": observer_join["peerId"],
                }
                assert observer.receive_json() == {
                    "type": "peer_join", "room": "test-room",
                    "peerId": join["peerId"],
                }

            with pytest.raises(WebSocketDisconnect):
                with client.websocket_connect(
                    "/v1/browser-signaling/test-room",
                    headers={"origin": "https://alejandrofrigo.github.io"},
                ) as replay:
                    replay.send_json(join)
                    replay.receive_json()


def test_browser_signaling_relay_rejects_unapproved_origin(monkeypatch) -> None:
    monkeypatch.setenv("IAO_BROWSER_SIGNALING_RELAY_ENABLED", "true")
    monkeypatch.setenv("IAO_CORS_ORIGINS", "https://allowed.example")
    with _client() as client:
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect(
                "/v1/browser-signaling/test-room",
                headers={"origin": "https://unapproved.example"},
            ):
                pass


def test_browser_signaling_relay_rejects_missing_origin(monkeypatch) -> None:
    monkeypatch.setenv("IAO_BROWSER_SIGNALING_RELAY_ENABLED", "true")
    monkeypatch.setenv("IAO_CORS_ORIGINS", "https://alejandrofrigo.github.io")
    with _client() as client:
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/v1/browser-signaling/test-room"):
                pass


def test_join_nonce_cache_is_replay_safe_bounded_and_expires(monkeypatch) -> None:
    monkeypatch.setattr(relay, "_JOIN_NONCES", {})
    monkeypatch.setattr(relay, "_JOIN_NONCE_ORDER", deque())
    monkeypatch.setattr(relay, "_MAX_JOIN_NONCES", 1)
    monkeypatch.setattr(relay, "_JOIN_NONCE_TTL_SECONDS", 120.0)

    assert relay._consume_join_nonce("nonce-a", now=100.0) is None
    assert relay._consume_join_nonce("nonce-a", now=101.0) == "JOIN_NONCE_REPLAYED"
    assert relay._consume_join_nonce("nonce-b", now=102.0) == "JOIN_REPLAY_CACHE_CAPACITY"
    assert relay._consume_join_nonce("nonce-b", now=221.0) is None
    assert len(relay._JOIN_NONCES) == 1


def test_browser_identity_uses_canonical_libp2p_ed25519_peer_id() -> None:
    key = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"peer-a").digest())
    raw_public = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    peer_id = relay._libp2p_ed25519_peer_id(raw_public)
    assert peer_id.startswith("1")
    assert all(character in "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz" for character in peer_id)
    assert len(peer_id) >= 40
