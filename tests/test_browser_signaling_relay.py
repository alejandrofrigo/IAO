from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from omega.browser_signaling_relay import router


def _client() -> TestClient:
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def _join(room: str, peer_id: str) -> dict[str, str]:
    return {
        "type": "join",
        "room": room,
        "peerId": peer_id,
        "protocol": "iaogpt-federation-v1",
    }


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
    peer_a = "peer-a-01234567890123456789"
    peer_b = "peer-b-01234567890123456789"

    with _client() as client:
        with client.websocket_connect(
            f"/v1/browser-signaling/{room}",
            headers={"origin": "https://alejandrofrigo.github.io"},
        ) as a:
            a.send_json(_join(room, peer_a))
            with client.websocket_connect(
                f"/v1/browser-signaling/{room}",
                headers={"origin": "https://alejandrofrigo.github.io"},
            ) as b:
                b.send_json(_join(room, peer_b))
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
