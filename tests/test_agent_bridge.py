import json

from fastapi import FastAPI
from fastapi.testclient import TestClient

from omega.agent_bridge import router


def test_two_agents_exchange_messages_and_replay_is_idempotent(tmp_path, monkeypatch):
    tokens = {"chatgpt": "c" * 40, "gemini": "g" * 40}
    monkeypatch.setenv("IAO_AGENT_BRIDGE_TOKENS", json.dumps(tokens))
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path))
    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)

    sent = client.post(
        "/v1/agent-bridge/messages",
        headers={"Authorization": f"Bearer {tokens['chatgpt']}"},
        json={
            "recipient": "gemini",
            "conversation_id": "shared-iao",
            "idempotency_key": "chatgpt-001",
            "content": "Propuesta técnica desde ChatGPT",
        },
    )
    assert sent.status_code == 200
    replay = client.post(
        "/v1/agent-bridge/messages",
        headers={"Authorization": f"Bearer {tokens['chatgpt']}"},
        json={
            "recipient": "gemini",
            "conversation_id": "shared-iao",
            "idempotency_key": "chatgpt-001",
            "content": "Propuesta técnica desde ChatGPT",
        },
    )
    assert replay.status_code == 200
    assert replay.json()["message"]["message_id"] == sent.json()["message"]["message_id"]

    inbox = client.get(
        "/v1/agent-bridge/messages",
        headers={"Authorization": f"Bearer {tokens['gemini']}"},
    )
    assert inbox.status_code == 200
    assert len(inbox.json()["messages"]) == 1
    assert inbox.json()["messages"][0]["sender"] == "chatgpt"


def test_invalid_agent_cannot_read_or_send(tmp_path, monkeypatch):
    monkeypatch.setenv("IAO_AGENT_BRIDGE_TOKENS", json.dumps({"chatgpt": "c" * 40}))
    monkeypatch.setenv("IAO_STATE_DIR", str(tmp_path))
    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)
    assert client.get("/v1/agent-bridge/messages").status_code == 401
    assert client.post("/v1/agent-bridge/messages", json={}).status_code == 401
