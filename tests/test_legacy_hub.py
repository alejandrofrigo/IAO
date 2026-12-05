from fastapi.testclient import TestClient

from main import app


def test_legacy_hub_liveness_is_explicitly_retired():
    response = TestClient(app).get("/health/live")
    assert response.status_code == 200
    assert response.json()["role"] == "retired_legacy_hub"


def test_legacy_registration_and_chat_are_disabled():
    client = TestClient(app)
    assert client.post("/v1/federation/register", json={"url": "https://example.org"}).status_code == 410
    assert client.post("/v1/chat", json={"message": "hello"}).status_code == 410
    assert client.get("/v1/federation/nodes").status_code == 410
    assert client.get("/v1/federation/manifest").status_code == 410
