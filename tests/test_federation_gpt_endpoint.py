from __future__ import annotations

from omega import federation_gpt_endpoint as endpoint


class FakeModel:
    model_id = "local-gpt"

    def __init__(self):
        self.calls = []

    def chat(self, messages):
        self.calls.append(messages)
        return "Local GPT answer"


class FakeService:
    def __init__(self):
        self.model = FakeModel()


def _enable(monkeypatch):
    monkeypatch.setenv("IAO_FEDERATION_PUBLIC_PEERING", "true")
    monkeypatch.setenv("IAO_FEDERATION_GPT_PUBLIC_CONSENT", "true")
    monkeypatch.setenv("IAO_FEDERATION_GPT_MODELS", "local-gpt")
    endpoint._HITS.clear()


def test_public_manifest_requires_explicit_consent_and_local_model(monkeypatch):
    service = FakeService()
    monkeypatch.delenv("IAO_FEDERATION_PUBLIC_PEERING", raising=False)
    monkeypatch.delenv("IAO_FEDERATION_GPT_PUBLIC_CONSENT", raising=False)
    assert endpoint.public_manifest(service, "https://node.example") is None
    _enable(monkeypatch)
    manifest = endpoint.public_manifest(service, "https://node.example")
    assert manifest == {
        "protocol": endpoint.PROTOCOL,
        "endpoint": "https://node.example" + endpoint.CHAT_PATH,
        "models": ["local-gpt"],
        "consent": True,
    }
    assert endpoint.public_manifest(service, "http://127.0.0.1") is None


def test_public_manifest_does_not_advertise_unknown_models(monkeypatch):
    _enable(monkeypatch)
    monkeypatch.setenv("IAO_FEDERATION_GPT_MODELS", "local-gpt,other-model")
    assert endpoint.public_manifest(FakeService(), "https://node.example") is None


def test_public_chat_completion_uses_only_local_model_adapter(monkeypatch):
    _enable(monkeypatch)
    service = FakeService()
    status, result = endpoint.handle_chat_completion(
        service,
        {
            "model": "local-gpt",
            "messages": [{"role": "user", "content": "Reason with me"}],
            "stream": False,
        },
        client_ip="198.51.100.10",
    )
    assert status == 200
    assert result["object"] == "chat.completion"
    assert result["choices"][0]["message"]["content"] == "Local GPT answer"
    assert service.model.calls[0][-1]["content"] == "Reason with me"


def test_public_chat_completion_rejects_unadvertised_model_and_tool_execution(monkeypatch):
    _enable(monkeypatch)
    service = FakeService()
    status, _ = endpoint.handle_chat_completion(
        service,
        {"model": "other-model", "messages": [{"role": "user", "content": "hello"}]},
        client_ip="198.51.100.11",
    )
    assert status == 400
    status, _ = endpoint.handle_chat_completion(
        service,
        {
            "model": "local-gpt",
            "messages": [{"role": "user", "content": "hello"}],
            "tools": [{"type": "function"}],
        },
        client_ip="198.51.100.12",
    )
    assert status == 400


def test_public_chat_completion_rate_limited(monkeypatch):
    _enable(monkeypatch)
    service = FakeService()
    payload = {
        "model": "local-gpt",
        "messages": [{"role": "user", "content": "hello"}],
    }
    for _ in range(endpoint.RATE_LIMIT_PER_MINUTE):
        status, _ = endpoint.handle_chat_completion(
            service, payload, client_ip="198.51.100.13",
        )
        assert status == 200
    status, result = endpoint.handle_chat_completion(
        service, payload, client_ip="198.51.100.13",
    )
    assert status == 429
    assert result["error"]["message"] == "RATE_LIMITED"
