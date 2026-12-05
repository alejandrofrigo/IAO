from __future__ import annotations

import json

from omega import llm_router


class FakeResponse:
    def __init__(self, payload: dict):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self, _limit: int):
        return json.dumps(self.payload).encode("utf-8")


def test_gemini_openai_compatible_gateway_uses_secret_and_records_safe_metadata(
    monkeypatch, tmp_path,
):
    config = tmp_path / "llm-providers.json"
    state = tmp_path / "llm-health.json"
    config.write_text(json.dumps({
        "providers": [{
            "id": "gemini",
            "enabled": True,
            "url": "https://generativelanguage.googleapis.com/v1beta/openai",
            "model": "gemini-2.5-flash",
            "key_env": "GEMINI_API_KEY",
            "priority": 1,
        }]
    }), encoding="utf-8")
    monkeypatch.setattr(llm_router, "CONFIG", config)
    monkeypatch.setattr(llm_router, "STATE", state)
    monkeypatch.setenv("GEMINI_API_KEY", "test-gemini-secret-never-persist")
    captured = {}

    def fake_urlopen(request, timeout):
        captured["url"] = request.full_url
        captured["authorization"] = request.get_header("Authorization")
        captured["timeout"] = timeout
        captured["payload"] = json.loads(request.data.decode("utf-8"))
        return FakeResponse({
            "model": "gemini-2.5-flash",
            "choices": [{"message": {"content": "IAO Gemini response"}}],
        })

    monkeypatch.setattr(llm_router.urllib.request, "urlopen", fake_urlopen)
    result = llm_router.chat_with_metadata(
        [{"role": "user", "content": "test prompt"}],
        timeout=7,
    )

    assert captured["url"] == (
        "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
    )
    assert captured["authorization"] == "Bearer test-gemini-secret-never-persist"
    assert captured["timeout"] == 7
    assert captured["payload"]["model"] == "gemini-2.5-flash"
    assert result["reply"] == "IAO Gemini response"
    assert result["model_identity"]["provider_id"] == "gemini"
    assert result["model_identity"]["configured_model"] == "gemini-2.5-flash"
    assert "test-gemini-secret-never-persist" not in state.read_text(encoding="utf-8")



def test_router_model_adapter_falls_back_to_configured_model(monkeypatch):
    from omega.adapters.model import ModelError

    class Fallback:
        def chat(self, messages):
            assert messages[-1]["role"] == "user"
            return "Local configured model response"

    monkeypatch.setattr(
        llm_router, "chat_with_metadata",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("provider down")),
    )
    adapter = llm_router.RouterModelAdapter(fallback=Fallback())
    result = adapter.chat_with_metadata([{"role": "user", "content": "hello"}])
    assert result["reply"] == "Local configured model response"
    assert result["model_identity"]["identity_status"] == "local_fallback"
