"""Tests for local-only model inference; no vendor API adapter exists in the sovereign runtime."""
import json

import pytest

from omega.adapters.model import (
    AdapterLimits,
    ModelError,
    OllamaModelAdapter,
    adapter_from_env,
)
from tests.test_service import Base


def local_transport(status=200, payload=None, seen=None):
    def transport(url, headers, body, timeout):
        if seen is not None:
            seen.append((url, headers, json.loads(body), timeout))
        response = payload if payload is not None else {"message": {"content": "local answer"}}
        raw = response if isinstance(response, bytes) else json.dumps(response).encode()
        return status, raw
    return transport


def test_ollama_uses_only_fixed_loopback_endpoint():
    seen = []
    adapter = OllamaModelAdapter("qwen2.5:7b", transport=local_transport(seen=seen))
    assert adapter.chat([{"role": "user", "content": "hello"}]) == "local answer"
    url, headers, payload, timeout = seen[0]
    assert url == "http://127.0.0.1:11434/api/chat"
    assert payload["model"] == "qwen2.5:7b"
    assert payload["messages"][-1] == {"role": "user", "content": "hello"}
    assert payload["stream"] is False
    assert "Authorization" not in headers
    assert timeout > 0


def test_model_factory_allows_only_disabled_or_local_ollama():
    assert adapter_from_env({}) is None
    assert adapter_from_env({"MODEL_ADAPTER": "disabled"}) is None
    adapter = adapter_from_env({"MODEL_ADAPTER": "ollama", "MODEL_ID": "qwen2.5:7b"})
    assert isinstance(adapter, OllamaModelAdapter)
    for provider in ("openai", "openai-responses", "anthropic", "gemini", "groq", "deepseek"):
        with pytest.raises(ValueError, match="CENTRAL_MODEL_PROVIDER_FORBIDDEN"):
            adapter_from_env({"MODEL_ADAPTER": provider, "MODEL_ID": "remote-model"})


def test_legacy_vendor_provider_environment_is_rejected():
    with pytest.raises(ValueError, match="CENTRAL_MODEL_PROVIDER_FORBIDDEN"):
        adapter_from_env({"MODEL_PROVIDER": "openai", "MODEL_ID": "gpt-model"})


def test_ollama_fails_closed_for_missing_model_and_bad_output():
    with pytest.raises(ValueError, match="MODEL_ID"):
        OllamaModelAdapter("")
    for status, payload, code in (
        (404, {}, "LOCAL_MODEL_NOT_FOUND"),
        (200, b"not-json", "PROVIDER_INVALID_OUTPUT"),
        (200, {"message": {"content": "  "}}, "PROVIDER_EMPTY_OUTPUT"),
    ):
        adapter = OllamaModelAdapter(
            "local-model", transport=local_transport(status, payload),
        )
        with pytest.raises(ModelError) as caught:
            adapter.chat([{"role": "user", "content": "hello"}])
        assert caught.value.code == code


def test_ollama_rejects_remote_endpoint_and_unbounded_prompt():
    with pytest.raises(ModelError, match="LOCAL_MODEL_ENDPOINT_REFUSED"):
        OllamaModelAdapter._local_transport(
            "http://example.com/api/chat", {}, b"{}", 1,
        )
    adapter = OllamaModelAdapter(
        "local-model", AdapterLimits(max_prompt_chars=1),
        transport=local_transport(),
    )
    with pytest.raises(ModelError, match="INVALID_PROMPT"):
        adapter.chat([{"role": "user", "content": "too long"}])


class ChatEndpointTests(Base):
    def setUp(self):
        super().setUp()
        self.svc.store.close()
        self.mk(model_adapter=OllamaModelAdapter(
            "local-test",
            transport=local_transport(payload={"message": {"content": "hola"}}),
        ))

    def test_chat_ok_persists_audits_and_is_isolated(self):
        h = self.tok("alice")
        _, c = self.call("POST", "/v1/conversations", h, {"title": "t"})
        st, r = self.call("POST", "/v1/chat", h, {
            "conversation_id": c["conversation_id"], "message": "hello",
        })
        assert (st, r["authority"], r["reply"]) == (
            200, "NON_AUTHORITATIVE_MODEL_OUTPUT", "hola",
        )
        _, m = self.call("GET", f"/v1/conversations/{c['conversation_id']}/messages", h)
        assert [x["role"] for x in m["messages"]] == ["USER", "ASSISTANT"]
        st, _ = self.call("POST", "/v1/chat", self.tok("bob"), {
            "conversation_id": c["conversation_id"], "message": "x",
        })
        assert st == 404
        _, ev = self.call("GET", "/v1/audit/events", h)
        blob = json.dumps(ev)
        assert "CHAT_COMPLETED" in blob
        assert "hello" not in blob
