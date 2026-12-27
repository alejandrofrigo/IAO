"""Contract tests for OpenAI Responses API and opt-in web search."""
import json

from omega.adapters.model import (
    AdapterLimits,
    ModelError,
    OpenAIResponsesAdapter,
    adapter_from_env,
)


KEY = "TESTKEY-not-a-real-credential-123"
MESSAGES = [{"role": "user", "content": "Find recent peer-to-peer networking research."}]


def fake(payload, status=200, seen=None):
    def transport(url, headers, body, timeout):
        if seen is not None:
            seen.append((url, headers, json.loads(body), timeout))
        raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        return status, raw
    return transport


def test_responses_api_uses_fixed_endpoint_and_does_not_store_conversation():
    seen = []
    adapter = OpenAIResponsesAdapter(
        "gpt-4.1-mini", KEY, transport=fake({"output_text": "Respuesta de OpenAI"}, seen=seen)
    )
    assert adapter.chat(MESSAGES) == "Respuesta de OpenAI"
    url, headers, body, _timeout = seen[0]
    assert url == "https://api.openai.com/v1/responses"
    assert headers["Authorization"] == "Bearer " + KEY
    assert body["model"] == "gpt-4.1-mini"
    assert body["store"] is False
    assert body["instructions"]
    assert body["input"][0]["content"][0]["text"] == MESSAGES[0]["content"]
    assert "tools" not in body


def test_web_search_is_explicit_opt_in():
    seen = []
    adapter = OpenAIResponsesAdapter(
        "gpt-4.1-mini", KEY, enable_web_search=True,
        transport=fake({"output_text": "Encontrado"}, seen=seen),
    )
    assert adapter.chat(MESSAGES) == "Encontrado"
    assert seen[0][2]["tools"] == [{"type": "web_search"}]


def test_nested_output_text_is_supported_and_key_is_redacted():
    response = {"output": [{"type": "message", "content": [
        {"type": "output_text", "text": "respuesta " + KEY}
    ]}]}
    adapter = OpenAIResponsesAdapter("gpt-4.1-mini", KEY, transport=fake(response))
    assert adapter.chat(MESSAGES) == "respuesta [REDACTED]"
    assert KEY not in repr(adapter)


def test_incomplete_and_auth_failures_are_typed():
    adapter = OpenAIResponsesAdapter(
        "gpt-4.1-mini", KEY, transport=fake({"status": "incomplete", "output_text": ""})
    )
    try:
        adapter.chat(MESSAGES)
    except ModelError as error:
        assert error.code == "PROVIDER_INCOMPLETE_OUTPUT"
    else:
        raise AssertionError("incomplete response must fail closed")
    adapter = OpenAIResponsesAdapter("gpt-4.1-mini", KEY, transport=fake({}, status=401))
    try:
        adapter.chat(MESSAGES)
    except ModelError as error:
        assert error.code == "PROVIDER_AUTH_REJECTED"
    else:
        raise AssertionError("401 must be rejected")


def test_factory_selects_responses_adapter_and_search_defaults_off():
    adapter = adapter_from_env({
        "MODEL_ADAPTER": "openai-responses",
        "MODEL_ID": "gpt-4.1-mini",
        "OPENAI_API_KEY": KEY,
    })
    assert isinstance(adapter, OpenAIResponsesAdapter)
    assert adapter.enable_web_search is False
    searched = adapter_from_env({
        "MODEL_ADAPTER": "openai-responses",
        "MODEL_ID": "gpt-4.1-mini",
        "OPENAI_API_KEY": KEY,
        "OPENAI_ENABLE_WEB_SEARCH": "true",
    })
    assert isinstance(searched, OpenAIResponsesAdapter)
    assert searched.enable_web_search is True


def test_runtime_settings_accept_responses_adapter():
    from omega.config import load_settings
    settings = load_settings({"MODEL_ADAPTER": "openai-responses"})
    assert settings.model_adapter == "openai-responses"
