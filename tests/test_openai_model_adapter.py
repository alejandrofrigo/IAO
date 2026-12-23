"""OpenAI Chat Completions adapter contract tests without live credentials."""
import json

from omega.adapters.model import AdapterLimits, HttpsModelAdapter, adapter_from_env


def test_openai_chat_completions_request_and_response():
    calls = []

    def transport(url, headers, body, timeout):
        calls.append((url, headers, json.loads(body), timeout))
        payload = {
            "choices": [{
                "message": {"content": "IAOGPT OpenAI adapter ready"},
            }],
        }
        return 200, json.dumps(payload).encode("utf-8")

    adapter = HttpsModelAdapter(
        "openai", "gpt-4.1-mini", "test-secret",
        AdapterLimits(), transport=transport,
    )
    answer = adapter.chat([{"role": "user", "content": "status"}])

    assert answer == "IAOGPT OpenAI adapter ready"
    url, headers, payload, timeout = calls[0]
    assert url == "https://api.openai.com/v1/chat/completions"
    assert headers["Authorization"] == "Bearer test-secret"
    assert payload["model"] == "gpt-4.1-mini"
    assert payload["messages"][-1] == {"role": "user", "content": "status"}
    assert timeout > 0
    assert "test-secret" not in repr(adapter)


def test_openai_adapter_is_selected_from_environment():
    adapter = adapter_from_env({
        "MODEL_ADAPTER": "openai",
        "MODEL_ID": "gpt-4.1-mini",
        "OPENAI_API_KEY": "test-secret",
    })
    assert isinstance(adapter, HttpsModelAdapter)
    assert adapter.provider == "openai"
    assert "test-secret" not in repr(adapter)
