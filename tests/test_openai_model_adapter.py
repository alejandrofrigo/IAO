"""OpenAI Responses API adapter contract tests."""
import json
from omega.adapters.model import HttpsModelAdapter, AdapterLimits, adapter_from_env


def test_openai_responses_request_and_parse_without_live_credentials():
    calls = []
    def transport(url, headers, body, timeout):
        calls.append((url, headers, json.loads(body)))
        return 200, json.dumps({"output": [{"type": "message", "content": [{"type": "output_text", "text": "IAO GPT bridge ready"}]}]}).encode()
    adapter = HttpsModelAdapter("openai", "gpt-4.1-mini", "test-secret", AdapterLimits(), transport)
    answer = adapter.chat([{"role": "user", "content": "status"}])
    assert answer == "IAO GPT bridge ready"
    url, headers, payload = calls[0]
    assert url == "https://api.openai.com/v1/responses"
    assert headers["Authorization"] == "Bearer test-secret"
    assert payload["model"] == "gpt-4.1-mini"
    assert payload["input"] == [{"role": "user", "content": "status"}]


def test_openai_adapter_selected_from_environment():
    adapter = adapter_from_env({"MODEL_ADAPTER": "openai", "MODEL_ID": "gpt-4.1-mini", "MODEL_API_KEY": "secret"})
    assert isinstance(adapter, HttpsModelAdapter)
    assert repr(adapter).find("secret") == -1
