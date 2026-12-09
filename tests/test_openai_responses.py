from __future__ import annotations

import io
import json

import pytest

from omega import openai_responses


def test_responses_request_uses_fixed_endpoint_and_disables_storage(monkeypatch):
    captured = {}
    monkeypatch.setenv("IAOGPT_TEST_OPENAI_KEY", "test-secret")

    class FakeOpener:
        def open(self, request, timeout):
            captured["url"] = request.full_url
            captured["headers"] = dict(request.header_items())
            captured["timeout"] = timeout
            captured["body"] = json.loads(request.data.decode("utf-8"))
            return io.BytesIO(json.dumps({
                "model": "gpt-test-reported",
                "output_text": "Respuesta GPT de prueba",
            }).encode("utf-8"))

    def fake_build_opener(*handlers):
        captured["redirects_blocked"] = any(
            handler is openai_responses._NoRedirect
            or (
                isinstance(handler, openai_responses._NoRedirect)
                or (
                    isinstance(handler, type)
                    and issubclass(handler, openai_responses._NoRedirect)
                )
            )
            for handler in handlers
        )
        return FakeOpener()

    monkeypatch.setattr(openai_responses.urllib.request, "build_opener", fake_build_opener)
    text, model = openai_responses.request({
        "key_env": "IAOGPT_TEST_OPENAI_KEY",
        "model": "gpt-test",
        "tools": [{"type": "web_search"}],
    }, [{"role": "user", "content": "Hola"}], timeout=7)

    assert text == "Respuesta GPT de prueba"
    assert model == "gpt-test-reported"
    assert captured["url"] == "https://api.openai.com/v1/responses"
    assert captured["body"]["store"] is False
    assert captured["body"]["tools"] == [{"type": "web_search"}]
    assert captured["body"]["input"] == [{"role": "user", "content": "Hola"}]
    assert captured["timeout"] == 7
    assert captured["redirects_blocked"] is True


def test_responses_request_rejects_missing_secret(monkeypatch):
    monkeypatch.delenv("IAOGPT_MISSING_OPENAI_KEY", raising=False)
    with pytest.raises(RuntimeError, match="not configured"):
        openai_responses.request({
            "key_env": "IAOGPT_MISSING_OPENAI_KEY",
            "model": "gpt-test",
        }, [{"role": "user", "content": "Hola"}])


def test_responses_request_rejects_unapproved_tools(monkeypatch):
    monkeypatch.setenv("IAOGPT_TEST_OPENAI_KEY", "test-secret")
    with pytest.raises(ValueError, match="unsupported"):
        openai_responses.request({
            "key_env": "IAOGPT_TEST_OPENAI_KEY",
            "model": "gpt-test",
            "tools": [{"type": "mcp", "server_url": "https://untrusted.example"}],
        }, [{"role": "user", "content": "Hola"}])


def test_responses_extracts_text_from_output_items():
    assert openai_responses._extract_text({
        "output": [{
            "type": "message",
            "content": [
                {"type": "output_text", "text": "Primera"},
                {"type": "output_text", "text": "Segunda"},
            ],
        }],
    }) == "Primera\\nSegunda"


def test_responses_request_rejects_non_user_facing_output():
    with pytest.raises(ValueError, match="empty"):
        openai_responses._extract_text({"output": [{"type": "reasoning"}]})


def test_responses_redirect_handler_refuses_redirect_targets():
    handler = openai_responses._NoRedirect()
    assert handler.redirect_request(
        None, None, 307, "Temporary Redirect", {}, "https://attacker.example/steal"
    ) is None
