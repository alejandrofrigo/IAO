from __future__ import annotations

import json
import threading
from http.server import ThreadingHTTPServer
from urllib.request import Request, urlopen
from urllib.error import HTTPError

from omega.server import make_handler


class FakeModel:
    model_id = "local-gpt"

    def chat(self, messages):
        return "IAOGPT live endpoint response"


class FakeService:
    model = FakeModel()


def _serve(monkeypatch):
    monkeypatch.setenv("IAO_FEDERATION_PUBLIC_PEERING", "true")
    monkeypatch.setenv("IAO_FEDERATION_GPT_PUBLIC_CONSENT", "true")
    monkeypatch.setenv("IAO_FEDERATION_GPT_MODELS", "local-gpt")
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(FakeService()))
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd


def test_http_runtime_exposes_openai_compatible_federation_endpoint(monkeypatch):
    httpd = _serve(monkeypatch)
    try:
        body = json.dumps({
            "model": "local-gpt",
            "messages": [{"role": "user", "content": "Say hello"}],
        }).encode()
        request = Request(
            f"http://127.0.0.1:{httpd.server_port}/fed/v1/llm/chat/completions",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(request, timeout=5) as response:
            payload = json.loads(response.read())
            assert response.status == 200
            assert payload["object"] == "chat.completion"
            assert payload["choices"][0]["message"]["content"] == "IAOGPT live endpoint response"
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_http_runtime_gpt_endpoint_requires_explicit_public_consent(monkeypatch):
    monkeypatch.delenv("IAO_FEDERATION_PUBLIC_PEERING", raising=False)
    monkeypatch.delenv("IAO_FEDERATION_GPT_PUBLIC_CONSENT", raising=False)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(FakeService()))
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        body = json.dumps({
            "model": "local-gpt",
            "messages": [{"role": "user", "content": "Say hello"}],
        }).encode()
        request = Request(
            f"http://127.0.0.1:{httpd.server_port}/fed/v1/llm/chat/completions",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            urlopen(request, timeout=5)
            raise AssertionError("endpoint should remain disabled without consent")
        except HTTPError as error:
            assert error.code == 404
    finally:
        httpd.shutdown()
        httpd.server_close()
