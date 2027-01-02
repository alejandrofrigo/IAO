from __future__ import annotations

import asyncio
import json
import os
import threading
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from omega.chatgo_a2a import ChatGoA2AClient, client_from_environment
from omega import llm_router


class _Handler(BaseHTTPRequestHandler):
    requests: list[tuple[str, dict[str, str], dict | None]] = []

    def do_GET(self) -> None:
        self.__class__.requests.append((self.path, dict(self.headers), None))
        body = json.dumps({"name": "ChatGo Test Agent", "url": "http://127.0.0.1"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length))
        self.__class__.requests.append((self.path, dict(self.headers), payload))
        body = json.dumps({"message": {"role": "agent", "parts": [{"text": "pong"}]}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        return


class ChatGoA2ATests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def setUp(self) -> None:
        _Handler.requests.clear()
        self.client = ChatGoA2AClient(self.base_url, "test-secret")

    def test_discovers_agent_card_with_bearer_auth(self) -> None:
        card = self.client.discover()
        self.assertEqual(card["name"], "ChatGo Test Agent")
        path, headers, _ = _Handler.requests[-1]
        self.assertEqual(path, "/.well-known/agent-card.json")
        self.assertEqual(headers["Authorization"], "Bearer test-secret")
        self.assertEqual(headers["A2A-Version"], "1.0")

    def test_sends_only_text_message_to_a2a_endpoint(self) -> None:
        response = self.client.send_message("hello Genesis")
        self.assertIn("message", response)
        path, headers, payload = _Handler.requests[-1]
        self.assertEqual(path, "/a2a/message:send")
        self.assertEqual(headers["Authorization"], "Bearer test-secret")
        self.assertEqual(headers["A2A-Version"], "1.0")
        self.assertEqual(headers["Content-Type"], "application/a2a+json")
        self.assertEqual(payload["message"]["role"], "user")
        self.assertEqual(payload["message"]["parts"], [{"text": "hello Genesis"}])


    def test_reasoning_handler_returns_federation_compatible_text(self) -> None:
        self.client.send_message = lambda prompt: {
            "task": {"messages": [{"parts": [{"text": f"reply: {prompt}"}]}]}
        }
        result = asyncio.run(self.client.reasoning_handler({"prompt": "hello"}))
        self.assertEqual(result["content"], "reply: hello")
        self.assertEqual(result["model"], "ChatGo A2A")

    def test_router_auto_registers_configured_chatgo_agent(self) -> None:
        with patch.dict(os.environ, {
            "IAOGPT_CHATGO_A2A_URL": self.base_url,
            "IAOGPT_CHATGO_A2A_TOKEN": "test-secret",
        }):
            configured = [
                item for item in llm_router.providers()
                if item.get("transport") == "chatgo-a2a"
            ]
            self.assertEqual(len(configured), 1)
            answer, model = llm_router._request(
                configured[0],
                [{"role": "user", "content": "ping"}],
                timeout=3,
            )
            self.assertEqual(answer, "pong")
            self.assertEqual(model, "ChatGo Test Agent")

    def test_auto_discovers_saved_local_chatgo_config(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            config_dir = Path(directory) / ".chatgo"
            config_dir.mkdir()
            (config_dir / "config.yaml").write_text(
                'web_enabled: true\\nweb_token: "local-secret"\\n',
                encoding="utf-8",
            )
            with patch.dict(os.environ, {
                "IAOGPT_CHATGO_A2A_URL": "",
                "IAOGPT_CHATGO_A2A_TOKEN": "",
            }), patch.object(Path, "home", return_value=Path(directory)):
                client = client_from_environment()
                self.assertIsNotNone(client)
                self.assertEqual(client.base_url, "http://127.0.0.1:8422")
                self.assertEqual(client._token, "local-secret")
                provider = next(
                    item for item in llm_router.providers()
                    if item.get("transport") == "chatgo-a2a"
                )
                self.assertEqual(provider["url"], "http://127.0.0.1:8422")

    def test_rejects_remote_plain_http(self) -> None:
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            ChatGoA2AClient("http://chatgo.example:8422", "secret")

    def test_rejects_missing_token(self) -> None:
        with self.assertRaisesRegex(ValueError, "TOKEN_REQUIRED"):
            ChatGoA2AClient(self.base_url, "")

    def test_rejects_oversized_prompt(self) -> None:
        with self.assertRaisesRegex(ValueError, "PROMPT_INVALID"):
            self.client.send_message("x" * 32_001)


if __name__ == "__main__":
    unittest.main()
