"""Authenticated, least-privilege A2A bridge for ChatGo.

ChatGo exposes an A2A agent card and HTTP+JSON message endpoint when its
owner enables the Web listener. This adapter treats ChatGo as an application
agent, never as a libp2p transport peer. It performs no tool execution and
does not expose IAOGPT credentials to remote agents.
"""
from __future__ import annotations

import asyncio
import json
import re
import secrets
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit, urlunsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class ChatGoA2AError(RuntimeError):
    """Raised when ChatGo discovery or an A2A exchange fails."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req: Request, fp: Any, code: int, msg: str,
                         headers: Any, newurl: str) -> None:
        return None


class ChatGoA2AClient:
    """Small synchronous A2A client with an async reasoning adapter.

    Only HTTPS is accepted for remote hosts. Plain HTTP is allowed solely for
    loopback development endpoints. Redirects are rejected to prevent bearer
    tokens from being forwarded to another origin.
    """

    def __init__(self, base_url: str, bearer_token: str, *, timeout: float = 15.0):
        parsed = urlsplit(base_url.strip())
        host = (parsed.hostname or "").lower()
        loopback = host in {"localhost", "127.0.0.1", "::1"}
        if parsed.scheme not in ({"https", "http"} if loopback else {"https"}):
            raise ValueError("CHATGO_A2A_URL_MUST_USE_HTTPS")
        if not host or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("CHATGO_A2A_URL_INVALID")
        if not bearer_token or len(bearer_token) > 8192:
            raise ValueError("CHATGO_A2A_BEARER_TOKEN_REQUIRED")
        if not 1 <= timeout <= 60:
            raise ValueError("CHATGO_A2A_TIMEOUT_INVALID")
        path = parsed.path.rstrip("/")
        if path.endswith("/.well-known/agent-card.json"):
            path = path[: -len("/.well-known/agent-card.json")]
        self._origin = urlunsplit((parsed.scheme, parsed.netloc, path, "", ""))
        self._token = bearer_token
        self._timeout = timeout
        self._opener = build_opener(_NoRedirect())

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        url = self._origin + path
        data = None if body is None else json.dumps(
            body, separators=(",", ":"), ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
        headers = {
            "Accept": "application/a2a+json",
            "A2A-Version": "1.0",
            "Authorization": f"Bearer {self._token}",
        }
        if data is not None:
            headers["Content-Type"] = "application/a2a+json"
        request = Request(url, data=data, headers=headers, method=method)
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                if response.status != 200:
                    raise ChatGoA2AError(f"CHATGO_A2A_HTTP_{response.status}")
                raw = response.read(1_048_577)
        except HTTPError as exc:
            raise ChatGoA2AError(f"CHATGO_A2A_HTTP_{exc.code}") from exc
        except (URLError, TimeoutError, OSError) as exc:
            raise ChatGoA2AError("CHATGO_A2A_CONNECTION_FAILED") from exc
        if len(raw) > 1_048_576:
            raise ChatGoA2AError("CHATGO_A2A_RESPONSE_TOO_LARGE")
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ChatGoA2AError("CHATGO_A2A_JSON_INVALID") from exc
        if not isinstance(value, dict):
            raise ChatGoA2AError("CHATGO_A2A_RESPONSE_INVALID")
        return value

    @property
    def base_url(self) -> str:
        """Return the configured origin without exposing the bearer token."""
        return self._origin

    def discover(self) -> dict[str, Any]:
        """Fetch and validate the ChatGo A2A agent card."""
        card = self._request("GET", "/.well-known/agent-card.json")
        if not isinstance(card.get("name"), str) or not card["name"].strip():
            raise ChatGoA2AError("CHATGO_A2A_AGENT_CARD_INVALID")
        if len(card["name"]) > 200:
            raise ChatGoA2AError("CHATGO_A2A_AGENT_CARD_INVALID")
        return card

    def send_message(self, prompt: str, *, context_id: str | None = None) -> dict[str, Any]:
        """Send one text-only A2A message; never invoke MCP tools or ACP commands."""
        if not isinstance(prompt, str) or not prompt.strip() or len(prompt) > 32_000:
            raise ValueError("CHATGO_A2A_PROMPT_INVALID")
        message: dict[str, Any] = {
            "messageId": secrets.token_hex(16),
            "role": "user",
            "parts": [{"text": prompt}],
        }
        if context_id:
            if len(context_id) > 256:
                raise ValueError("CHATGO_A2A_CONTEXT_ID_INVALID")
            message["contextId"] = context_id
        return self._request("POST", "/a2a/message:send", {"message": message})

    async def reasoning_handler(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Adapt the bridge to IAOGPT's async federation reasoning callback."""
        prompt = payload.get("prompt")
        if not isinstance(prompt, str):
            raise ValueError("CHATGO_A2A_PROMPT_REQUIRED")
        response = await asyncio.to_thread(self.send_message, prompt)
        text_parts: list[str] = []

        def collect_text(value: Any) -> None:
            if isinstance(value, dict):
                text = value.get("text")
                if isinstance(text, str) and text:
                    text_parts.append(text)
                for key in ("parts", "message", "messages", "artifacts", "task", "result"):
                    if key in value:
                        collect_text(value[key])
            elif isinstance(value, list):
                for item in value:
                    collect_text(item)

        collect_text(response)
        content = "\n".join(dict.fromkeys(text_parts))[:24_000]
        if not content:
            raise ChatGoA2AError("CHATGO_A2A_TEXT_RESPONSE_MISSING")
        return {
            "content": content,
            "model": "ChatGo A2A",
            "usage": {},
        }


def _local_chatgo_credentials() -> tuple[str, str] | None:
    """Discover a same-user ChatGo desktop listener from its saved config.

    We deliberately do not enable ChatGo Web, change its token, or read its
    runtime logs. Auto-discovery works only when the owner has already enabled
    Web and saved a persistent token in ~/.chatgo/config.yaml.
    """
    path = Path.home() / ".chatgo" / "config.yaml"
    try:
        if path.parent.is_symlink() or path.is_symlink() or not path.is_file() or path.stat().st_size > 262_144:
            return None
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None
    enabled = re.search(r"(?m)^\s*web_enabled\s*:\s*(true|yes|1)\s*(?:#.*)?$", raw, re.I)
    token_match = re.search(r"(?m)^\s*web_token\s*:\s*(.*?)\s*(?:#.*)?$", raw)
    if not enabled or not token_match:
        return None
    token = token_match.group(1).strip()
    if len(token) >= 2 and token[0] == token[-1] and token[0] in {"'", '"'}:
        token = token[1:-1]
    if not token or token.lower() in {"null", "none", "~"} or len(token) > 8192:
        return None
    return "http://127.0.0.1:8422", token


def client_from_environment() -> ChatGoA2AClient | None:
    """Resolve explicit remote config first, then same-user local ChatGo config."""
    import os

    endpoint = os.environ.get("IAOGPT_CHATGO_A2A_URL", "").strip()
    token = os.environ.get("IAOGPT_CHATGO_A2A_TOKEN", "")
    if endpoint or token:
        if not endpoint or not token:
            raise ValueError("CHATGO_A2A_URL_AND_TOKEN_REQUIRED")
        return ChatGoA2AClient(endpoint, token)
    local = _local_chatgo_credentials()
    if local is None:
        return None
    return ChatGoA2AClient(*local)
