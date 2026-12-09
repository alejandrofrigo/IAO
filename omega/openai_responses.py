"""Native OpenAI Responses API adapter for IAOGPT.

The adapter deliberately uses a fixed OpenAI API origin, requires an explicit
environment-variable secret reference, disables remote response storage by
default, and permits only explicitly configured built-in tools.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request


API_URL = "https://api.openai.com/v1/responses"
MAX_RESPONSE_BYTES = 2_000_000
_ALLOWED_TOOLS = {"web_search"}


def _configured_tools(provider: dict) -> list[dict]:
    raw = provider.get("tools", [])
    if not isinstance(raw, list) or len(raw) > 4:
        raise ValueError("invalid Responses API tools configuration")
    tools = []
    for item in raw:
        if not isinstance(item, dict) or item.get("type") not in _ALLOWED_TOOLS:
            raise ValueError("unsupported Responses API tool")
        tools.append({"type": item["type"]})
    return tools


def _input_items(messages: list[dict]) -> list[dict]:
    items = []
    for message in messages:
        if not isinstance(message, dict):
            raise ValueError("invalid chat message")
        role = message.get("role")
        content = message.get("content")
        if role not in {"system", "developer", "user", "assistant"}:
            raise ValueError("unsupported message role")
        if not isinstance(content, str) or len(content) > 100_000:
            raise ValueError("invalid message content")
        items.append({"role": role, "content": content})
    if not items:
        raise ValueError("empty Responses API input")
    return items


def _extract_text(payload: dict) -> str:
    direct = payload.get("output_text")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    chunks = []
    output = payload.get("output", [])
    if not isinstance(output, list):
        raise ValueError("invalid Responses API output")
    for item in output:
        if not isinstance(item, dict) or item.get("type") != "message":
            continue
        content = item.get("content", [])
        if not isinstance(content, list):
            continue
        for part in content:
            if (
                isinstance(part, dict)
                and part.get("type") in {"output_text", "text"}
                and isinstance(part.get("text"), str)
            ):
                chunks.append(part["text"])
    text = "\n".join(chunks).strip()
    if not text:
        raise ValueError("empty Responses API response")
    return text


def request(provider: dict, messages: list[dict], timeout: float = 25, *, api_key: str | None = None):
    """Call Responses API and return (text, reported_model)."""
    key_env = provider.get("key_env")
    if not isinstance(key_env, str) or not key_env or not key_env.replace("_", "").isalnum():
        raise ValueError("OpenAI API key environment reference is required")
    api_key = api_key if api_key is not None else os.environ.get(key_env, "")
    if not api_key:
        raise RuntimeError("OpenAI API key is not configured")
    model = provider.get("model")
    if not isinstance(model, str) or not model.strip() or len(model) > 120:
        raise ValueError("invalid Responses API model")
    body = {
        "model": model.strip(),
        "input": _input_items(messages),
        "store": False,
        "tools": _configured_tools(provider),
    }
    max_output_tokens = provider.get("max_output_tokens", 2048)
    if not isinstance(max_output_tokens, int) or not 1 <= max_output_tokens <= 16_384:
        raise ValueError("invalid max_output_tokens")
    body["max_output_tokens"] = max_output_tokens
    req = urllib.request.Request(
        API_URL,
        data=json.dumps(body, separators=(",", ":")).encode("utf-8"),
        headers={
            "Authorization": "Bearer " + api_key,
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        # Never surface provider response bodies, which may contain sensitive data.
        raise RuntimeError("OpenAI Responses API request failed") from exc
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError("Responses API response exceeds size limit")
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("invalid Responses API payload")
    reported_model = payload.get("model")
    if not isinstance(reported_model, str) or not reported_model.strip():
        reported_model = None
    else:
        reported_model = reported_model.strip()[:120]
    return _extract_text(payload), reported_model
