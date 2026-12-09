"""Native OpenAI Responses API adapter for IAOGPT.

Uses a fixed API origin, explicit credentials, stateless responses, bounded
payloads, and an allowlisted read-only local function tool.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from collections.abc import Callable

API_URL = "https://api.openai.com/v1/responses"
MAX_RESPONSE_BYTES = 2_000_000
MAX_TOOL_OUTPUT_BYTES = 16_000
MAX_TOOL_ROUNDS = 3
_ALLOWED_TOOLS = {"web_search"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Never forward an API credential to a redirect target."""

    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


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


def _reported_model(payload: dict) -> str | None:
    model = payload.get("model")
    if not isinstance(model, str) or not model.strip():
        return None
    return model.strip()[:120]


def _send(provider: dict, input_items: list[dict], tools: list[dict],
          timeout: float, api_key: str) -> dict:
    model = provider.get("model")
    if not isinstance(model, str) or not model.strip() or len(model) > 120:
        raise ValueError("invalid Responses API model")
    max_output_tokens = provider.get("max_output_tokens", 2048)
    if (isinstance(max_output_tokens, bool) or not isinstance(max_output_tokens, int)
            or not 1 <= max_output_tokens <= 16_384):
        raise ValueError("invalid max_output_tokens")
    body = {
        "model": model.strip(),
        "input": input_items,
        "store": False,
        "tools": tools,
        "max_output_tokens": max_output_tokens,
    }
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
        opener = urllib.request.build_opener(_NoRedirect)
        with opener.open(req, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        # Never surface provider response bodies, which may contain sensitive data.
        raise RuntimeError("OpenAI Responses API request failed") from exc
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError("Responses API response exceeds size limit")
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("invalid Responses API payload")
    return payload


def request(
    provider: dict,
    messages: list[dict],
    timeout: float = 25,
    *,
    api_key: str | None = None,
    function_tools: list[dict] | None = None,
    tool_executor: Callable[[str, dict], dict] | None = None,
):
    """Call Responses API, optionally executing a bounded allowlisted function loop."""
    key_env = provider.get("key_env")
    if not isinstance(key_env, str) or not key_env or not key_env.replace("_", "").isalnum():
        raise ValueError("OpenAI API key environment reference is required")
    secret = api_key if api_key is not None else os.environ.get(key_env, "")
    if not secret:
        raise RuntimeError("OpenAI API key is not configured")

    input_items = _input_items(messages)
    tools = _configured_tools(provider)
    if function_tools is not None:
        if not isinstance(function_tools, list) or len(function_tools) > 4:
            raise ValueError("invalid function tools configuration")
        for tool in function_tools:
            if (not isinstance(tool, dict) or tool.get("type") != "function"
                    or tool.get("name") != "knowledge_search"
                    or tool.get("strict") is not True):
                raise ValueError("unsupported function tool")
            tools.append(tool)
    if len(tools) > 5:
        raise ValueError("too many Responses API tools")

    for round_index in range(MAX_TOOL_ROUNDS + 1):
        payload = _send(provider, input_items, tools, timeout, secret)
        output = payload.get("output", [])
        if not isinstance(output, list):
            raise ValueError("invalid Responses API output")
        calls = [
            item for item in output
            if isinstance(item, dict) and item.get("type") == "function_call"
        ]
        if not calls:
            return _extract_text(payload), _reported_model(payload)
        if tool_executor is None or function_tools is None or round_index >= MAX_TOOL_ROUNDS:
            raise ValueError("Responses API requested an unavailable function")
        if len(calls) > 4:
            raise ValueError("too many function calls in one response")

        # Preserve every response output item, including reasoning items, as
        # required for a valid stateless Responses API continuation.
        input_items.extend(output)
        seen_call_ids = set()
        for call in calls:
            call_id = call.get("call_id")
            name = call.get("name")
            raw_arguments = call.get("arguments")
            if (not isinstance(call_id, str) or not 1 <= len(call_id) <= 256
                    or call_id in seen_call_ids or name != "knowledge_search"
                    or not isinstance(raw_arguments, str) or len(raw_arguments) > 4096):
                raise ValueError("invalid Responses API function call")
            seen_call_ids.add(call_id)
            try:
                arguments = json.loads(raw_arguments)
            except ValueError:
                raise ValueError("invalid function arguments") from None
            if not isinstance(arguments, dict):
                raise ValueError("invalid function arguments")
            try:
                result = tool_executor(name, arguments)
                if not isinstance(result, dict):
                    raise ValueError("invalid function result")
                result_json = json.dumps(result, separators=(",", ":"), ensure_ascii=False)
                if len(result_json.encode("utf-8")) > MAX_TOOL_OUTPUT_BYTES:
                    result_json = json.dumps({"error": "TOOL_OUTPUT_TOO_LARGE"})
            except Exception:
                # Tool failures are returned as inert data, never as authority.
                result_json = json.dumps({"error": "TOOL_EXECUTION_FAILED"})
            input_items.append({
                "type": "function_call_output",
                "call_id": call_id,
                "output": result_json,
            })

    raise ValueError("Responses API tool loop limit reached")
