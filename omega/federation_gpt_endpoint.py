"""Opt-in public OpenAI-compatible endpoint for IAO federation peers.

This module deliberately serves only a locally configured model adapter. It
never routes a peer request back through the federated router, which prevents
recursive fan-out. Public access is disabled unless the operator explicitly
opts in via environment configuration.
"""
from __future__ import annotations

import os
import threading
import time
import uuid
from collections import defaultdict, deque
from urllib.parse import urlsplit

CAPABILITY = "llm.openai_compatible.chat_completions"
PROTOCOL = "openai-compatible-chat-completions-v1"
CHAT_PATH = "/fed/v1/llm/chat/completions"
MAX_MESSAGES = 20
MAX_PROMPT_CHARS = 40_000
MAX_MESSAGE_CHARS = 20_000
MAX_MODELS = 16
RATE_LIMIT_PER_MINUTE = 20

_HITS: dict[str, deque[float]] = defaultdict(deque)
_LOCK = threading.Lock()


def _enabled() -> bool:
    return (
        os.environ.get("IAO_FEDERATION_PUBLIC_PEERING", "").strip().lower() == "true"
        and os.environ.get("IAO_FEDERATION_GPT_PUBLIC_CONSENT", "").strip().lower() == "true"
    )


def _local_adapter(service):
    model = getattr(service, "model", None)
    if model is None:
        return None
    # Never use RouterModelAdapter itself here: it can route back to this node
    # through its federated peer list and cause recursive fan-out.
    if hasattr(model, "fallback"):
        return getattr(model, "fallback")
    return model


def _model_ids(adapter) -> list[str]:
    configured = os.environ.get("IAO_FEDERATION_GPT_MODELS", "").strip()
    values = [item.strip() for item in configured.split(",") if item.strip()]
    if not values:
        model_id = getattr(adapter, "model_id", None)
        values = [model_id] if isinstance(model_id, str) and model_id.strip() else []
    if not 1 <= len(values) <= MAX_MODELS:
        return []
    if any(len(item) > 120 or any(ord(ch) < 33 for ch in item) for item in values):
        return []
    if len(set(values)) != len(values):
        return []
    actual = getattr(adapter, "model_id", None)
    if not isinstance(actual, str) or not actual:
        return []
    if any(item != actual for item in values):
        # A single local adapter cannot truthfully advertise model IDs it cannot serve.
        return []
    return values


def public_manifest(service, origin: str) -> dict | None:
    """Return a signed-publication payload only when explicit public consent is active."""
    if not _enabled():
        return None
    try:
        parsed = urlsplit(origin)
        hostname = parsed.hostname or ""
        https = (
            parsed.scheme == "https" and bool(hostname)
            and parsed.port in (None, 443)
        )
        onion = (
            parsed.scheme == "http" and hostname.endswith(".onion")
            and len(hostname) == 62
            and all(ch in "abcdefghijklmnopqrstuvwxyz234567" for ch in hostname[:-6])
            and parsed.port in (None, 80)
        )
        if (not (https or onion) or parsed.username or parsed.password
                or parsed.path or parsed.query or parsed.fragment):
            return None
    except (TypeError, ValueError):
        return None
    adapter = _local_adapter(service)
    if adapter is None:
        return None
    models = _model_ids(adapter)
    if not models:
        return None
    canonical_origin = f"{parsed.scheme}://{hostname}"
    return {
        "protocol": PROTOCOL,
        "endpoint": canonical_origin + CHAT_PATH,
        "models": models,
        "consent": True,
    }


def _rate_allowed(subject: str, now: float | None = None) -> bool:
    instant = time.monotonic() if now is None else now
    with _LOCK:
        hits = _HITS[subject]
        while hits and hits[0] <= instant - 60:
            hits.popleft()
        if len(hits) >= RATE_LIMIT_PER_MINUTE:
            return False
        hits.append(instant)
        if len(_HITS) > 4096:
            for key in list(_HITS)[:1024]:
                if not _HITS[key]:
                    _HITS.pop(key, None)
        return True


def handle_chat_completion(service, payload: object, *, client_ip: str) -> tuple[int, dict]:
    """Serve a bounded OpenAI-compatible request with local adapter only."""
    if not _enabled():
        return 404, {"error": {"message": "NOT_FOUND", "type": "invalid_request_error"}}
    if not isinstance(payload, dict):
        return 400, {"error": {"message": "INVALID_JSON", "type": "invalid_request_error"}}
    adapter = _local_adapter(service)
    if adapter is None:
        return 503, {"error": {"message": "LOCAL_MODEL_UNAVAILABLE", "type": "server_error"}}
    models = _model_ids(adapter)
    model = payload.get("model")
    if not models or model not in models:
        return 400, {"error": {"message": "MODEL_NOT_ADVERTISED", "type": "invalid_request_error"}}
    if payload.get("stream", False) is not False or payload.get("tools") or payload.get("tool_choice"):
        return 400, {"error": {"message": "UNSUPPORTED_COMPLETION_FEATURE", "type": "invalid_request_error"}}
    messages = payload.get("messages")
    if not isinstance(messages, list) or not 1 <= len(messages) <= MAX_MESSAGES:
        return 400, {"error": {"message": "INVALID_MESSAGES", "type": "invalid_request_error"}}
    clean: list[dict[str, str]] = []
    total = 0
    for item in messages:
        if not isinstance(item, dict) or item.get("role") not in {"system", "user", "assistant"}:
            return 400, {"error": {"message": "INVALID_MESSAGE_ROLE", "type": "invalid_request_error"}}
        text = item.get("content")
        if not isinstance(text, str) or not text or len(text) > MAX_MESSAGE_CHARS:
            return 400, {"error": {"message": "INVALID_MESSAGE_CONTENT", "type": "invalid_request_error"}}
        total += len(text)
        clean.append({"role": item["role"], "content": text})
    if total > MAX_PROMPT_CHARS or clean[-1]["role"] != "user":
        return 400, {"error": {"message": "PROMPT_LIMIT_OR_ORDER_INVALID", "type": "invalid_request_error"}}
    if not isinstance(client_ip, str) or not 1 <= len(client_ip) <= 128 or not _rate_allowed(client_ip):
        return 429, {"error": {"message": "RATE_LIMITED", "type": "rate_limit_error"}}
    try:
        metadata_chat = getattr(adapter, "chat_with_metadata", None)
        result = metadata_chat(clean) if callable(metadata_chat) else {"reply": adapter.chat(clean)}
        reply = result.get("reply") if isinstance(result, dict) else None
        if not isinstance(reply, str) or not reply.strip():
            raise ValueError("EMPTY_MODEL_RESPONSE")
    except Exception:
        # Never disclose provider error bodies, prompts, or credentials.
        return 503, {"error": {"message": "MODEL_PROVIDER_UNAVAILABLE", "type": "server_error"}}
    return 200, {
        "id": "chatcmpl-" + uuid.uuid4().hex,
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [{
            "index": 0,
            "message": {"role": "assistant", "content": reply.strip()[:20_000]},
            "finish_reason": "stop",
        }],
    }
