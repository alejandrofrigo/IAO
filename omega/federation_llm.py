"""Federated OpenAI-compatible GPT peers, gated by existing IAO enrollment.

A provisional discovery record is never callable. A peer must already be
Ed25519-enrolled, non-revoked, explicitly advertise the chat capability, and
publish an endpoint on the same HTTPS origin as its enrolled federation
endpoint. Per-peer API credentials are deliberately not accepted here.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.parse import urlsplit

CONFIG = Path.home() / ".config" / "iao" / "federation-llm-peers.json"
CAPABILITY = "llm.openai_compatible.chat_completions"
PROTOCOL = "openai-compatible-chat-completions-v1"
MAX_PEERS = 128


def _load_json(path: Path):
    if path.is_symlink() or not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _same_origin(left: str, right: str) -> bool:
    try:
        a, b = urlsplit(left), urlsplit(right)
        return (
            a.scheme == b.scheme == "https"
            and a.hostname == b.hostname
            and (a.port or 443) == (b.port or 443)
            and not a.username and not a.password
            and not b.username and not b.password
        )
    except ValueError:
        return False


def providers(*, config_path: Path | None = None,
              peer_store_path: Path | None = None) -> list[dict]:
    """Return only explicitly enabled, consented, enrolled GPT peers."""
    config_path = config_path or CONFIG
    state_dir = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao"))
    peer_store_path = peer_store_path or state_dir / "federation-peers.json"
    config = _load_json(config_path)
    peer_store = _load_json(peer_store_path)
    if not isinstance(config, dict) or config.get("schema") != 1:
        return []
    if (not isinstance(peer_store, dict) or peer_store.get("version") not in (1, 2)
            or not isinstance(peer_store.get("peers"), list)):
        return []
    enrolled = {
        item.get("peer_id"): item for item in peer_store["peers"]
        if isinstance(item, dict) and item.get("revoked") is False
    }
    raw_peers = config.get("peers", [])
    if not isinstance(raw_peers, list):
        return []
    result = []
    for item in raw_peers[:MAX_PEERS]:
        if not isinstance(item, dict) or item.get("enabled") is not True:
            continue
        peer_id = item.get("peer_id")
        peer = enrolled.get(peer_id)
        if not isinstance(peer, dict):
            continue
        if (item.get("consent") is not True
                or item.get("identity_verified") is not True
                or item.get("protocol") != PROTOCOL
                or CAPABILITY not in peer.get("capabilities", [])):
            continue
        endpoint = item.get("endpoint")
        model = item.get("model")
        enrolled_endpoint = peer.get("endpoint")
        if (not isinstance(endpoint, str) or len(endpoint) > 2048
                or not isinstance(enrolled_endpoint, str)
                or not _same_origin(endpoint, enrolled_endpoint)
                or not isinstance(model, str) or not model.strip()
                or len(model) > 120):
            continue
        parsed = urlsplit(endpoint)
        if (parsed.path != "/v1/chat/completions" or parsed.query or parsed.fragment):
            continue
        result.append({
            "id": "federated:" + peer_id,
            "url": endpoint,
            "model": model.strip(),
            "enabled": True,
            "priority": int(item.get("priority", 50))
                if isinstance(item.get("priority", 50), int) else 50,
            "transport": "federation-pinned-https",
            "peer_id": peer_id,
        })
    return result


def request(provider: dict, messages: list[dict], timeout: float):
    """Call an enrolled peer through IAO's pinned, redirect-rejecting transport."""
    from omega.federation_transport import post_public_json

    payload = {
        "model": provider["model"],
        "messages": messages,
        "stream": False,
    }
    status, data = post_public_json(
        provider["url"], payload, timeout=timeout, max_bytes=2_000_000,
    )
    if status != 200 or not isinstance(data, dict):
        raise ValueError("FEDERATED_GPT_HTTP_FAILURE")
    try:
        answer = data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        raise ValueError("FEDERATED_GPT_RESPONSE_INVALID") from None
    if not isinstance(answer, str) or not answer.strip():
        raise ValueError("FEDERATED_GPT_EMPTY_RESPONSE")
    upstream_model = data.get("model")
    if not isinstance(upstream_model, str) or not upstream_model.strip():
        upstream_model = None
    return answer.strip(), upstream_model
