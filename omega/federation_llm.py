"""Automatic GPT federation adapter for signed, enrolled peer announcements.

Only a peer enrolled through the existing Ed25519 publication/challenge flow
can become a callable model. Its signed publication must explicitly consent,
advertise the GPT capability, and bind the HTTPS chat endpoint to the enrolled
federation origin. Provisional inventory entries are never callable.
"""
from __future__ import annotations

import os
import time
from pathlib import Path
from urllib.parse import urlsplit

CAPABILITY = "llm.openai_compatible.chat_completions"
PROTOCOL = "openai-compatible-chat-completions-v1"
MAX_PEERS = 128
MAX_MODELS_PER_PEER = 16


def _load_json(path: Path):
    if path.is_symlink() or not path.is_file():
        return None
    try:
        import json
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _same_origin(left: str, right: str) -> bool:
    try:
        a, b = urlsplit(left), urlsplit(right)
        https = (
            a.scheme == b.scheme == "https"
            and (a.port or 443) == (b.port or 443)
        )
        onion = (
            a.scheme == b.scheme == "http"
            and isinstance(a.hostname, str) and a.hostname.endswith(".onion")
            and a.hostname == b.hostname
            and (a.port or 80) == (b.port or 80) == 80
        )
        return (
            a.hostname == b.hostname and (https or onion)
            and not a.username and not a.password
            and not b.username and not b.password
        )
    except ValueError:
        return False


def providers(*, registry_path: Path | None = None,
              peer_store_path: Path | None = None) -> list[dict]:
    """Build model routes automatically from verified inventory and peer state."""
    state_dir = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao"))
    registry_path = registry_path or state_dir / "external-network" / "registry.json"
    peer_store_path = peer_store_path or state_dir / "federation-peers.json"
    registry = _load_json(registry_path)
    peer_store = _load_json(peer_store_path)
    if (not isinstance(registry, dict) or registry.get("schema") != 1
            or not isinstance(registry.get("candidates"), dict)):
        return []
    if (not isinstance(peer_store, dict) or peer_store.get("version") not in (1, 2)
            or not isinstance(peer_store.get("peers"), list)):
        return []
    enrolled = {
        item.get("peer_id"): item for item in peer_store["peers"]
        if isinstance(item, dict) and item.get("revoked") is False
    }
    result = []
    for candidate in list(registry["candidates"].values())[:MAX_PEERS]:
        if (not isinstance(candidate, dict)
                or candidate.get("status") != "ENROLLED"
                or candidate.get("identity_verified") is not True
                or candidate.get("enrolled") is not True):
            continue
        peer_id = candidate.get("node_id")
        peer = enrolled.get(peer_id)
        manifest = candidate.get("llm_manifest")
        if not isinstance(peer, dict) or not isinstance(manifest, dict):
            continue
        lease_expires = peer.get("lease_expires_at")
        if (isinstance(lease_expires, bool)
                or not isinstance(lease_expires, (int, float))
                or lease_expires <= time.time()):
            continue
        if (manifest.get("consent") is not True
                or manifest.get("protocol") != PROTOCOL
                or CAPABILITY not in peer.get("capabilities", [])):
            continue
        endpoint = manifest.get("endpoint")
        enrolled_endpoint = peer.get("endpoint")
        models = manifest.get("models")
        if (not isinstance(endpoint, str) or not isinstance(enrolled_endpoint, str)
                or not _same_origin(endpoint, enrolled_endpoint)
                or not isinstance(models, list)
                or not 1 <= len(models) <= MAX_MODELS_PER_PEER):
            continue
        parsed = urlsplit(endpoint)
        if parsed.path not in {
            "/fed/v1/llm/chat/completions",
            "/v1/chat/completions",
            "/chat/completions",
            "/openai/v1/chat/completions",
        } or parsed.query or parsed.fragment:
            continue
        for model in models:
            if not isinstance(model, str) or not model.strip() or len(model) > 120:
                continue
            result.append({
                "id": f"federated:{peer_id}:{model.strip()}",
                "url": endpoint,
                "model": model.strip(),
                "enabled": True,
                "priority": 50,
                "transport": "federation-pinned-https",
                "network_transport": "tor" if parsed.hostname.endswith(".onion") else "https",
                "peer_id": peer_id,
            })
    return result


def request(provider: dict, messages: list[dict], timeout: float):
    """Call a federated peer using pinned DNS, TLS hostname validation and no redirects."""
    from urllib.parse import urlsplit
    from omega.federation_transport import (
        post_onion_json, post_public_json, post_tor_https_json,
    )

    payload = {"model": provider["model"], "messages": messages, "stream": False}
    hostname = urlsplit(provider["url"]).hostname or ""
    tor_only = os.environ.get("IAO_FEDERATION_TOR_ONLY", "").strip().lower() in {
        "1", "true", "yes",
    }
    if hostname.endswith(".onion"):
        status, data = post_onion_json(
            provider["url"], payload, timeout=timeout, max_bytes=1_000_000,
        )
    elif tor_only:
        status, data = post_tor_https_json(
            provider["url"], payload, timeout=timeout, max_bytes=1_000_000,
        )
    else:
        status, data = post_public_json(
            provider["url"], payload, timeout=timeout, max_bytes=1_000_000,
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



def collaborate(messages: list[dict], peers: list[dict], *,
                timeout: float = 25.0, max_peers: int = 3) -> list[dict]:
    """Consult distinct enrolled GPT peers concurrently; return bounded text results."""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    selected = []
    seen = set()
    for peer in peers:
        peer_id = peer.get("peer_id")
        if not isinstance(peer_id, str) or peer_id in seen:
            continue
        seen.add(peer_id)
        selected.append(peer)
        if len(selected) >= max_peers:
            break
    if len(selected) < 2:
        return []
    results = []
    with ThreadPoolExecutor(max_workers=len(selected), thread_name_prefix="iao-gpt-peer") as pool:
        futures = {
            pool.submit(request, peer, messages, timeout): peer
            for peer in selected
        }
        try:
            for future in as_completed(futures, timeout=timeout + 2):
                peer = futures[future]
                try:
                    answer, upstream_model = future.result()
                except Exception:
                    continue
                results.append({
                    "peer_id": peer["peer_id"],
                    "provider_id": peer.get(
                        "id", f"federated:{peer['peer_id']}:{peer['model']}"
                    ),
                    "model": peer["model"],
                    "upstream_model": upstream_model,
                    "network_transport": peer.get("network_transport", "unknown"),
                    "reply": answer[:20_000],
                })
        except TimeoutError:
            pass
    return results
