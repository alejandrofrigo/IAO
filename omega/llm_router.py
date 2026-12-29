"""IAO automatic multi-provider router; Python standard library only."""
from __future__ import annotations

import json
import os
import random
import hashlib
import uuid
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

STATE = Path(os.environ.get("IAO_STATE_DIR", str(Path.home() / ".local" / "share" / "iao"))).expanduser() / "llm-health.json"
LOCK = threading.Lock()

def _read_json(path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


def _write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def providers():
    """Return only cryptographically enrolled IAOGPT peers; never vendor gateways."""
    candidates = []
    try:
        from omega.federation_llm import providers as federated_providers
        candidates.extend(federated_providers())
    except Exception:
        pass
    try:
        from omega.federation_libp2p_llm import providers as native_federated_providers
        candidates.extend(native_federated_providers())
    except Exception:
        pass
    result = []
    seen = set()
    for item in candidates:
        if (
            not isinstance(item, dict)
            or item.get("transport") not in {"federation-pinned-https", "federation-libp2p"}
            or not isinstance(item.get("peer_id"), str)
            or not item.get("peer_id")
            or not isinstance(item.get("model"), str)
            or not item.get("model").strip()
        ):
            continue
        identity = (item["peer_id"], item.get("model"))
        if identity in seen:
            continue
        seen.add(identity)
        result.append(item)
    return result


def _collaborate_peers(messages, peers, timeout=25.0, max_peers=3):
    """Query distinct admitted peers through their negotiated P2P transport."""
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
    if not selected:
        return []
    results = []
    with ThreadPoolExecutor(max_workers=len(selected), thread_name_prefix="iao-federated-llm") as pool:
        futures = {pool.submit(_request, peer, messages, timeout): peer for peer in selected}
        try:
            for future in as_completed(futures, timeout=timeout + 2):
                peer = futures[future]
                try:
                    answer, upstream_model = future.result()
                except Exception:
                    continue
                results.append({
                    "peer_id": peer["peer_id"],
                    "provider_id": peer["id"],
                    "model": upstream_model or peer["model"],
                    "reply": answer,
                    "network_transport": peer.get("network_transport", peer.get("transport")),
                })
        except TimeoutError:
            pass
    return results

def health():
    return _read_json(STATE, {})


def _record_federated_successes(results, messages=None):
    """Persist health only after HMAC-ledger evidence is durably appended.

    The ledger stores peer/model identifiers and SHA-256 digests only; prompts,
    model replies, credentials and message contents are never written.
    """
    valid = [
        item for item in results
        if isinstance(item, dict)
        and isinstance(item.get("provider_id"), str)
        and item.get("provider_id")
        and isinstance(item.get("peer_id"), str)
        and isinstance(item.get("model"), str)
    ]
    if not valid:
        return []

    state_dir = Path(os.environ.get("IAO_STATE_DIR", str(STATE.parent))).expanduser()
    from omega.federation_ledger import FederationLedger
    ledger = FederationLedger(
        state_dir / "federation-audit.jsonl",
        state_dir / "federation-audit.key",
    )
    request_bytes = json.dumps(
        messages if isinstance(messages, list) else [],
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")
    request_digest = hashlib.sha256(request_bytes).hexdigest()
    now = int(time.time())
    exchange_ids = []
    for item in valid:
        reply = item.get("reply", "")
        response_digest = hashlib.sha256(
            str(reply).encode("utf-8")
        ).hexdigest()
        exchange_id = uuid.uuid4().hex
        ledger.append(
            "system", "FEDERATED_GPT_EXCHANGE_SUCCEEDED", item["peer_id"],
            exchange_id=exchange_id,
            provider_id=item["provider_id"][:160],
            model=item["model"][:120],
            upstream_model=str(item.get("upstream_model") or "")[:120],
            transport=str(item.get("network_transport") or "unknown")[:32],
            request_sha256=request_digest,
            response_sha256=response_digest,
        )
        exchange_ids.append(exchange_id)

    # Readiness consumes this durable state, but only after the corresponding
    # cryptographically chained exchange evidence has been fsynced.
    with LOCK:
        states = health()
        for ident in (item["provider_id"] for item in valid):
            states[ident] = {
                "failures": 0,
                "last_success": now,
                "retry_after": 0,
            }
        _write_json(STATE, states)
    return exchange_ids


def _request(provider, messages, timeout):
    if provider.get("transport") == "federation-pinned-https":
        from omega.federation_llm import request as federated_request
        return federated_request(provider, messages, timeout)
    if provider.get("transport") == "federation-libp2p":
        from omega.federation_libp2p_llm import request as native_federated_request
        return native_federated_request(provider, messages, timeout)
    raise RuntimeError("CENTRAL_MODEL_PROVIDER_FORBIDDEN")

def chat_with_metadata(messages, timeout=25):
    """Return generated text and non-secret technical provider metadata."""
    candidates = providers()
    if not candidates:
        raise RuntimeError(
            "IAO_NO_PROVIDERS: configure HTTPS OpenAI-compatible gateways "
            "in ~/.config/iao/llm-providers.json"
        )

    federated = [
        item for item in candidates
        if item.get("transport") in {
            "federation-pinned-https", "federation-libp2p",
        }
    ]
            peer_results = _collaborate_peers(
            messages, federated, timeout=timeout, max_peers=3,
        )
        if len(peer_results) >= 2:
            exchange_ids = _record_federated_successes(peer_results, messages)
            combined = "\\n\\n".join(
                f"[{item['peer_id']} · {item['model']}]\\n{item['reply']}"
                for item in peer_results
            )
            return {
                "reply": "RESPUESTAS COORDINADAS DE LA FEDERACIÓN IAOGPT:\\n\\n" + combined,
                "model_identity": {
                    "provider_id": "federated-multi-peer",
                    "identity_status": "federated_multi_peer_responses",
                    "collaboration_count": len(peer_results),
                    "peer_ids": [item["peer_id"] for item in peer_results],
                    "exchange_ids": exchange_ids,
                },
            }

states = health()
    now = time.time()

    # Do not call providers that are still in cooldown when another is ready.
    candidates.sort(key=lambda p: (
        states.get(p.get("id", ""), {}).get("failures", 0),
        p.get("priority", 100),
    ))
    ready = [
        p for p in candidates
        if float(states.get(p.get("id", ""), {}).get("retry_after", 0) or 0) <= now
    ]
    if ready:
        candidates = ready
    else:
        # Probe every cooling provider in recovery order. A failed probe
        # must not prevent trying the next configured provider.
        candidates.sort(key=lambda p: (
            float(states.get(p.get("id", ""), {}).get("retry_after", 0) or 0),
            states.get(p.get("id", ""), {}).get("failures", 0),
            p.get("priority", 100),
        ))

    errors = []
    for p in candidates:
        ident = p.get("id") or p.get("peer_id", "unknown")
        try:
            answer, upstream_model = _request(p, messages, timeout)
            with LOCK:
                states = health()
                states[ident] = {
                    "failures": 0,
                    "last_success": int(time.time()),
                    "retry_after": 0,
                }
                _write_json(STATE, states)
            return {
                "reply": answer,
                "model_identity": {
                    "provider_id": str(ident)[:120],
                    "peer_id": p.get("peer_id"),
                    "transport": p.get("transport", "federation_peer"),
                    "configured_model": str(p["model"])[:120],
                    "upstream_model": upstream_model,
                    "identity_status": (
                        "upstream_model_reported"
                        if upstream_model else "configured_model_only"
                    ),
                },
            }
        except Exception as exc:
            # Record only a generic error class; never save keys or request text.
            errors.append(f"{ident}:{type(exc).__name__}")
            with LOCK:
                states = health()
                previous = states.get(ident, {})
                failures = min(int(previous.get("failures", 0)) + 1, 12)
                delay = min(90 * (2 ** min(failures - 1, 5)), 3600)
                states[ident] = {
                    "failures": failures,
                    "last_error": type(exc).__name__,
                    "retry_after": int(time.time() + delay + random.randint(0, 15)),
                }
                _write_json(STATE, states)

    raise RuntimeError("IAO_ALL_FEDERATED_PEERS_FAILED: " + ", ".join(errors))



def synthesize(messages, timeout=25):
    """Synthesize supplied evidence with a local loopback model only."""
    del timeout
    from omega.adapters.model import adapter_from_env
    adapter = adapter_from_env(dict(os.environ))
    if adapter is None:
        raise RuntimeError("IAO_NO_LOCAL_SYNTHESIS_MODEL")
    return {
        "reply": adapter.chat(messages),
        "model_identity": {
            "provider_id": "local-ollama",
            "identity_status": "local_loopback_model",
            "network_transport": "loopback_only",
        },
    }

def chat(messages, timeout=25):
    """Backward-compatible text-only router interface."""
    return chat_with_metadata(messages, timeout)["reply"]


def status():
    configured = providers()
    states = health()
    return {
        "configured": len(configured),
        "providers": [
            {
                "id": p.get("id", "unnamed"),
                "model": p["model"],
                "failures": states.get(p.get("id", ""), {}).get("failures", 0),
                "last_success": states.get(p.get("id", ""), {}).get("last_success"),
            }
            for p in configured
        ],
    }


class RouterModelAdapter:
    """Route only to admitted federation peers, with a local loopback fallback."""

    def __init__(self, fallback=None):
        self.fallback = fallback

    @property
    def is_configured(self):
        """True only when a local model or a verified federated peer is available."""
        if self.fallback is not None:
            return True
        try:
            return bool(providers())
        except Exception:
            return False

    def _prepare(self, messages):
        from omega.adapters.model import ModelError, SYSTEM_PROMPT

        prepared = list(messages)
        if not prepared or prepared[-1].get("role") != "user":
            raise ModelError("INVALID_PROMPT", 400)

        if not any(m.get("role") == "system" for m in prepared):
            prepared.insert(0, {
                "role": "system",
                "content": SYSTEM_PROMPT,
            })
        return prepared

    def chat(self, messages):
        """Backward-compatible text-only adapter interface."""
        return self.chat_with_metadata(messages)["reply"]

    def chat_with_metadata(self, messages):
        from omega.adapters.model import ModelError

        prepared = self._prepare(messages)
        try:
            return chat_with_metadata(prepared)
        except Exception:
            if self.fallback is not None:
                try:
                    metadata_chat = getattr(self.fallback, "chat_with_metadata", None)
                    if callable(metadata_chat):
                        result = metadata_chat(prepared)
                        if isinstance(result, dict) and isinstance(result.get("reply"), str):
                            result.setdefault("model_identity", {
                                "identity_status": "local_fallback",
                            })
                            return result
                    reply = self.fallback.chat(prepared)
                    return {
                        "reply": reply,
                        "model_identity": {"identity_status": "local_fallback"},
                    }
                except Exception:
                    pass
            # Preserve the API's explicit unconfigured state; do not disguise
            # a missing provider as a transient upstream outage.
            if not self.is_configured:
                raise ModelError("MODEL_ADAPTER_NOT_CONFIGURED", 503) from None
            # Never pass provider response bodies, credentials, or prompts
            # into service errors or audit records.
            raise ModelError("PROVIDER_UNAVAILABLE", 503) from None
