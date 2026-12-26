"""Automatic federation of explicitly consenting HTTPS and Tor IAO peers.

Discovery is only a lead. Enrollment requires a signed publication, explicit
remote consent, a nonce-bound Ed25519 challenge, a matching identity and
contract, bounded pinned HTTPS or Tor SOCKS transport, and locally served
READ_ONLY capabilities. No inbound permissions are granted automatically.
"""
from __future__ import annotations

import json
import os
import ipaddress
import secrets
import time
from pathlib import Path
from typing import Any

from omega.federation_open_policy import evaluate_peer
from urllib.parse import urlsplit

MAX_PEERS_PER_CYCLE = 128
MAX_LEASE_SECONDS = 24 * 60 * 60
REMOTE_MODEL_CAPABILITIES = frozenset({
    "llm.openai_compatible.chat_completions",
})
AUTO_GRANT_CAPABILITIES = frozenset({
    "agents.catalog", "agents.read",
    "skills.catalog", "skills.read",
    "providers.catalog", "providers.read",
})


def _write_registry(path: Path, data: dict[str, Any]) -> None:
    if path.is_symlink():
        raise RuntimeError("EXTERNAL_NETWORK_REGISTRY_SYMLINK_REFUSED")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".autojoin.tmp")
    fd = os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    try:
        payload = (json.dumps(data, sort_keys=True, ensure_ascii=False) + "\n").encode()
        os.write(fd, payload)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporary, path)


def _origin(value: Any) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 2048:
        raise ValueError("INVALID_DISCOVERED_ORIGIN")
    parsed = urlsplit(value)
    if (not parsed.hostname or parsed.username or parsed.password
            or parsed.path not in ("", "/") or parsed.query or parsed.fragment):
        raise ValueError("INVALID_DISCOVERED_ORIGIN")
    if parsed.scheme == "http" and parsed.hostname.endswith(".onion"):
        from omega.federation_transport import _parse_onion_url
        try:
            host, port, _ = _parse_onion_url("http://" + parsed.netloc + "/")
        except Exception as exc:
            raise ValueError("INVALID_DISCOVERED_ONION_ORIGIN") from exc
        if port != 80:
            raise ValueError("INVALID_DISCOVERED_ONION_ORIGIN")
        return "http://" + host
    if parsed.scheme != "https" or parsed.port not in (None, 443):
        raise ValueError("INVALID_DISCOVERED_ORIGIN")
    try:
        address = ipaddress.ip_address(parsed.hostname)
        if not address.is_global:
            raise ValueError("NON_PUBLIC_DISCOVERED_ADDRESS")
    except ValueError as exc:
        if str(exc) == "NON_PUBLIC_DISCOVERED_ADDRESS":
            raise
    return "https://" + parsed.netloc


def _tor_only_enabled() -> bool:
    return os.environ.get("IAO_FEDERATION_TOR_ONLY", "").strip().lower() in {
        "1", "true", "yes", "on",
    }


def _fetch_peer_json(url: str, *, timeout: float, max_bytes: int):
    from omega.federation_transport import (
        fetch_onion_json, fetch_public_json, fetch_tor_https_json,
    )
    if (urlsplit(url).hostname or "").endswith(".onion"):
        return fetch_onion_json(url, timeout=timeout, max_bytes=max_bytes)
    if _tor_only_enabled():
        return fetch_tor_https_json(url, timeout=timeout, max_bytes=max_bytes)
    return fetch_public_json(url, timeout=timeout, max_bytes=max_bytes)


def _post_peer_json(url: str, payload: dict, *, timeout: float, max_bytes: int):
    from omega.federation_transport import (
        post_federation_json, post_public_json, post_tor_https_json,
    )
    if (urlsplit(url).hostname or "").endswith(".onion"):
        return post_federation_json(url, payload, timeout=timeout, max_bytes=max_bytes)
    if _tor_only_enabled():
        return post_tor_https_json(url, payload, timeout=timeout, max_bytes=max_bytes)
    return post_public_json(url, payload, timeout=timeout, max_bytes=max_bytes)


def _validated_llm_manifest(publication: dict[str, Any], origin: str) -> dict[str, Any] | None:
    """Accept only a signed, consented OpenAI-compatible endpoint on the enrolled origin."""
    manifest = publication.get("llm")
    if manifest is None:
        return None
    if not isinstance(manifest, dict):
        raise ValueError("LLM_MANIFEST_INVALID")
    if manifest.get("protocol") != "openai-compatible-chat-completions-v1":
        raise ValueError("LLM_PROTOCOL_UNSUPPORTED")
    if manifest.get("consent") is not True:
        raise ValueError("LLM_CONSENT_MISSING")
    endpoint = manifest.get("endpoint")
    if not isinstance(endpoint, str) or len(endpoint) > 2048:
        raise ValueError("LLM_ENDPOINT_INVALID")
    parsed = urlsplit(endpoint)
    base = urlsplit(origin)
    public_https = (
        parsed.scheme == base.scheme == "https"
        and parsed.hostname == base.hostname
        and parsed.port in (None, 443)
    )
    onion_http = (
        parsed.scheme == base.scheme == "http"
        and isinstance(parsed.hostname, str)
        and parsed.hostname.endswith(".onion")
        and parsed.hostname == base.hostname
        and parsed.port in (None, 80)
    )
    supported_paths = {
        "/fed/v1/llm/chat/completions",
        "/v1/chat/completions",
        "/chat/completions",
        "/openai/v1/chat/completions",
    }
    if (not (public_https or onion_http) or parsed.username or parsed.password
            or parsed.path not in supported_paths or parsed.query or parsed.fragment):
        raise ValueError("LLM_ENDPOINT_ORIGIN_MISMATCH")
    if onion_http:
        from omega.federation_transport import _parse_onion_url
        _parse_onion_url(endpoint)
    models = manifest.get("models")
    if (not isinstance(models, list) or not 1 <= len(models) <= 16
            or any(not isinstance(model, str) or not model.strip() or len(model) > 120
                   for model in models)
            or len(set(models)) != len(models)):
        raise ValueError("LLM_MODEL_LIST_INVALID")
    if "llm.openai_compatible.chat_completions" not in publication.get("capabilities", []):
        raise ValueError("LLM_CAPABILITY_NOT_ADVERTISED")
    return {
        "protocol": "openai-compatible-chat-completions-v1",
        "endpoint": endpoint,
        "models": [model.strip() for model in models],
        "consent": True,
    }


def _enroll_one(fed_node, candidate: dict[str, Any]) -> dict[str, Any]:
    from omega.federation import verify_identity_challenge

    origin = _origin(candidate.get("origin"))
    # Discovery feeds identify an endpoint, not its cryptographic identity.
    # Learn the node ID only from its signed publication; if discovery supplied
    # a pinned ID, require an exact match rather than silently replacing it.
    expected_id = candidate.get("node_id")
    if expected_id is not None and (
        not isinstance(expected_id, str) or len(expected_id) != 16
        or any(ch not in "0123456789abcdef" for ch in expected_id)
    ):
        raise ValueError("DISCOVERY_NODE_ID_INVALID")

    publication = _fetch_peer_json(
        origin + "/fed/v1/publication", timeout=8, max_bytes=16_384
    )
    if not isinstance(publication, dict) or not fed_node.verify_publication(publication):
        raise ValueError("PUBLICATION_SIGNATURE_INVALID")
    if publication.get("consent") is not True:
        raise ValueError("REMOTE_PEERING_CONSENT_MISSING")
    published_id = publication.get("node_id")
    if (not isinstance(published_id, str) or len(published_id) != 16
            or any(ch not in "0123456789abcdef" for ch in published_id)):
        raise ValueError("PUBLICATION_NODE_ID_INVALID")
    if expected_id is not None and published_id != expected_id:
        raise ValueError("PUBLICATION_NODE_ID_MISMATCH")
    expected_id = published_id
    candidate["node_id"] = expected_id
    endpoint = origin + "/fed/v1/message"
    if publication.get("endpoint") != endpoint:
        raise ValueError("PUBLICATION_ENDPOINT_MISMATCH")
    now = float(fed_node.clock())
    issued = publication.get("issued_at")
    expires = publication.get("lease_expires_at")
    if (isinstance(issued, bool) or not isinstance(issued, (int, float))
            or isinstance(expires, bool) or not isinstance(expires, (int, float))
            or not 0 < float(expires) - now <= MAX_LEASE_SECONDS
            or abs(now - float(issued)) > 300):
        raise ValueError("PUBLICATION_LEASE_INVALID")

    identity = _fetch_peer_json(
        origin + "/fed/v1/identity", timeout=8, max_bytes=4096
    )
    if (not isinstance(identity, dict)
            or identity.get("node_id") != expected_id
            or identity.get("public_key") != publication.get("public_key")):
        raise ValueError("IDENTITY_PUBLICATION_MISMATCH")

    nonce = secrets.token_hex(32)
    request_ts = now
    challenge = {
        "v": 1, "from": fed_node.node_id, "to": expected_id,
        "nonce": nonce, "ts": request_ts,
    }
    status, response = _post_peer_json(
        origin + "/fed/v1/handshake", challenge,
        timeout=8, max_bytes=4096,
    )
    if status != 200 or not isinstance(response, dict):
        raise ValueError("IDENTITY_CHALLENGE_HTTP_FAILED")
    verified = verify_identity_challenge(
        identity, response, requester_id=fed_node.node_id,
        nonce=nonce, request_ts=request_ts,
        now=float(fed_node.clock()), skew=60.0,
    )
    if not verified.get("ok") or verified.get("peer_id") != expected_id:
        raise ValueError("IDENTITY_CHALLENGE_REJECTED")

    # Audit availability and shared tool capabilities do not gate BASIC.
    # This point is reached only after the signed publication consent,
    # pinned HTTPS/Tor transport, identity binding and fresh challenge pass.
    published_caps = publication.get("capabilities", [])
    if not isinstance(published_caps, list):
        raise ValueError("CAPABILITY_DOCUMENT_INVALID")
    membership_decision = evaluate_peer(
        transport_secure=True,
        audit_available=False,
        identity_verified=True,
        challenge_verified=True,
        peer_consent_verified=publication.get("consent") is True,
        requested_capabilities=published_caps,
    )
    if membership_decision.get("membership") != "BASIC":
        raise ValueError("BASIC_MEMBERSHIP_POLICY_REJECTED")

    contract = _fetch_peer_json(
        origin + "/fed/v1/contract", timeout=8, max_bytes=16_384
    )
    if not isinstance(contract, dict) or contract.get("peer_id") != expected_id:
        raise ValueError("PARTICIPATION_CONTRACT_ID_MISMATCH")
    if contract.get("pubkey") != __import__("base64").b64encode(
        bytes.fromhex(publication["public_key"])
    ).decode():
        raise ValueError("PARTICIPATION_CONTRACT_KEY_MISMATCH")

    llm_manifest = _validated_llm_manifest(publication, origin)
    contract_caps = contract.get("capabilities", [])
    if not isinstance(published_caps, list) or not isinstance(contract_caps, list):
        raise ValueError("CAPABILITY_DOCUMENT_INVALID")
    # BASIC membership is independent of tool compatibility. Preserve only
    # capabilities the peer itself advertised in both signed documents;
    # Node.send still intersects them with this node's local served allowlist.
    capabilities = sorted(
        set(x for x in published_caps if isinstance(x, str))
        & set(x for x in contract_caps if isinstance(x, str))
    )
    contract["capabilities"] = capabilities
    contract["endpoint"] = endpoint
    contract["lease_expires_at"] = min(
        float(contract.get("lease_expires_at", 0)), float(expires)
    )
    fed_node._validate_peer_contract(contract)
    existing = fed_node.peers.get(expected_id)
    if existing is not None and existing.get("revoked"):
        raise ValueError("PEER_REVOKED_LOCALLY")
    if existing is not None:
        old_pub = existing.get("pub")
        new_pub = __import__("base64").b64decode(contract["pubkey"], validate=True)
        if old_pub != new_pub:
            raise ValueError("ENROLLED_PEER_KEY_CHANGED")
        if existing.get("endpoint") != endpoint:
            raise ValueError("ENROLLED_PEER_ENDPOINT_CHANGED")
        # Refresh signed capabilities and lease for an already enrolled peer.
        # Preserve its existing inbound grants; this never escalates privileges.
        fed_node.enroll(
            contract,
            granted_capabilities=existing.get("granted_capabilities", []),
        )
        return {
            "status": "ALREADY_ENROLLED", "peer_id": expected_id,
            "capabilities": capabilities,
            "granted_inbound_capabilities": existing.get("granted_capabilities", []),
            "llm_manifest": llm_manifest,
        }
    # BASIC membership grants no inbound tools. Additional capabilities
    # require a separate, explicit, bilateral grant flow.
    grants = fed_node._clean_grants([])
    fed_node.enroll(contract, granted_capabilities=grants)
    if expected_id not in fed_node.peers:
        raise RuntimeError("FEDERATION_ENROLLMENT_NOT_PERSISTED")
    return {
        "status": "ENROLLED", "peer_id": expected_id,
        "capabilities": capabilities, "granted_inbound_capabilities": grants,
        "llm_manifest": llm_manifest,
    }


def run_discovered_cycle(fed_node, state_dir: Path, registry_path: Path) -> dict[str, Any]:
    """Automatically verify and enroll only discovered peers explicitly offering federation."""
    if registry_path.is_symlink():
        raise RuntimeError("EXTERNAL_NETWORK_REGISTRY_SYMLINK_REFUSED")
    if not registry_path.is_file():
        return {"status": "NO_INVENTORY", "checked": 0, "enrolled": 0}
    data = json.loads(registry_path.read_text(encoding="utf-8"))
    if (not isinstance(data, dict) or data.get("schema") != 1
            or not isinstance(data.get("candidates"), dict)):
        raise RuntimeError("EXTERNAL_NETWORK_REGISTRY_INVALID")
    candidates = [
        item for item in data["candidates"].values()
        if isinstance(item, dict)
        and item.get("status") in {"DISCOVERED_UNVERIFIED", "STALE_UNVERIFIED", "ENROLLED"}
        and (
            item.get("identity_verified") is not True
            or (
                item.get("enrolled") is True
                and time.time() - float(item.get("llm_manifest_checked_at", 0) or 0) > 300
            )
        )
    ][:MAX_PEERS_PER_CYCLE]
    checked = enrolled = failed = 0
    for item in candidates:
        checked += 1
        try:
            result = _enroll_one(fed_node, item)
            item["status"] = "ENROLLED" if result["status"] in {
                "ENROLLED", "ALREADY_ENROLLED"
            } else item.get("status", "DISCOVERED_UNVERIFIED")
            item["identity_verified"] = True
            item["enrolled"] = True
            item["verified_at"] = time.time()
            item["granted_capabilities"] = result.get("granted_inbound_capabilities", [])
            item["remote_code_execution"] = False
            item["private_data_access"] = False
            item["federation_capabilities"] = result.get("capabilities", [])
            if result.get("llm_manifest") is not None:
                item["llm_manifest"] = result["llm_manifest"]
            else:
                item.pop("llm_manifest", None)
            item["llm_manifest_checked_at"] = time.time()
            enrolled += result["status"] == "ENROLLED"
        except Exception as exc:
            item["last_federation_error"] = type(exc).__name__
            # A previously shared model endpoint is no longer callable after
            # any failed refresh. This is deliberately fail-closed so revoked
            # consent, changed keys, expired leases or endpoint changes cannot
            # leave a stale GPT route active.
            item.pop("llm_manifest", None)
            item["llm_manifest_checked_at"] = time.time()
            failed += 1
    _write_registry(registry_path, data)
    summary = {
        "status": "COMPLETED", "checked": checked,
        "enrolled": enrolled, "failed": failed,
        "inbound_capabilities_granted": sum(
            len(item.get("granted_capabilities", []))
            for item in candidates if item.get("enrolled") is True
        ),
    }
    audit_path = state_dir / "federation-autonomous.jsonl"
    state_dir.mkdir(parents=True, exist_ok=True)
    fd = os.open(audit_path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
    try:
        os.write(fd, (json.dumps({
            "timestamp": time.time(),
            "event": "FEDERATION_AUTOJOIN_CYCLE",
            **summary,
        }, sort_keys=True) + "\n").encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    return summary
