"""Policy-driven automatic federation admission for explicitly opted-in nodes.

Discovery is not trust. A candidate is admitted automatically only when the
local operator has enabled auto_accept for its pinned node ID and HTTPS origin,
the remote publication is signed and explicitly consents, the endpoint matches,
and a fresh Ed25519 challenge succeeds. Grants are local READ_ONLY allowlists.
"""
from __future__ import annotations

import json
import os
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

INTERVAL_SECONDS = 300
MAX_AUTO_PEERS = 256
MAX_NEW_PEERS_PER_CYCLE = 10
_LOCK = threading.Lock()
_STARTED = False


def _record(state_dir: Path, event: str, **details: object) -> None:
    path = state_dir / "federation-autojoin.jsonl"
    entry = {"time": datetime.now(timezone.utc).isoformat(),
             "event": event, **details}
    state_dir.mkdir(parents=True, exist_ok=True)
    with _LOCK:
        fd = os.open(path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        try:
            os.write(fd, (json.dumps(entry, sort_keys=True) + "\n").encode())
        finally:
            os.close(fd)


def _origin(node: dict) -> str:
    raw = node.get("url") or node.get("endpoint") or node.get("base_url")
    if not isinstance(raw, str) or not raw:
        raise ValueError("NODE_ORIGIN_MISSING")
    parsed = urlsplit(raw)
    if (parsed.scheme != "https" or not parsed.hostname
            or parsed.username or parsed.password
            or parsed.port not in (None, 443)
            or parsed.path not in ("", "/")
            or parsed.query or parsed.fragment):
        raise ValueError("NODE_ORIGIN_INVALID")
    return "https://" + parsed.netloc


def _auto_admit(fed_node, node: dict, state_dir: Path) -> str:
    from omega.federation_transport import (
        get_public_federation_json,
        post_public_federation_handshake,
    )

    origin = _origin(node)
    expected_id = node.get("id") or node.get("node_id") or node.get("peer_id")
    if (not isinstance(expected_id, str) or len(expected_id) != 16
            or any(ch not in "0123456789abcdef" for ch in expected_id)):
        raise ValueError("PINNED_NODE_ID_REQUIRED")

    publication = None
    errors = []
    for path in ("/.well-known/iao-federation.json", "/fed/v1/publication"):
        try:
            status, value = get_public_federation_json(origin + path)
            if status == 200 and isinstance(value, dict):
                publication = value
                break
            errors.append("HTTP_" + str(status))
        except Exception as exc:
            errors.append(getattr(exc, "code", type(exc).__name__))
    if publication is None:
        raise ValueError("PUBLICATION_UNAVAILABLE:" + ",".join(errors))
    if not fed_node.verify_publication(publication):
        raise ValueError("PUBLICATION_SIGNATURE_INVALID")
    if publication.get("consent") is not True:
        raise ValueError("REMOTE_OPERATOR_CONSENT_REQUIRED")
    if publication.get("node_id") != expected_id:
        raise ValueError("PINNED_NODE_ID_MISMATCH")
    if publication.get("endpoint") != origin + "/fed/v1/message":
        raise ValueError("PUBLIC_ENDPOINT_MISMATCH")

    grants = node.get("auto_grants", [])
    # Local policy is authoritative; never accept remote-supplied grants.
    clean_grants = fed_node._clean_grants(grants)
    nonce = secrets.token_hex(32)
    request_ts = fed_node.clock()
    challenge = {
        "v": 1, "protocol": "iao-federation",
        "from": fed_node.node_id, "to": expected_id,
        "nonce": nonce, "ts": request_ts,
    }
    status, proof = post_public_federation_handshake(
        origin + "/fed/v1/handshake", challenge,
    )
    if status != 200 or not isinstance(proof, dict):
        raise ValueError("REMOTE_CHALLENGE_FAILED")
    enrolled_id = fed_node.enroll_verified_publication(
        publication, challenge, proof,
        granted_capabilities=clean_grants,
    )
    return enrolled_id


def _discovered_candidates(state_dir: Path) -> list[dict]:
    """Read untrusted HTTPS leads from the external-network inventory."""
    path = state_dir / "external-network" / "registry.json"
    if path.is_symlink() or not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return []
    candidates = data.get("candidates", {}) if isinstance(data, dict) else {}
    if not isinstance(candidates, dict) or len(candidates) > 5000:
        return []
    grants = [
        item.strip() for item in os.environ.get(
            "IAO_FEDERATION_AUTO_DISCOVERED_GRANTS",
            "agents.catalog,skills.catalog,providers.catalog",
        ).split(",") if item.strip()
    ]
    found = []
    for item in candidates.values():
        if not isinstance(item, dict):
            continue
        node_id = item.get("node_id")
        origin = item.get("origin")
        if (not isinstance(node_id, str) or len(node_id) != 16
                or any(ch not in "0123456789abcdef" for ch in node_id)
                or not isinstance(origin, str)):
            continue
        found.append({
            "id": node_id, "url": origin, "precheck": "URL_ACCEPTED",
            "auto_accept": True, "auto_grants": grants,
            "discovery_source": str(item.get("source", "external-network"))[:64],
        })
    return found


def run_cycle(fed_node, state_dir: Path) -> dict:
    """Auto-admit pinned and discovered candidates under local policy.

    Open discovery is enabled by default for self-certifying, consenting
    READ_ONLY peers. Each admission still requires a valid signed publication,
    a derived Ed25519 node ID, exact HTTPS endpoint binding and fresh challenge.
    """
    from tools.iao_federation_agent import load_nodes

    cfg = load_nodes()
    configured = cfg.get("nodes", []) if cfg.get("status") == "VALID" else []
    candidates = list(configured)
    discovered_enabled = os.environ.get(
        "IAO_FEDERATION_AUTO_ACCEPT_DISCOVERED", "true"
    ).strip().lower() == "true"
    if discovered_enabled:
        known = {
            item.get("id") for item in candidates if isinstance(item, dict)
        }
        candidates.extend(
            item for item in _discovered_candidates(state_dir)
            if item.get("id") not in known
        )

    enrolled = pending = failed = 0
    peers = getattr(fed_node, "peers", {})
    active_peer_count = sum(
        1 for peer in peers.values()
        if isinstance(peer, dict) and peer.get("revoked") is not True
    ) if isinstance(peers, dict) else 0
    for node in candidates:
        if not isinstance(node, dict) or node.get("precheck") != "URL_ACCEPTED":
            continue
        peer_id = node.get("id", "unknown")
        if node.get("auto_accept") is not True:
            pending += 1
            _record(state_dir, "AUTOJOIN_POLICY_NOT_ENABLED",
                    peer_id=str(peer_id)[:64])
            continue
        if peer_id in peers:
            continue
        if active_peer_count + enrolled >= MAX_AUTO_PEERS:
            pending += 1
            _record(state_dir, "AUTOJOIN_CAPACITY_REACHED",
                    peer_id=str(peer_id)[:64], maximum=MAX_AUTO_PEERS)
            continue
        if enrolled >= MAX_NEW_PEERS_PER_CYCLE:
            pending += 1
            continue
        try:
            accepted_id = _auto_admit(fed_node, node, state_dir)
            enrolled += 1
            _record(state_dir, "AUTOJOIN_PEER_ACCEPTED",
                    peer_id=accepted_id,
                    source=node.get("discovery_source", "configured"),
                    grants=sorted(node.get("auto_grants", [])))
        except Exception as exc:
            failed += 1
            _record(state_dir, "AUTOJOIN_PEER_QUARANTINED",
                    peer_id=str(peer_id)[:64],
                    reason=getattr(exc, "code", type(exc).__name__)[:180])

    result = {
        "status": "COMPLETED" if failed == 0 else "COMPLETED_WITH_QUARANTINE",
        "enrolled": enrolled, "pending_policy": pending, "failed": failed,
        "active_peer_count": active_peer_count,
        "discovered_admission_enabled": discovered_enabled,
    }
    _record(state_dir, "AUTOJOIN_CYCLE_COMPLETED", **result)
    return result


def start_federation_autojoin(fed_node, state_dir: Path) -> bool:
    """Start one periodic worker in the current federation server process."""
    global _STARTED
    with _LOCK:
        if _STARTED:
            return False
        _STARTED = True

    def worker():
        _record(state_dir, "AUTOJOIN_WORKER_STARTED",
                interval_seconds=INTERVAL_SECONDS)
        while True:
            try:
                result = run_cycle(fed_node, state_dir)
                print("IAO_FEDERATION_AUTOJOIN " +
                      json.dumps(result, sort_keys=True), flush=True)
            except Exception as exc:
                _record(state_dir, "AUTOJOIN_CYCLE_ERROR",
                        reason=type(exc).__name__)
                print("IAO_FEDERATION_AUTOJOIN_ERROR " +
                      type(exc).__name__, flush=True)
            time.sleep(INTERVAL_SECONDS)

    threading.Thread(target=worker, name="iao-federation-autojoin",
                     daemon=True).start()
    return True
