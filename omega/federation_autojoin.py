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


def run_cycle(fed_node, state_dir: Path) -> dict:
    """Run pinned policy admission and verified discovery enrollment.

    Discovery remains untrusted. Only run_discovered_cycle may promote a
    candidate, and it requires a signed publication, explicit remote consent,
    a fresh Ed25519 challenge, matching identity/contract and a valid lease.
    """
    from tools.iao_federation_agent import load_nodes

    cfg = load_nodes()
    enrolled = pending = failed = 0
    config_status = cfg.get("status") if isinstance(cfg, dict) else "INVALID"

    if config_status == "VALID":
        peers = getattr(fed_node, "peers", {})
        for node in cfg.get("nodes", []):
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
            try:
                accepted_id = _auto_admit(fed_node, node, state_dir)
                enrolled += 1
                _record(state_dir, "AUTOJOIN_PEER_ACCEPTED",
                        peer_id=accepted_id, grants=sorted(node.get("auto_grants", [])))
            except Exception as exc:
                failed += 1
                _record(state_dir, "AUTOJOIN_PEER_QUARANTINED",
                        peer_id=str(peer_id)[:64],
                        reason=getattr(exc, "code", type(exc).__name__)[:180])
    else:
        _record(state_dir, "AUTOJOIN_PINNED_CONFIG_UNAVAILABLE",
                config_status=str(config_status)[:80])

    # The discovery inventory is maintained by external_network. Reconcile it
    # from this same long-lived Node instance so Ed25519 identity and enrolled
    # peers survive cycles and restarts through the configured state volume.
    discovery = {"status": "NOT_RUN", "checked": 0, "enrolled": 0, "failed": 0}
    try:
        from omega.federation_autonomous import run_discovered_cycle
        registry_path = state_dir / "external-network" / "registry.json"
        discovery = run_discovered_cycle(fed_node, state_dir, registry_path)
        _record(
            state_dir, "AUTOJOIN_DISCOVERY_RECONCILIATION",
            status=str(discovery.get("status", "UNKNOWN")),
            checked=int(discovery.get("checked", 0)),
            enrolled=int(discovery.get("enrolled", 0)),
            failed=int(discovery.get("failed", 0)),
        )
    except Exception as exc:
        failed += 1
        discovery = {
            "status": "ERROR", "checked": 0, "enrolled": 0,
            "failed": 1, "error_class": type(exc).__name__,
        }
        _record(state_dir, "AUTOJOIN_DISCOVERY_RECONCILIATION_FAILED",
                error_class=type(exc).__name__)

    discovery_enrolled = int(discovery.get("enrolled", 0))
    discovery_failed = int(discovery.get("failed", 0))
    result = {
        "status": "COMPLETED" if failed + discovery_failed == 0 else "COMPLETED_WITH_QUARANTINE",
        "enrolled": enrolled + discovery_enrolled,
        "pinned_enrolled": enrolled,
        "discovery_enrolled": discovery_enrolled,
        "pending_policy": pending,
        "failed": failed + discovery_failed,
        "discovery": discovery,
    }
    _record(state_dir, "AUTOJOIN_CYCLE_COMPLETED", **{
        key: value for key, value in result.items() if key != "discovery"
    })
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
