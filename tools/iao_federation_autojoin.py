#!/usr/bin/env python3
"""Continuous bridge from authorized discovery feeds to cryptographic auto-join.

Feed membership is discovery only. A peer is enrolled only after its own
Ed25519-signed publication, explicit consent, nonce-bound identity challenge,
matching contract, valid lease and bounded capability negotiation.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from omega.federation_assimilation import CandidateRegistry  # noqa: E402
from omega.federation_autonomous import run_discovered_cycle  # noqa: E402
from tools import iao_federation_autonomous as federation_runtime  # noqa: E402
from tools import iao_federation_autonomy as discovery_runtime  # noqa: E402

STATE = Path(os.environ.get("IAO_STATE_DIR", str(ROOT / ".state"))).expanduser()
# Rebind legacy modules to the durable runtime volume before using them.
discovery_runtime.STATE = STATE
discovery_runtime.CONFIG = STATE / "iao-federation-sources.json"
discovery_runtime.REGISTRY_FILE = STATE / "iao-federation-candidates.json"
discovery_runtime.REPORT = STATE / "iao-federation-autonomy-report.json"
discovery_runtime.PIDFILE = STATE / "iao-federation-autonomy.pid"
discovery_runtime.LOCKFILE = STATE / "iao-federation-autonomy.lock"
federation_runtime.STATE = STATE
federation_runtime.NODES = STATE / "iao-external-nodes.json"
federation_runtime.POLICY = STATE / "iao-node-network" / "federation-policy.json"
federation_runtime.PEERS_V2 = STATE / "iao-node-network" / "peers.json"
federation_runtime.PEERS_V1 = STATE / "iao-node-network" / "authorized-peers.json"
federation_runtime.INBOX = STATE / "iao-node-network" / "federation-inbox"
federation_runtime.AUDIT = STATE / "iao-node-network" / "federation-audit" / "events.jsonl"
federation_runtime.REPORT = STATE / "iao-federation-autonomous-report.json"
federation_runtime.IDENTITY = STATE / "federation" / "identity"
REGISTRY = STATE / "iao-federation-candidates.json"
AUTOJOIN_REGISTRY = STATE / "iao-federation-autojoin.json"
REPORT = STATE / "iao-federation-autojoin-report.json"
MAX_INVENTORY = 1000


def _read_autojoin_registry() -> dict:
    if AUTOJOIN_REGISTRY.is_symlink():
        raise RuntimeError("AUTOJOIN_REGISTRY_SYMLINK_REFUSED")
    if not AUTOJOIN_REGISTRY.exists():
        return {"schema": 1, "candidates": {}}
    data = json.loads(AUTOJOIN_REGISTRY.read_text(encoding="utf-8"))
    if (not isinstance(data, dict) or data.get("schema") != 1
            or not isinstance(data.get("candidates"), dict)
            or len(data["candidates"]) > MAX_INVENTORY):
        raise RuntimeError("AUTOJOIN_REGISTRY_INVALID_FAIL_CLOSED")
    return data


def _merge_discovered_candidates() -> dict:
    registry = CandidateRegistry(REGISTRY)
    data = _read_autojoin_registry()
    entries = data["candidates"]
    added = 0
    for candidate in registry.list_candidates():
        endpoint = candidate.get("endpoint")
        cid = candidate.get("candidate_id")
        if not isinstance(endpoint, str) or not isinstance(cid, str):
            continue
        parsed = urlsplit(endpoint)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        previous = entries.get(cid)
        if previous is None:
            if len(entries) >= MAX_INVENTORY:
                break
            entries[cid] = {
                "candidate_id": cid,
                "origin": origin,
                "node_id": None,
                "status": "DISCOVERED_UNVERIFIED",
                "identity_verified": False,
                "enrolled": False,
                "source": candidate.get("source", "authorized_discovery_feed"),
            }
            added += 1
        elif previous.get("origin") != origin:
            raise RuntimeError("AUTOJOIN_CANDIDATE_ORIGIN_CHANGED")
    return {"data": data, "new_candidates": added}


def _atomic_save(path: Path, data: dict) -> None:
    if path.is_symlink():
        raise RuntimeError("AUTOJOIN_REGISTRY_SYMLINK_REFUSED")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    fd = os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
    try:
        payload = (json.dumps(data, sort_keys=True, ensure_ascii=False) + "\n").encode()
        os.write(fd, payload)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporary, path)
    os.chmod(path, 0o600)


def run_p2p_discovery() -> dict:
    """Refresh the outbound Kademlia inventory; this is not federation trust."""
    try:
        from omega.libp2p_discovery import discover_sync
        result = discover_sync(timeout=20)
        return {
            "status": result.get("status", "UNKNOWN"),
            "connected_bootstrappers": result.get("connected_bootstrappers", 0),
            "routing_peers_discovered": result.get("routing_peers_discovered", 0),
            "persisted_new_peers": result.get("persisted_new_peers", 0),
            "enrollment_performed": False,
            "capabilities_granted": [],
        }
    except Exception as exc:
        return {"status": "UNAVAILABLE", "error_type": type(exc).__name__,
                "enrollment_performed": False, "capabilities_granted": []}


def run_once() -> dict:
    discovery = discovery_runtime.cycle()
    p2p_dht = run_p2p_discovery()
    merged = _merge_discovered_candidates()
    _atomic_save(AUTOJOIN_REGISTRY, merged["data"])

    policy = federation_runtime.load(federation_runtime.POLICY, {})
    if not policy.get("enabled"):
        result = {
            "status": "FEDERATION_POLICY_DISABLED",
            "discovery": discovery,
            "new_candidates": merged["new_candidates"],
            "checked": 0,
            "enrolled": 0,
            "failed": 0,
            "automatic_enrollment_performed": False,
            "p2p_dht": p2p_dht,
        }
    else:
        node = federation_runtime.make_node(policy)
        enrollment = run_discovered_cycle(node, STATE, AUTOJOIN_REGISTRY)
        result = {
            "status": enrollment.get("status", "UNKNOWN"),
            "discovery": discovery,
            "new_candidates": merged["new_candidates"],
            **enrollment,
            "automatic_enrollment_performed": enrollment.get("enrolled", 0) > 0,
            "active_peer_count": sum(
                1 for peer in node.peers.values()
                if isinstance(peer, dict) and not peer.get("revoked", False)
                and float(peer.get("lease_expires_at", 0) or 0) > time.time()
            ),
            "p2p_dht": p2p_dht,
        }

    temporary = REPORT.with_suffix(".tmp")
    temporary.write_text(
        json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.chmod(temporary, 0o600)
    temporary.replace(REPORT)
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--watch", action="store_true")
    args = parser.parse_args()
    if args.watch:
        while True:
            try:
                print(json.dumps(run_once(), ensure_ascii=False, sort_keys=True), flush=True)
            except Exception as exc:
                print("AUTOJOIN_CYCLE_ERROR=" + type(exc).__name__, flush=True)
            time.sleep(discovery_runtime.read_config()["interval_seconds"])
    print(json.dumps(run_once(), ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
