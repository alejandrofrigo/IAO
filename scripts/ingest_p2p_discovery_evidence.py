#!/usr/bin/env python3
"""Normalize public P2P discovery observations for the federation evidence inbox.

This is an evidence handoff only. It never enrolls peers, grants capabilities,
executes remote code, or treats discovery/authenticated transport as consent.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def read_report(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, json.JSONDecodeError) as exc:
        return {"_read_error": type(exc).__name__}
    return value if isinstance(value, dict) else {"_read_error": "ROOT_NOT_OBJECT"}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="artifacts/p2p-public-discovery.json")
    parser.add_argument("--output", default="artifacts/federation-evidence-inbox.json")
    parser.add_argument("--source-run-id", default="")
    parser.add_argument("--source-sha", default="")
    parser.add_argument("--source-conclusion", default="unknown")
    args = parser.parse_args()

    source_path = Path(args.input)
    report = read_report(source_path)
    peers = report.get("peers", [])
    if not isinstance(peers, list):
        peers = []
    discovered = []
    for peer in peers:
        if not isinstance(peer, dict):
            continue
        peer_id = peer.get("peer_id") or peer.get("peerId") or peer.get("id")
        if not isinstance(peer_id, str) or not peer_id.strip():
            continue
        discovered.append({
            "peer_id": peer_id,
            "observation_status": str(peer.get("status") or "DISCOVERED_UNVERIFIED").upper(),
            "source": "public_libp2p_dht",
            "multiaddrs": [addr for addr in peer.get("multiaddrs", []) if isinstance(addr, str) and addr.startswith("/")][:16],
        })

    verified_connections = report.get("verified_connections", [])
    if not isinstance(verified_connections, list):
        verified_connections = []
    authenticated = []
    seen = set()
    for item in verified_connections:
        if not isinstance(item, dict):
            continue
        peer_id = item.get("peer_id") or item.get("peerId")
        if not isinstance(peer_id, str) or not peer_id.strip() or peer_id in seen:
            continue
        seen.add(peer_id)
        authenticated.append({
            "peer_id": peer_id,
            "transport_status": "AUTHENTICATED_TRANSPORT_OBSERVED",
            "source": "public_libp2p_dht",
            "multiaddr": item.get("multiaddr") if isinstance(item.get("multiaddr"), str) else None,
        })

    output = {
        "schema": "iaogpt.federation-evidence-inbox.v1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source": {
            "workflow": "IAOGPT public P2P discovery evidence",
            "run_id": args.source_run_id,
            "commit_sha": args.source_sha,
            "conclusion": args.source_conclusion,
        },
        "observation": {
            "status": report.get("status") or ("DISCOVERY_OBSERVED" if report else "SOURCE_ARTIFACT_MISSING_OR_INVALID"),
            "routing_peers_discovered": report.get("routing_peers_discovered", len(discovered)),
            "persisted_new_peers": report.get("persisted_new_peers", 0),
            "connected_bootstrappers": report.get("connected_bootstrappers", 0),
            "connection_probe_attempted": report.get("connection_probe_attempted", 0),
            "authenticated_connections": report.get("authenticated_connections", len(authenticated)),
            "connection_probe_failures": report.get("connection_probe_failures", 0),
            "unsupported_transport_addresses": report.get("unsupported_transport_addresses", 0),
            "discovery_only": True,
            "remote_code_executed": False,
        },
        "discovered_peers": discovered,
        "authenticated_transport_peers": authenticated,
        "federation_admission": {
            "enrollment_performed": False,
            "capabilities_granted": [],
            "application_messages_exchanged": False,
            "signed_participant_consent_verified": False,
            "replication_receipts_verified": False,
            "reason": "Discovery evidence is input for a later consent-gated federation step; it is not membership.",
        },
        "evidence_boundary": (
            "This artifact is a normalized observation from an ephemeral CI run. "
            "It does not establish persistent nodes, participant consent, application messaging, "
            "remote replication, or autonomous worldwide operation."
        ),
    }
    if report.get("_read_error"):
        output["source"]["read_error"] = report["_read_error"]

    destination = Path(args.output)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": output["observation"]["status"],
        "discovered_peers": len(discovered),
        "authenticated_transport_peers": len(authenticated),
        "enrollment_performed": False,
        "output": str(destination),
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
