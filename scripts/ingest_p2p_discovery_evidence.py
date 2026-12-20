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
    except FileNotFoundError as exc:
        raise ValueError("SOURCE_ARTIFACT_MISSING") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError("SOURCE_ARTIFACT_INVALID") from exc
    if not isinstance(value, dict):
        raise ValueError("SOURCE_ARTIFACT_ROOT_NOT_OBJECT")
    if value.get("schema") != "IAOGPT_PUBLIC_P2P_DISCOVERY_SMOKE_V1":
        raise ValueError("SOURCE_ARTIFACT_SCHEMA_MISMATCH")
    return value


def normalize_report(
    report: dict[str, Any], *, source_run_id: str, source_sha: str,
    source_conclusion: str,
) -> dict[str, Any]:
    peers = report.get("peers", [])
    if not isinstance(peers, list):
        raise ValueError("SOURCE_PEERS_NOT_LIST")
    discovered = []
    seen_peers = set()
    for peer in peers:
        if not isinstance(peer, dict):
            continue
        peer_id = peer.get("peer_id")
        if not isinstance(peer_id, str) or not peer_id.strip() or peer_id in seen_peers:
            continue
        seen_peers.add(peer_id)
        addrs = peer.get("multiaddrs", [])
        if not isinstance(addrs, list):
            addrs = []
        discovered.append({
            "peer_id": peer_id,
            "observation_status": str(peer.get("status") or "DISCOVERED_UNVERIFIED").upper(),
            "source": "public_libp2p_dht",
            "multiaddrs": [
                addr for addr in addrs
                if isinstance(addr, str) and addr.startswith("/") and len(addr) <= 512
            ][:16],
        })

    verified_connections = report.get("verified_connections", [])
    if not isinstance(verified_connections, list):
        raise ValueError("SOURCE_VERIFIED_CONNECTIONS_NOT_LIST")
    authenticated = []
    seen_connections = set()
    for item in verified_connections:
        if not isinstance(item, dict):
            continue
        peer_id = item.get("peer_id")
        multiaddr = item.get("multiaddr")
        if not isinstance(peer_id, str) or not peer_id.strip():
            continue
        if not isinstance(multiaddr, str) or not multiaddr.startswith("/") or len(multiaddr) > 512:
            continue
        key = (peer_id, multiaddr)
        if key in seen_connections:
            continue
        seen_connections.add(key)
        authenticated.append({
            "peer_id": peer_id,
            "transport_status": "AUTHENTICATED_TRANSPORT_OBSERVED",
            "verification": item.get("verification") or "LIBP2P_AUTHENTICATED_CONNECTION",
            "source": "public_libp2p_dht",
            "multiaddr": multiaddr,
        })

    status = report.get("status")
    if not isinstance(status, str) or not status:
        raise ValueError("SOURCE_DISCOVERY_STATUS_MISSING")
    source_ok = source_conclusion == "success" and status == "DISCOVERY_COMPLETED"
    return {
        "schema": "iaogpt.federation-evidence-inbox.v1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "source": {
            "workflow": "IAOGPT public P2P discovery evidence",
            "run_id": source_run_id,
            "commit_sha": source_sha,
            "conclusion": source_conclusion,
        },
        "observation": {
            "status": status,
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
        "handoff_status": "READY_FOR_REVIEW" if source_ok else "SOURCE_RUN_NOT_SUCCESSFUL",
        "evidence_boundary": (
            "This artifact is a normalized observation from an ephemeral CI run. "
            "It does not establish persistent nodes, participant consent, application messaging, "
            "remote replication, or autonomous worldwide operation."
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="artifacts/p2p-public-discovery.json")
    parser.add_argument("--output", default="artifacts/federation-evidence-inbox.json")
    parser.add_argument("--source-run-id", default="")
    parser.add_argument("--source-sha", default="")
    parser.add_argument("--source-conclusion", default="unknown")
    args = parser.parse_args()

    try:
        report = read_report(Path(args.input))
        output = normalize_report(
            report, source_run_id=args.source_run_id, source_sha=args.source_sha,
            source_conclusion=args.source_conclusion,
        )
    except ValueError as exc:
        print(json.dumps({"status": "HANDOFF_BLOCKED", "reason": str(exc)}))
        return 2

    destination = Path(args.output)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(output, indent=2, sort_keys=True) + "\\n", encoding="utf-8")
    print(json.dumps({
        "status": output["handoff_status"],
        "discovered_peers": len(output["discovered_peers"]),
        "authenticated_transport_peers": len(output["authenticated_transport_peers"]),
        "enrollment_performed": False,
        "output": str(destination),
    }, sort_keys=True))
    return 0 if output["handoff_status"] == "READY_FOR_REVIEW" else 2


if __name__ == "__main__":
    raise SystemExit(main())
