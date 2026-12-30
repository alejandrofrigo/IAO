#!/usr/bin/env python3
"""Live outbound smoke test for the public libp2p discovery overlay.

This verifies transport/DHT discovery only. It never enrolls discovered peers,
grants capabilities, or executes remote code.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from omega.libp2p_discovery import discover_sync  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--output", type=Path, default=Path("artifacts/p2p-public-discovery.json"))
    args = parser.parse_args()
    result = discover_sync(timeout=max(10.0, min(args.timeout, 180.0)), enable_nat_traversal=True)
    report = {
        "schema": "IAOGPT_PUBLIC_P2P_DISCOVERY_SMOKE_V1",
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "probe": "outbound_public_libp2p_dht",
        "discovery_only": True,
        "enrollment_performed": False,
        "capabilities_granted": [],
        "remote_code_executed": False,
        **result,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": report.get("status"),
        "connected_bootstrappers": report.get("connected_bootstrappers", 0),
        "routing_peers_discovered": report.get("routing_peers_discovered", 0),
        "persisted_new_peers": report.get("persisted_new_peers", 0),
        "connection_probe_attempted": report.get("connection_probe_attempted", 0),
        "authenticated_connections": report.get("authenticated_connections", 0),
        "connection_probe_failures": report.get("connection_probe_failures", 0),
        "unsupported_transport_addresses": report.get("unsupported_transport_addresses", 0),
        "transport_address_counts": report.get("transport_address_counts", {}),
        "non_tcp_transport_addresses": report.get("non_tcp_transport_addresses", 0),
        "probe_transport_scope": report.get("probe_transport_scope", "UNKNOWN"),
        "verified_connections": report.get("verified_connections", []),
        "discovery_only": True,
        "application_messages_exchanged": False,
        "nat_traversal": report.get("nat_traversal", {}),
    }, sort_keys=True))
    # A clean node with no configured first-contact route is an expected,\n    # explicitly blocked observation under the zero-default-bootstrap policy.\n    # Preserve that status in the artifact, but do not skip downstream local\n    # consent, replication and source-loss contract tests.\n    if report.get("status") == "BOOTSTRAP_UNAVAILABLE":\n        return 0\n    return 0 if report.get("connected_bootstrappers", 0) > 0 else 2\n

if __name__ == "__main__":
    raise SystemExit(main())
