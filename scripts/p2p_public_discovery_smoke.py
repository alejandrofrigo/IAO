#!/usr/bin/env python3
"""Live outbound smoke test for the public libp2p discovery overlay.

This verifies transport/DHT discovery only. It never enrolls discovered peers,
grants capabilities, or executes remote code.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from omega.libp2p_discovery import discover_sync  # noqa: E402


def parse_bootstrap_routes(environment_value: str | None, cli_values: list[str] | None) -> list[str]:
    """Combine replaceable operator-provided routes without adding a bundled authority."""
    routes: list[str] = []
    raw_values = []
    if isinstance(environment_value, str):
        raw_values.extend(environment_value.replace("\\r", "\\n").splitlines())
        raw_values = [
            item
            for value in raw_values
            for item in value.split(",")
        ]
    raw_values.extend(cli_values or [])
    for value in raw_values:
        route = value.strip() if isinstance(value, str) else ""
        if route and route not in routes:
            routes.append(route)
    return routes[:8]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--output", type=Path, default=Path("artifacts/p2p-public-discovery.json"))
    parser.add_argument(
        "--bootstrap",
        action="append",
        default=[],
        metavar="MULTIADDR",
        help="replaceable first-contact multiaddr; may be supplied more than once",
    )
    args = parser.parse_args()
    bootstrap_routes = parse_bootstrap_routes(
        os.environ.get("IAO_LIBP2P_BOOTSTRAP"),
        args.bootstrap,
    )
    result = discover_sync(
        bootstrap_routes or None,
        timeout=max(10.0, min(args.timeout, 180.0)),
        enable_nat_traversal=True,
    )
    report = {
        "schema": "IAOGPT_PUBLIC_P2P_DISCOVERY_SMOKE_V1",
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "probe": "outbound_public_libp2p_dht",
        "first_contact_source": "operator_supplied" if bootstrap_routes else "none",
        "configured_first_contact_routes": len(bootstrap_routes),
        "discovery_only": True,
        "enrollment_performed": False,
        "capabilities_granted": [],
        "remote_code_executed": False,
        **result,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, sort_keys=True, indent=2) + "\\n", encoding="utf-8")
    print(json.dumps({
        "status": report.get("status"),
        "first_contact_source": report.get("first_contact_source"),
        "configured_first_contact_routes": report.get("configured_first_contact_routes"),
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
    # A clean node without configured routes remains an explicit no-path result.
    # The harness accepts operator-supplied, replaceable routes but never bundles
    # one provider or peer as an indispensable authority.
    if report.get("status") == "BOOTSTRAP_UNAVAILABLE":
        return 0
    return 0 if report.get("connected_bootstrappers", 0) > 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
