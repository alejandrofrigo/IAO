#!/usr/bin/env python3
"""Validate and fingerprint one read-only public P2P discovery observation."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SCHEMA = "IAOGPT_PUBLIC_P2P_DISCOVERY_SMOKE_V1"


def build_manifest(report_path: Path) -> dict[str, Any]:
    raw = report_path.read_bytes()
    report = json.loads(raw)
    if not isinstance(report, dict):
        raise ValueError("P2P_REPORT_MUST_BE_JSON_OBJECT")
    if report.get("schema") != SCHEMA:
        raise ValueError("P2P_REPORT_SCHEMA_UNSUPPORTED")
    for field in ("connected_bootstrappers", "routing_peers_discovered", "persisted_new_peers"):
        value = report.get(field)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(f"P2P_REPORT_INVALID_{field.upper()}")
    if report.get("discovery_only") is not True:
        raise ValueError("P2P_REPORT_MUST_REMAIN_DISCOVERY_ONLY")
    if report.get("enrollment_performed") is not False:
        raise ValueError("P2P_REPORT_ENROLLMENT_NOT_PROVEN_FALSE")
    if report.get("remote_code_executed") is not False:
        raise ValueError("P2P_REPORT_REMOTE_EXECUTION_NOT_PROVEN_FALSE")
    nat_report = report.get("nat_traversal", {})
    if not isinstance(nat_report, dict):
        raise ValueError("P2P_REPORT_INVALID_NAT_TRAVERSAL")
    if nat_report.get("membership_granted_by_connectivity", False) is not False:
        raise ValueError("P2P_NAT_CONNECTIVITY_MUST_NOT_GRANT_MEMBERSHIP")
    if nat_report.get("circuit_relay_hop_enabled", False) is not False:
        raise ValueError("P2P_PUBLIC_PROBE_MUST_NOT_OFFER_RELAY_HOP")
    if nat_report.get("public_reachability_inferred_from_bind", False) is not False:
        raise ValueError("P2P_PUBLIC_REACHABILITY_MUST_BE_MEASURED")
    def nat_count(field: str) -> int:
        value = nat_report.get(field, 0)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(f"P2P_NAT_INVALID_{field.upper()}")
        return value
    relay_peer_ids = nat_report.get("relay_peer_ids", [])
    reserved_relay_peer_ids = nat_report.get("reserved_relay_peer_ids", [])
    if not isinstance(relay_peer_ids, list) or not all(isinstance(item, str) for item in relay_peer_ids):
        raise ValueError("P2P_NAT_RELAY_PEER_IDS_INVALID")
    if not isinstance(reserved_relay_peer_ids, list) or not all(isinstance(item, str) for item in reserved_relay_peer_ids):
        raise ValueError("P2P_NAT_RESERVED_RELAY_PEER_IDS_INVALID")
    relay_multiaddrs = nat_report.get("relay_multiaddrs", {})
    if not isinstance(relay_multiaddrs, dict) or not all(
        isinstance(peer_id, str)
        and isinstance(addrs, list)
        and all(isinstance(addr, str) for addr in addrs)
        for peer_id, addrs in relay_multiaddrs.items()
    ):
        raise ValueError("P2P_NAT_RELAY_MULTIADDRS_INVALID")
    browser_endpoints = nat_report.get("browser_compatible_relay_endpoints", [])
    if not isinstance(browser_endpoints, list) or not all(
        isinstance(item, dict)
        and isinstance(item.get("peer_id"), str)
        and isinstance(item.get("multiaddr"), str)
        for item in browser_endpoints
    ):
        raise ValueError("P2P_NAT_BROWSER_RELAY_ENDPOINTS_INVALID")
    nat_summary = {
        "enabled": nat_report.get("enabled") is True,
        "autonat_status": nat_report.get("autonat_status", "UNKNOWN"),
        "autonat_servers_queried_this_cycle": nat_count("autonat_servers_queried_this_cycle"),
        "autonat_maximum_servers_per_cycle": nat_report.get("autonat_maximum_servers_per_cycle"),
        "relay_candidates_known": nat_count("relay_candidates_known"),
        "relay_peer_ids": relay_peer_ids,
        "relay_multiaddrs": relay_multiaddrs,
        "browser_compatible_relay_endpoints": browser_endpoints,
        "active_relay_reservations": nat_count("active_relay_reservations"),
        "reserved_relay_peer_ids": reserved_relay_peer_ids,
        "services_started": nat_count("services_started"),
        "services_expected": nat_count("services_expected"),
        "circuit_relay_hop_enabled": False,
        "membership_granted_by_connectivity": False,
    }
    if nat_summary["autonat_maximum_servers_per_cycle"] is not None and (
        not isinstance(nat_summary["autonat_maximum_servers_per_cycle"], int)
        or isinstance(nat_summary["autonat_maximum_servers_per_cycle"], bool)
        or nat_summary["autonat_maximum_servers_per_cycle"] < 1
    ):
        raise ValueError("P2P_NAT_AUTONAT_MAXIMUM_SERVERS_INVALID")

    return {
        "schema": "IAOGPT_P2P_EVIDENCE_MANIFEST_V1",
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "run_id": os.environ.get("GITHUB_RUN_ID", ""),
        "run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT", ""),
        "commit_sha": os.environ.get("GITHUB_SHA", ""),
        "workflow_ref": os.environ.get("GITHUB_WORKFLOW_REF", ""),
        "report_path": str(report_path),
        "report_sha256": hashlib.sha256(raw).hexdigest(),
        "connected_bootstrappers": report["connected_bootstrappers"],
        "routing_peers_discovered": report["routing_peers_discovered"],
        "persisted_new_peers": report["persisted_new_peers"],
        "authenticated_unique_peers": report.get("authenticated_unique_peers", 0),
        "discovery_only": True,
        "enrollment_performed": False,
        "remote_code_executed": False,
        "observation_status": report.get("status", "UNKNOWN"),
        "nat_traversal": nat_summary,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    manifest = build_manifest(args.report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
