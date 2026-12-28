from __future__ import annotations

import json

import pytest

from scripts.p2p_evidence_manifest import build_manifest


def _report():
    return {
        "schema": "IAOGPT_PUBLIC_P2P_DISCOVERY_SMOKE_V1",
        "connected_bootstrappers": 2,
        "routing_peers_discovered": 40,
        "persisted_new_peers": 40,
        "authenticated_unique_peers": 7,
        "discovery_only": True,
        "enrollment_performed": False,
        "remote_code_executed": False,
        "status": "DISCOVERY_COMPLETED",
        "nat_traversal": {
            "enabled": True,
            "autonat_status": "PUBLIC_VERIFIED_BY_AUTONAT",
            "autonat_servers_queried_this_cycle": 8,
            "autonat_maximum_servers_per_cycle": 8,
            "relay_candidates_known": 2,
            "relay_peer_ids": ["relay-a", "relay-b"],
            "relay_multiaddrs": {
                "relay-a": ["/ip4/192.0.2.10/tcp/4001/ws/p2p/relay-a"],
                "relay-b": ["/ip4/192.0.2.11/tcp/4001/p2p/relay-b"],
            },
            "browser_compatible_relay_endpoints": [
                {"peer_id": "relay-a", "multiaddr": "/ip4/192.0.2.10/tcp/4001/ws/p2p/relay-a"}
            ],
            "active_relay_reservations": 1,
            "reserved_relay_peer_ids": ["relay-a"],
            "services_started": 3,
            "services_expected": 3,
            "circuit_relay_hop_enabled": False,
            "membership_granted_by_connectivity": False,
            "public_reachability_inferred_from_bind": False,
        },
    }


def test_manifest_fingerprints_read_only_discovery_report(tmp_path, monkeypatch):
    path = tmp_path / "report.json"
    path.write_text(json.dumps(_report()), encoding="utf-8")
    monkeypatch.setenv("GITHUB_RUN_ID", "123")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    monkeypatch.setenv("GITHUB_SHA", "abc123")
    result = build_manifest(path)
    assert result["run_id"] == "123"
    assert result["run_attempt"] == "2"
    assert result["commit_sha"] == "abc123"
    assert len(result["report_sha256"]) == 64
    assert result["authenticated_unique_peers"] == 7
    assert result["discovery_only"] is True
    assert result["enrollment_performed"] is False
    assert result["remote_code_executed"] is False
    assert result["nat_traversal"]["autonat_maximum_servers_per_cycle"] == 8
    assert result["nat_traversal"]["relay_peer_ids"] == ["relay-a", "relay-b"]
    assert result["nat_traversal"]["browser_compatible_relay_endpoints"][0]["peer_id"] == "relay-a"
    assert result["nat_traversal"]["active_relay_reservations"] == 1
    assert result["nat_traversal"]["membership_granted_by_connectivity"] is False


@pytest.mark.parametrize("field,value,error", [
    ("schema", "wrong", "SCHEMA_UNSUPPORTED"),
    ("discovery_only", False, "DISCOVERY_ONLY"),
    ("enrollment_performed", True, "ENROLLMENT_NOT_PROVEN_FALSE"),
    ("remote_code_executed", True, "REMOTE_EXECUTION_NOT_PROVEN_FALSE"),
    ("routing_peers_discovered", -1, "INVALID_ROUTING_PEERS_DISCOVERED"),
])
def test_manifest_rejects_invalid_or_unsafe_report(tmp_path, field, value, error):
    report = _report()
    report[field] = value
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    with pytest.raises(ValueError, match=error):
        build_manifest(path)


def test_manifest_rejects_connectivity_as_membership(tmp_path):
    report = _report()
    report["nat_traversal"]["membership_granted_by_connectivity"] = True
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    with pytest.raises(ValueError, match="MUST_NOT_GRANT_MEMBERSHIP"):
        build_manifest(path)


def test_manifest_rejects_public_relay_hop_on_discovery_runner(tmp_path):
    report = _report()
    report["nat_traversal"]["circuit_relay_hop_enabled"] = True
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    with pytest.raises(ValueError, match="MUST_NOT_OFFER_RELAY_HOP"):
        build_manifest(path)
