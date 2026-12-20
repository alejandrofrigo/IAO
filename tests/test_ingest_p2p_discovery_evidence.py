import json

import pytest

from scripts.ingest_p2p_discovery_evidence import normalize_report, read_report


def _report():
    return {
        "schema": "IAOGPT_PUBLIC_P2P_DISCOVERY_SMOKE_V1",
        "status": "DISCOVERY_COMPLETED",
        "routing_peers_discovered": 2,
        "connected_bootstrappers": 1,
        "verified_connections": [{
            "peer_id": "12D3KooWExamplePeer",
            "multiaddr": "/ip4/1.2.3.4/tcp/4001/p2p/12D3KooWExamplePeer",
            "verification": "LIBP2P_AUTHENTICATED_CONNECTION",
        }],
        "peers": [{
            "peer_id": "12D3KooWExamplePeer",
            "status": "DISCOVERED_UNVERIFIED",
            "multiaddrs": ["/ip4/1.2.3.4/tcp/4001/p2p/12D3KooWExamplePeer"],
        }],
    }


def test_normalize_report_preserves_observations_without_enrolling_peers():
    result = normalize_report(
        _report(), source_run_id="123", source_sha="abc", source_conclusion="success"
    )
    assert result["handoff_status"] == "READY_FOR_REVIEW"
    assert result["observation"]["routing_peers_discovered"] == 2
    assert result["discovered_peers"][0]["peer_id"] == "12D3KooWExamplePeer"
    assert result["authenticated_transport_peers"][0]["verification"] == "LIBP2P_AUTHENTICATED_CONNECTION"
    assert result["federation_admission"]["enrollment_performed"] is False
    assert result["federation_admission"]["capabilities_granted"] == []


def test_failed_source_run_is_not_marked_ready():
    result = normalize_report(
        _report(), source_run_id="123", source_sha="abc", source_conclusion="failure"
    )
    assert result["handoff_status"] == "SOURCE_RUN_NOT_SUCCESSFUL"


def test_read_report_rejects_missing_or_wrong_schema(tmp_path):
    with pytest.raises(ValueError, match="SOURCE_ARTIFACT_MISSING"):
        read_report(tmp_path / "missing.json")
    wrong = tmp_path / "wrong.json"
    wrong.write_text(json.dumps({"peers": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="SCHEMA_MISMATCH"):
        read_report(wrong)
