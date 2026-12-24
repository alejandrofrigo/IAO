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
