from __future__ import annotations
import json
import pytest
from scripts.p2p_evidence_manifest import build_manifest

def test_manifest_fingerprints_valid_discovery_report(tmp_path, monkeypatch):
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"schema":"IAOGPT_PUBLIC_P2P_DISCOVERY_SMOKE_V1","connected_bootstrappers":1,"routing_peers_discovered":40,"persisted_new_peers":40,"discovery_only":True,"enrollment_performed":False,"remote_code_executed":False}))
    monkeypatch.setenv("GITHUB_RUN_ID", "123")
    monkeypatch.setenv("GITHUB_SHA", "abc")
    manifest = build_manifest(report)
    assert manifest["run_id"] == "123"
    assert manifest["commit_sha"] == "abc"
    assert len(manifest["report_sha256"]) == 64
    assert manifest["persisted_new_peers"] == 40
    assert manifest["discovery_only"] is True

def test_manifest_rejects_non_discovery_report(tmp_path):
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"schema":"wrong"}))
    with pytest.raises(ValueError, match="SCHEMA_UNSUPPORTED"):
        build_manifest(report)
