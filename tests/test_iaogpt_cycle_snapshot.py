import json
from scripts.iaogpt_cycle_snapshot import create_snapshot

def test_snapshot_links_previous_hash_and_detects_changes(tmp_path, monkeypatch):
    report = tmp_path / "report.json"
    previous = tmp_path / "state" / "previous.json"
    report.write_text('{"peers": 2}')
    monkeypatch.setenv("GITHUB_RUN_ID", "77")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    monkeypatch.setenv("GITHUB_SHA", "abc123")
    first = create_snapshot(report, previous)
    assert first["previous_snapshot_sha256"] is None
    assert first["change_detected"] is True
    second = create_snapshot(report, previous)
    assert second["previous_snapshot_sha256"] == first["snapshot_sha256"]
    assert second["change_detected"] is False
    report.write_text('{"peers": 3}')
    third = create_snapshot(report, previous)
    assert third["previous_snapshot_sha256"] == second["snapshot_sha256"]
    assert third["change_detected"] is True
    assert len(third["snapshot_sha256"]) == 64
