from __future__ import annotations

import json
import sys

from scripts import p2p_public_discovery_smoke as smoke


def test_zero_bootstrap_is_recorded_as_blocked_without_aborting_contract_suite(
    monkeypatch, tmp_path, capsys,
):
    output = tmp_path / "discovery.json"
    monkeypatch.setattr(
        smoke,
        "discover_sync",
        lambda **_kwargs: {
            "status": "BOOTSTRAP_UNAVAILABLE",
            "connected_bootstrappers": 0,
            "routing_peers_discovered": 0,
            "authenticated_connections": 0,
            "verified_connections": [],
        },
    )
    monkeypatch.setattr(
        sys, "argv", ["p2p_public_discovery_smoke.py", "--output", str(output)]
    )

    assert smoke.main() == 0
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["status"] == "BOOTSTRAP_UNAVAILABLE"
    assert report["connected_bootstrappers"] == 0
    assert report["routing_peers_discovered"] == 0
    assert report["authenticated_connections"] == 0
    assert report["enrollment_performed"] is False
    assert report["capabilities_granted"] == []
    assert "BOOTSTRAP_UNAVAILABLE" in capsys.readouterr().out


def test_unexpected_discovery_failure_remains_fatal_without_bootstrap(
    monkeypatch, tmp_path,
):
    monkeypatch.setattr(
        smoke,
        "discover_sync",
        lambda **_kwargs: {
            "status": "DHT_RUNTIME_ERROR",
            "connected_bootstrappers": 0,
            "routing_peers_discovered": 0,
        },
    )
    monkeypatch.setattr(
        sys, "argv",
        ["p2p_public_discovery_smoke.py", "--output", str(tmp_path / "discovery.json")],
    )

    assert smoke.main() == 2
