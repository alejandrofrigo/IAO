from __future__ import annotations

import json
import sys

from scripts import p2p_public_discovery_smoke as smoke


def test_zero_bootstrap_is_recorded_as_blocked_without_aborting_contract_suite(
    monkeypatch, tmp_path, capsys,
):
    output = tmp_path / "discovery.json"
    captured = {}
    monkeypatch.setattr(
        smoke,
        "discover_sync",
        lambda *args, **kwargs: captured.update(args=args, kwargs=kwargs) or {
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
    assert captured["args"] == (None,)
    assert report["first_contact_source"] == "none"
    assert "BOOTSTRAP_UNAVAILABLE" in capsys.readouterr().out


def test_operator_routes_from_environment_and_cli_reach_discovery(
    monkeypatch, tmp_path,
):
    first = "/ip4/198.51.100.10/tcp/4001/p2p/12D3KooWExamplePeerOne"
    second = "/dns4/peer.example/tcp/4001/p2p/12D3KooWExamplePeerTwo"
    output = tmp_path / "discovery.json"
    captured = {}

    monkeypatch.setenv("IAO_LIBP2P_BOOTSTRAP", f"{first},{second}\n{first}")
    monkeypatch.setattr(
        smoke,
        "discover_sync",
        lambda *args, **kwargs: captured.update(args=args, kwargs=kwargs) or {
            "status": "DISCOVERY_COMPLETED",
            "connected_bootstrappers": 1,
            "routing_peers_discovered": 3,
            "authenticated_connections": 2,
            "verified_connections": [],
        },
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "p2p_public_discovery_smoke.py",
            "--output",
            str(output),
            "--bootstrap",
            second,
        ],
    )

    assert smoke.main() == 0
    assert captured["args"] == ([first, second],)
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["first_contact_source"] == "operator_supplied"
    assert report["configured_first_contact_routes"] == 2


def test_bootstrap_route_parser_deduplicates_and_caps_at_eight():
    first = "/ip4/198.51.100.10/tcp/4001/p2p/12D3KooWExamplePeerOne"
    second = "/dns4/peer.example/tcp/4001/p2p/12D3KooWExamplePeerTwo"

    assert smoke.parse_bootstrap_routes(f"{first},{second}\n{first}", [second]) == [
        first,
        second,
    ]
    routes = [
        f"/dns4/peer{i}.example/tcp/4001/p2p/12D3KooWExamplePeer{i}"
        for i in range(10)
    ]
    assert smoke.parse_bootstrap_routes(None, routes) == routes[:8]


def test_unexpected_discovery_failure_remains_fatal_without_bootstrap(
    monkeypatch, tmp_path,
):
    monkeypatch.delenv("IAO_LIBP2P_BOOTSTRAP", raising=False)
    monkeypatch.setattr(
        smoke,
        "discover_sync",
        lambda *args, **kwargs: {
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
