"""Regression tests for disabled centralized federation registry paths."""

from __future__ import annotations

from omega.federation_discovery_engine import DiscoveryEngine
from omega.federation_registry_api import FederationRegistry


def test_legacy_discovery_never_loads_or_writes_remote_registry() -> None:
    engine = DiscoveryEngine()
    assert engine._load_memory_remote() == {}
    assert engine._save_memory_remote() is False
    assert engine._discover_from_public_apis() == []
    assert engine.hunt_new_nodes() == 0
    assert engine.get_active_nodes() == {}


def test_http_registry_rejects_registration_without_network_access() -> None:
    result = FederationRegistry().register_external_node(
        "https://example.invalid/node", "candidate", "compute",
    )
    assert result.startswith("REJECTED:CENTRALIZED_HTTP_REGISTRY_FORBIDDEN")


def test_legacy_central_coordinator_is_disabled_without_touching_workers() -> None:
    from omega.central_coordinator import main

    # The old coordinator only observed processes; it is not part of the P2P
    # runtime and must never become a control plane or supervise peer workers.
    assert main() == 2


def test_legacy_github_discovery_and_central_hub_are_disabled() -> None:
    from pathlib import Path
    from omega.federation_discovery import discover_once, start_federation_discovery
    from omega.federation_discovery_controller import discover_and_validate
    from omega.federation_autonomous_hub import AutonomousHub

    assert discover_once(Path("."))["status"] == "PERMANENTLY_DISABLED_P2P_ONLY"
    assert start_federation_discovery(Path(".")) is False
    assert discover_and_validate("unused.json") == []
    try:
        AutonomousHub().delegate("test")
    except RuntimeError as exc:
        assert "CENTRAL_AUTONOMOUS_HUB_FORBIDDEN" in str(exc)
    else:
        raise AssertionError("central autonomous hub must remain disabled")


def test_legacy_feed_and_nostr_ipfs_autojoin_tools_are_disabled() -> None:
    from tools import iao_federation_autonomy, iao_federation_autonomous

    assert iao_federation_autonomy.cycle()["status"] == "PERMANENTLY_DISABLED_P2P_ONLY"
    assert iao_federation_autonomous.run_discovery() == []
    assert iao_federation_autonomous.run_cycle()["status"] == "PERMANENTLY_DISABLED_P2P_ONLY"
