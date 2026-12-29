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
