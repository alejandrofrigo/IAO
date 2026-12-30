from __future__ import annotations

from omega import federation_discovery_engine


def test_legacy_external_discovery_does_not_contact_github_by_default(monkeypatch):
    monkeypatch.delenv("IAO_DISCOVERY_EXTERNAL_SOURCES_ENABLED", raising=False)
    monkeypatch.setattr(federation_discovery_engine, "GITHUB_TOKEN", "test-token")
    engine = federation_discovery_engine.DiscoveryEngine()

    def forbidden(*_args, **_kwargs):
        raise AssertionError("external discovery must be opt-in")

    monkeypatch.setattr(engine, "_discover_from_public_apis", forbidden)
    monkeypatch.setattr(engine, "_save_memory_remote", forbidden)
    assert engine.hunt_new_nodes() == len(engine.memory)


def test_legacy_external_discovery_runs_only_after_explicit_opt_in(monkeypatch):
    monkeypatch.setenv("IAO_DISCOVERY_EXTERNAL_SOURCES_ENABLED", "true")
    engine = federation_discovery_engine.DiscoveryEngine()
    monkeypatch.setattr(engine, "_discover_from_public_apis", lambda: [])
    monkeypatch.setattr(engine, "_save_memory_remote", lambda: None)
    assert engine.hunt_new_nodes() == len(engine.memory)
