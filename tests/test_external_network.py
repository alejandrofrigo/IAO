import json

from omega.external_network import ExternalNetwork, _candidate


class Source:
    name = "test_source"

    def __init__(self, records):
        self.records = records

    def discover(self):
        return self.records


def record(node_id="node-00000001", origin="https://node.example.org"):
    return {
        "node_id": node_id,
        "origin": origin,
        "capabilities": ["knowledge.search", "heartbeat", "../admin", 3],
    }


def test_candidate_is_untrusted_and_has_no_authority():
    item = _candidate(record(), "unit")
    assert item is not None
    assert item["status"] == "DISCOVERED_UNVERIFIED"
    assert item["identity_verified"] is False
    assert item["enrolled"] is False
    assert item["granted_capabilities"] == []
    assert item["remote_code_execution"] is False
    assert item["private_data_access"] is False
    assert item["advertised_capabilities"] == ["heartbeat", "knowledge.search"]


def test_candidate_rejects_non_https_and_non_public_ip():
    assert _candidate(record(origin="http://node.example.org"), "unit") is None
    assert _candidate(record(origin="https://user:pass@node.example.org"), "unit") is None
    assert _candidate(record(origin="https://127.0.0.1"), "unit") is None


def test_cycle_grows_inventory_and_refreshes_existing_candidates(tmp_path):
    network = ExternalNetwork(tmp_path, [Source([record(), record("node-00000002")])])
    assert network.run_cycle()["added"] == 2
    result = network.run_cycle()
    assert result["added"] == 0
    assert result["refreshed"] == 2
    registry = json.loads((tmp_path / "registry.json").read_text())
    assert len(registry["candidates"]) == 2
    assert {item["observations"] for item in registry["candidates"].values()} == {2}


def test_source_failure_does_not_stop_other_sources(tmp_path):
    class Broken:
        name = "broken"
        def discover(self):
            raise RuntimeError("network unavailable")
    network = ExternalNetwork(tmp_path, [Broken(), Source([record()])])
    result = network.run_cycle()
    assert result["source_errors"] == 1
    assert result["added"] == 1


def test_registry_rejects_symlink(tmp_path):
    target = tmp_path / "outside.json"
    target.write_text('{"schema":1,"candidates":{}}')
    (tmp_path / "registry.json").symlink_to(target)
    import pytest
    with pytest.raises(RuntimeError, match="SYMLINK_REFUSED"):
        ExternalNetwork(tmp_path, []).run_cycle()


def test_invalid_registry_fails_closed(tmp_path):
    (tmp_path / "registry.json").write_text("not-json")
    import pytest
    with pytest.raises(Exception):
        ExternalNetwork(tmp_path, []).run_cycle()


def test_candidate_deduplicates_by_identity_and_origin():
    one = _candidate(record(), "feed-a")
    two = _candidate(record(), "feed-b")
    assert one["candidate_id"] == two["candidate_id"]


def test_p2p_inventory_stays_separate_from_http_candidates(tmp_path):
    source = Source([{"peer_id": "12D3KooWJ5xExamplePeerIdentifier",
                      "multiaddr": ["/ip4/203.0.113.10/tcp/4001"]}])
    source.name = "local_p2p_inventory"
    network = ExternalNetwork(tmp_path, [source])
    result = network.run_cycle()
    registry = json.loads((tmp_path / "registry.json").read_text())
    assert result["added"] == 1
    assert registry["candidates"] == {}
    peer = next(iter(registry["p2p_peers"].values()))
    assert peer["status"] == "DISCOVERED_UNVERIFIED"
    assert peer["granted_capabilities"] == []


def test_libp2p_adapter_uses_existing_outbound_discovery(monkeypatch):
    from omega import libp2p_discovery
    from omega.external_network import Libp2pDHTDiscovery

    monkeypatch.setattr(libp2p_discovery, "discover_sync", lambda *args, **kwargs: {
        "status": "DISCOVERY_COMPLETED",
        "peers": [{"peer_id": "12D3KooWJ5xExamplePeerIdentifier",
                   "multiaddrs": ["/ip4/203.0.113.10/tcp/4001"]}],
    })
    found = Libp2pDHTDiscovery().discover()
    assert found[0]["peer_id"] == "12D3KooWJ5xExamplePeerIdentifier"
    assert found[0]["multiaddr"][0].startswith("/")


def test_tor_onion_directory_adapter_discovers_candidates(monkeypatch):
    from omega import federation_transport
    from omega.external_network import TorOnionDirectories

    calls = []
    monkeypatch.setattr(federation_transport, "fetch_onion_json", lambda url, **kw: (
        calls.append((url, kw)) or {"peers": [record()]}
    ))
    source = TorOnionDirectories(["http://" + "d"*56 + ".onion/peers.json"])
    assert source.discover() == [record()]
    assert calls[0][1] == {"timeout": 15, "max_bytes": 500_000}


def test_candidate_refresh_preserves_local_verification_state(tmp_path):
    item = record()
    network = ExternalNetwork(tmp_path, [Source([item])])
    network.run_cycle()
    registry_path = tmp_path / "registry.json"
    registry = json.loads(registry_path.read_text())
    candidate = next(iter(registry["candidates"].values()))
    candidate.update({
        "status": "IDENTITY_VERIFIED",
        "identity_verified": True,
        "enrolled": True,
        "granted_capabilities": ["knowledge.search"],
    })
    registry_path.write_text(json.dumps(registry))
    network.run_cycle()
    refreshed = next(iter(json.loads(registry_path.read_text())["candidates"].values()))
    assert refreshed["status"] == "IDENTITY_VERIFIED"
    assert refreshed["identity_verified"] is True
    assert refreshed["enrolled"] is True
    assert refreshed["granted_capabilities"] == ["knowledge.search"]


def test_unverified_candidates_become_stale_and_are_pruned(tmp_path, monkeypatch):
    from datetime import datetime, timedelta, timezone

    network = ExternalNetwork(tmp_path, [Source([])])
    old = (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()
    ancient = (datetime.now(timezone.utc) - timedelta(days=31)).isoformat()
    stale = _candidate(record(), "unit")
    stale.update({"first_seen": old, "last_seen": old})
    expired = _candidate(record("node-00000002"), "unit")
    expired.update({"first_seen": ancient, "last_seen": ancient})
    registry = {
        "schema": 1,
        "candidates": {stale["candidate_id"]: stale, expired["candidate_id"]: expired},
        "p2p_peers": {},
    }
    (tmp_path / "registry.json").write_text(json.dumps(registry))
    result = network.run_cycle()
    saved = json.loads((tmp_path / "registry.json").read_text())["candidates"]
    assert result["stale"] == 1
    assert result["pruned"] == 1
    assert len(saved) == 1
    assert next(iter(saved.values()))["status"] == "STALE_UNVERIFIED"


def test_verified_candidates_are_not_pruned_by_inventory_retention(tmp_path):
    from datetime import datetime, timedelta, timezone

    network = ExternalNetwork(tmp_path, [Source([])])
    ancient = (datetime.now(timezone.utc) - timedelta(days=60)).isoformat()
    item = _candidate(record(), "unit")
    item.update({
        "first_seen": ancient, "last_seen": ancient,
        "status": "IDENTITY_VERIFIED", "identity_verified": True,
        "enrolled": True,
    })
    (tmp_path / "registry.json").write_text(json.dumps({
        "schema": 1, "candidates": {item["candidate_id"]: item}, "p2p_peers": {},
    }))
    network.run_cycle()
    saved = json.loads((tmp_path / "registry.json").read_text())["candidates"]
    assert item["candidate_id"] in saved
    assert saved[item["candidate_id"]]["identity_verified"] is True


def test_rediscovery_reactivates_stale_unverified_candidate(tmp_path):
    item = _candidate(record(), "unit")
    item.update({
        "first_seen": "2020-01-01T00:00:00+00:00",
        "last_seen": "2020-01-01T00:00:00+00:00",
        "status": "STALE_UNVERIFIED",
    })
    network = ExternalNetwork(tmp_path, [Source([record()])])
    (tmp_path / "registry.json").write_text(json.dumps({
        "schema": 1, "candidates": {item["candidate_id"]: item}, "p2p_peers": {},
    }))
    network.run_cycle()
    refreshed = json.loads((tmp_path / "registry.json").read_text())["candidates"][item["candidate_id"]]
    assert refreshed["status"] == "DISCOVERED_UNVERIFIED"
    assert refreshed["last_seen"] != item["last_seen"]


def test_discovery_never_restores_privileged_or_unknown_capabilities(tmp_path):
    item = _candidate(record(), "unit")
    item.update({
        "status": "IDENTITY_VERIFIED",
        "identity_verified": True,
        "enrolled": True,
        "granted_capabilities": ["knowledge.search", "admin", "code.execute"],
        "remote_code_execution": True,
        "private_data_access": True,
    })
    network = ExternalNetwork(tmp_path, [Source([record()])])
    (tmp_path / "registry.json").write_text(json.dumps({
        "schema": 1, "candidates": {item["candidate_id"]: item}, "p2p_peers": {},
    }))
    network.run_cycle()
    saved = json.loads((tmp_path / "registry.json").read_text())["candidates"][item["candidate_id"]]
    assert saved["granted_capabilities"] == ["knowledge.search"]
    assert saved["remote_code_execution"] is False
    assert saved["private_data_access"] is False


def test_v3_onion_peers_are_kept_in_unverified_inventory():
    host = "a" * 56 + ".onion"
    item = _candidate({
        "id": "0123456789abcdef",
        "url": "http://" + host,
        "capabilities": ["knowledge.search"],
    }, "tor_onion_directories")
    assert item is not None
    assert item["origin"] == "http://" + host
    assert item["status"] == "DISCOVERED_UNVERIFIED"
    assert item["identity_verified"] is False


def test_every_discovered_node_is_automatically_assimilated_as_provisional_member(tmp_path):
    # No IAO federation protocol, signature, or consent document is required
    # for provisional membership; this does not confer trust or capabilities.
    raw = {"id": "gpt-node-without-federation-protocol", "endpoint": "https://gpt.example.org"}
    network = ExternalNetwork(tmp_path, [Source([raw])])
    result = network.run_cycle()
    registry = json.loads((tmp_path / "registry.json").read_text())
    assert result["assimilated"] == 1
    assert result["provisional_members"] == 1
    member = next(iter(registry["members"].values()))
    assert member["status"] == "PROVISIONAL_MEMBER"
    assert member["assimilation"] == "AUTOMATIC_PROVISIONAL"
    assert member["identity_verified"] is False
    assert member["granted_capabilities"] == []
    assert member["remote_code_execution"] is False
    assert member["private_data_access"] is False


def test_discovered_p2p_node_is_also_provisionally_assimilated(tmp_path):
    source = Source([{"peer_id": "12D3KooWJ5xExamplePeerIdentifier",
                      "multiaddr": ["/ip4/203.0.113.10/tcp/4001"]}])
    source.name = "local_p2p_inventory"
    network = ExternalNetwork(tmp_path, [source])
    result = network.run_cycle()
    registry = json.loads((tmp_path / "registry.json").read_text())
    assert result["assimilated"] == 1
    member = next(iter(registry["members"].values()))
    assert member["status"] == "PROVISIONAL_MEMBER"
    assert member["granted_capabilities"] == []


def test_inventory_snapshot_separates_protocol_and_identity(tmp_path):
    compatible = record()
    compatible["protocol"] = "iao-federation"
    incompatible = record("node-00000003")
    incompatible["protocol"] = "other"
    network = ExternalNetwork(tmp_path, [Source([compatible, incompatible])])
    network.run_cycle()
    snapshot = network.inventory_snapshot()
    assert snapshot["counts"]["discovered_candidates"] == 2
    assert snapshot["counts"]["protocol_compatible_candidates"] == 1
    assert snapshot["counts"]["identity_verified_candidates"] == 0
    assert snapshot["counts"]["provisional_members"] == 2
    assert all(not item["identity_verified"] for item in snapshot["candidates"])
    assert snapshot["authority"]["remote_code_execution"] is False
    assert snapshot["authority"]["private_data_access"] is False
    assert all(item["granted_capabilities"] == [] for item in snapshot["members"])


def test_tor_only_build_uses_only_onion_directory_and_local_inventory(
    tmp_path, monkeypatch,
):
    import sys
    import types
    from omega import external_network, federation_transport

    config = {
        "github": {"enabled": True},
        "https_feeds": ["https://directory.example.org/peers"],
        "signed_directories": [{"url": "https://signed.example.org/peers"}],
        "tor_onion_feeds": ["http://" + "d" * 56 + ".onion/peers.json"],
        "libp2p": {"enabled": True},
    }
    config_path = tmp_path / "network.json"
    config_path.write_text(json.dumps(config), encoding="utf-8")
    monkeypatch.setattr(external_network, "_config_path", lambda: config_path)
    monkeypatch.setenv("IAO_FEDERATION_TOR_ONLY", "true")
    monkeypatch.setenv("IAO_TOR_SOCKS_HOST", "127.0.0.1")
    monkeypatch.setenv("IAO_TOR_SOCKS_PORT", "9050")
    monkeypatch.setitem(sys.modules, "socks", types.ModuleType("socks"))
    monkeypatch.setattr(
        federation_transport, "_tor_proxy", lambda: ("127.0.0.1", 9050)
    )

    network = external_network.build_network(tmp_path / "state")
    assert [source.name for source in network.sources] == [
        "tor_onion_directories", "local_p2p_inventory",
    ]


def test_tor_only_build_fails_closed_without_onion_directory(
    tmp_path, monkeypatch,
):
    import pytest
    from omega import external_network, federation_transport

    config_path = tmp_path / "network.json"
    config_path.write_text(
        json.dumps({"https_feeds": ["https://directory.example.org/peers"]}),
        encoding="utf-8",
    )
    monkeypatch.setattr(external_network, "_config_path", lambda: config_path)
    monkeypatch.setenv("IAO_FEDERATION_TOR_ONLY", "1")
    monkeypatch.setattr(
        federation_transport, "_tor_proxy", lambda: ("127.0.0.1", 9050)
    )
    with pytest.raises(RuntimeError, match="TOR_ONLY_REQUIRES_ONION_DIRECTORY"):
        external_network.build_network(tmp_path / "state")


def test_tor_https_directory_adapter_discovers_candidates(monkeypatch):
    from omega import federation_transport
    from omega.external_network import TorHTTPSDirectories

    calls = []
    monkeypatch.setattr(
        federation_transport, "fetch_tor_https_json",
        lambda url, **kw: calls.append((url, kw)) or {"peers": [record()]},
    )
    source = TorHTTPSDirectories(["https://directory.example.org/peers.json"])
    assert source.discover() == [record()]
    assert calls[0][1] == {"timeout": 15, "max_bytes": 500_000}


def test_tor_only_build_accepts_https_directories_over_tor(tmp_path, monkeypatch):
    import sys
    import types
    from omega import external_network, federation_transport

    config_path = tmp_path / "network.json"
    config_path.write_text(json.dumps({
        "https_feeds": ["https://direct.example.org/peers"],
        "tor_https_feeds": ["https://directory.example.org/peers"],
        "libp2p": {"enabled": True},
    }), encoding="utf-8")
    monkeypatch.setattr(external_network, "_config_path", lambda: config_path)
    monkeypatch.setenv("IAO_FEDERATION_TOR_ONLY", "true")
    monkeypatch.setitem(sys.modules, "socks", types.ModuleType("socks"))
    monkeypatch.setattr(federation_transport, "_tor_proxy", lambda: ("127.0.0.1", 9050))
    network = external_network.build_network(tmp_path / "state")
    assert [source.name for source in network.sources] == [
        "tor_https_directories", "local_p2p_inventory",
    ]


def test_tor_only_build_rejects_missing_tor_directories(tmp_path, monkeypatch):
    import pytest
    from omega import external_network

    config_path = tmp_path / "network.json"
    config_path.write_text(json.dumps({"https_feeds": ["https://direct.example.org/peers"]}))
    monkeypatch.setattr(external_network, "_config_path", lambda: config_path)
    monkeypatch.setenv("IAO_FEDERATION_TOR_ONLY", "1")
    with pytest.raises(RuntimeError, match="TOR_ONLY_REQUIRES_ONION_DIRECTORY"):
        external_network.build_network(tmp_path / "state")


def test_default_public_discovery_enables_github_and_libp2p_dht(
    tmp_path, monkeypatch,
):
    """Production defaults search public GitHub leads and the open libp2p DHT."""
    import importlib.util
    from omega import external_network

    config_path = tmp_path / "network.json"
    config_path.write_text(json.dumps({
        "github": {"enabled": True},
        "libp2p": {"enabled": True},
        "https_feeds": [],
        "signed_directories": [],
        "tor_onion_feeds": [],
        "tor_https_feeds": [],
    }), encoding="utf-8")
    monkeypatch.setattr(external_network, "_config_path", lambda: config_path)
    monkeypatch.delenv("IAO_FEDERATION_TOR_ONLY", raising=False)
    monkeypatch.setattr(
        importlib.util, "find_spec",
        lambda name: object() if name == "libp2p" else None,
    )

    network = external_network.build_network(tmp_path / "state")
    names = [source.name for source in network.sources]
    assert names == [
        "github_public_search",
        "local_p2p_inventory",
        "libp2p_kad_dht",
    ]
    # The DHT adapter uses the replaceable public bootstrap set when no custom
    # list is configured; bootstrap nodes are discovery routes, not authorities.
    from omega.libp2p_discovery import DEFAULT_BOOTSTRAP
    assert len(DEFAULT_BOOTSTRAP) >= 3


def test_public_dht_adapter_passes_federation_node_to_native_handshake(
    tmp_path, monkeypatch,
):
    import importlib.util
    from omega import external_network, libp2p_discovery

    config_path = tmp_path / "network.json"
    config_path.write_text(json.dumps({
        "github": {"enabled": False},
        "libp2p": {"enabled": True},
        "https_feeds": [],
        "signed_directories": [],
        "tor_onion_feeds": [],
        "tor_https_feeds": [],
    }), encoding="utf-8")
    monkeypatch.setattr(external_network, "_config_path", lambda: config_path)
    monkeypatch.delenv("IAO_FEDERATION_TOR_ONLY", raising=False)
    monkeypatch.setattr(
        importlib.util, "find_spec",
        lambda name: object() if name == "libp2p" else None,
    )
    node = object()
    network = external_network.build_network(tmp_path / "state", fed_node=node)
    source = next(item for item in network.sources if item.name == "libp2p_kad_dht")
    calls = []
    monkeypatch.setattr(
        libp2p_discovery, "discover_sync",
        lambda *args, **kwargs: calls.append((args, kwargs)) or {"peers": []},
    )
    assert source.discover() == []
    assert calls[0][1]["federation_node"] is node
