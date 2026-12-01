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

def test_chatgpt_family_claim_is_classified_but_not_trusted_without_signed_publication():
    claimed = record()
    claimed["node_family"] = "chatgpt_compatible"
    item = _candidate(claimed, "public_feed")
    assert item is not None
    assert item["node_family"] == "chatgpt_compatible"
    assert item["node_family_verified"] is False
    assert item["identity_verified"] is False
    assert item["enrolled"] is False
    assert item["granted_capabilities"] == []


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



def test_ipfs_adapter_reads_only_local_swarm_api(monkeypatch):
    import io
    import json
    import urllib.request
    from omega.external_network import IPFSSwarmDiscovery

    calls = []
    payload = {"Peers": [{
        "Peer": "12D3KooWJ5xExamplePeerIdentifier",
        "Addr": "/ip4/203.0.113.10/tcp/4001",
    }]}
    class Response(io.BytesIO):
        pass
    def fake_open(request, timeout):
        calls.append((request.full_url, request.get_method(), timeout))
        return Response(json.dumps(payload).encode())
    class Opener:
        def open(self, request, timeout):
            return fake_open(request, timeout)
    monkeypatch.setattr(urllib.request, "build_opener", lambda *handlers: Opener())
    found = IPFSSwarmDiscovery("http://127.0.0.1:5001").discover()
    assert found[0]["peer_id"] == "12D3KooWJ5xExamplePeerIdentifier"
    assert found[0]["multiaddr"] == ["/ip4/203.0.113.10/tcp/4001"]
    assert calls == [("http://127.0.0.1:5001/api/v0/swarm/peers", "POST", 8)]
    assert IPFSSwarmDiscovery("http://8.8.8.8:5001").discover() == []


def test_nostr_authorizations_are_kept_separate_from_node_identity(tmp_path):
    class NostrSource:
        name = "nostr_authorizations"
        def discover(self):
            return [{
                "event_id": "a" * 64,
                "author_pubkey": "b" * 64,
                "authorization_event_verified": True,
            }]
    network = ExternalNetwork(tmp_path, [NostrSource()])
    result = network.run_cycle()
    registry = json.loads((tmp_path / "registry.json").read_text())
    assert result["added"] == 1
    assert registry["candidates"] == {}
    record = registry["protocol_peers"]["a" * 64]
    assert record["status"] == "AUTHORIZATION_EVENT_VERIFIED"
    assert record["identity_verified"] is False
    assert record["enrolled"] is False
    assert record["granted_capabilities"] == []


def test_nostr_authorization_requires_verified_event_and_hex_author(tmp_path):
    class NostrSource:
        name = "nostr_authorizations"
        def discover(self):
            return [
                {"event_id": "c" * 64, "author_pubkey": "z" * 64,
                 "authorization_event_verified": True},
                {"event_id": "d" * 64, "author_pubkey": "e" * 64,
                 "authorization_event_verified": False},
            ]
    network = ExternalNetwork(tmp_path, [NostrSource()])
    result = network.run_cycle()
    assert result["discovered"] == 0
    registry = json.loads((tmp_path / "registry.json").read_text())
    assert registry["protocol_peers"] == {}


def test_network_status_exposes_counts_without_peer_identifiers_or_endpoints(tmp_path):
    from omega.external_network import network_status

    network = ExternalNetwork(tmp_path, [Source([record()])])
    network.run_cycle()
    status = network_status(tmp_path)
    assert status["status"] == "observed"
    assert status["candidate_count"] == 1
    assert status["p2p_peer_count"] == 0
    assert status["external_connectivity_confirmed"] is False
    assert status["cryptographic_trust_confirmed"] is False
    rendered = json.dumps(status)
    assert "node-00000001" not in rendered
    assert "node.example.org" not in rendered


def test_unverified_p2p_transport_does_not_claim_iao_federation_connectivity(tmp_path):
    from omega.external_network import network_status

    (tmp_path / "registry.json").write_text(json.dumps({
        "schema": 1,
        "candidates": {},
        "p2p_peers": {
            "peer": {
                "source": "libp2p_kad_dht",
                "status": "P2P_CONNECTED_UNVERIFIED",
                "identity_verified": False,
                "enrolled": False,
            }
        },
        "protocol_peers": {},
    }))
    status = network_status(tmp_path)
    assert status["p2p_connected_unverified_count"] == 1
    assert status["p2p_transport_connectivity_confirmed"] is True
    assert status["external_connectivity_confirmed"] is False
    assert status["cryptographic_trust_confirmed"] is False


def test_network_status_reports_onion_identity_without_claiming_peer_trust(tmp_path):
    import time
    from omega.external_network import network_status

    (tmp_path / "registry.json").write_text(json.dumps({
        "schema": 1,
        "candidates": {
            "candidate": {
                "source": "tor_onion_directories",
                "identity_verified": True,
                "status": "IDENTITY_VERIFIED_UNENROLLED",
                "enrolled": False,
                "verified_at": time.time(),
                "identity_publication": {"lease_expires_at": time.time() + 3600},
            }
        },
        "p2p_peers": {},
        "protocol_peers": {},
    }))
    status = network_status(tmp_path)
    assert status["verified_onion_peer_count"] == 1
    assert status["external_connectivity_confirmed"] is True
    assert status["cryptographic_trust_confirmed"] is False


def test_network_status_expires_old_onion_challenge(tmp_path):
    import time
    from omega.external_network import network_status, ONION_VERIFICATION_TTL_SECONDS

    (tmp_path / "registry.json").write_text(json.dumps({
        "schema": 1,
        "candidates": {
            "candidate": {
                "source": "tor_onion_directories",
                "identity_verified": True,
                "status": "IDENTITY_VERIFIED_UNENROLLED",
                "enrolled": False,
                "verified_at": time.time() - ONION_VERIFICATION_TTL_SECONDS - 1,
                "identity_publication": {"lease_expires_at": time.time() + 3600},
            }
        },
        "p2p_peers": {},
        "protocol_peers": {},
    }))
    status = network_status(tmp_path)
    assert status["verified_onion_peer_count"] == 0
    assert status["external_connectivity_confirmed"] is False


def test_network_status_fails_closed_on_registry_symlink(tmp_path):
    from omega.external_network import network_status

    target = tmp_path / "other.json"
    target.write_text('{"schema":1,"candidates":{}}')
    (tmp_path / "registry.json").symlink_to(target)
    status = network_status(tmp_path)
    assert status["status"] == "restricted"
    assert status["reason"] == "REGISTRY_SYMLINK_REFUSED"



def test_network_status_reports_live_worker_without_claiming_connectivity(tmp_path, monkeypatch):
    from omega import external_network

    class AliveWorker:
        def is_alive(self):
            return True

    monkeypatch.setattr(external_network, "_THREAD", AliveWorker())
    status = external_network.network_status(tmp_path)
    assert status["worker_running"] is True
    assert status["status"] == "unknown"
    assert status["external_connectivity_confirmed"] is False
    assert status["cryptographic_trust_confirmed"] is False


def test_network_status_reports_stopped_worker_even_with_old_inventory(tmp_path, monkeypatch):
    from omega import external_network

    class StoppedWorker:
        def is_alive(self):
            return False

    monkeypatch.setattr(external_network, "_THREAD", StoppedWorker())
    network = external_network.ExternalNetwork(tmp_path, [Source([record()])])
    network.run_cycle()
    status = external_network.network_status(tmp_path)
    assert status["worker_running"] is False
    assert status["candidate_count"] == 1
    assert status["status"] == "observed"
    assert status["external_connectivity_confirmed"] is False



def test_external_network_worker_stops_and_restarts_cleanly(tmp_path, monkeypatch):
    from omega import external_network

    monkeypatch.setenv("IAO_EXTERNAL_NETWORK_INTERVAL", "300")
    monkeypatch.setattr(
        external_network, "build_network",
        lambda state_dir=None: ExternalNetwork(tmp_path, [Source([])]),
    )
    external_network._THREAD = None
    external_network._STOP_EVENT = None

    assert external_network.start_external_network(tmp_path) is True
    assert external_network.stop_external_network(timeout=2) is True
    assert external_network._THREAD is None
    assert external_network._STOP_EVENT is None

    assert external_network.start_external_network(tmp_path) is True
    assert external_network.stop_external_network(timeout=2) is True
    assert external_network._THREAD is None


def test_external_network_stop_timeout_is_bounded(tmp_path, monkeypatch):
    from omega import external_network

    class SlowWorker:
        def __init__(self):
            self.join_timeout = None
        def is_alive(self):
            return True
        def join(self, timeout):
            self.join_timeout = timeout

    worker = SlowWorker()
    event = __import__("threading").Event()
    monkeypatch.setattr(external_network, "_THREAD", worker)
    monkeypatch.setattr(external_network, "_STOP_EVENT", event)

    assert external_network.stop_external_network(timeout=999) is False
    assert event.is_set()
    assert worker.join_timeout == 30.0



def test_tor_onion_directory_accepts_single_signed_node_publication(monkeypatch):
    import base64
    import hashlib
    import time
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    from omega.audit import canonical_json
    from omega.federation import node_id_of
    from omega import federation_transport
    from omega.external_network import TorOnionDirectories

    onion_key = bytes(range(32))
    version = b"\\x03"
    checksum = hashlib.sha3_256(
        b".onion checksum" + onion_key + version
    ).digest()[:2]
    host = base64.b32encode(onion_key + checksum + version).decode().lower() + ".onion"
    remote_key = Ed25519PrivateKey.generate()
    public_key = remote_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    now = time.time()
    body = {
        "protocol": "iao-federation-publication",
        "version": 1,
        "node_id": node_id_of(public_key),
        "public_key": public_key.hex(),
        "endpoint": "http://" + host + "/fed/v1/message",
        "capabilities": ["knowledge.search"],
        "consent": True,
        "lease_expires_at": now + 3600,
        "issued_at": now,
    }
    publication = {
        **body,
        "sig": base64.b64encode(remote_key.sign(canonical_json(body))).decode(),
    }
    monkeypatch.setattr(
        federation_transport, "fetch_onion_json",
        lambda url, **kwargs: publication,
    )
    found = TorOnionDirectories([
        "http://" + host + "/.well-known/iao-federation.json"
    ]).discover()
    assert found == [publication]
    candidate = _candidate(found[0], "tor_onion_directories")
    assert candidate is not None
    assert candidate["origin"] == "http://" + host
    assert candidate["identity_publication"] == publication
    assert candidate["status"] == "DISCOVERED_UNVERIFIED"
    assert candidate["identity_verified"] is False
    assert candidate["granted_capabilities"] == []


def test_tor_onion_directory_rejects_unsigned_or_expired_publication(monkeypatch):
    import base64
    import hashlib
    import time
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    from omega.audit import canonical_json
    from omega.federation import node_id_of

    onion_key = bytes(range(32))
    version = b"\\x03"
    checksum = hashlib.sha3_256(
        b".onion checksum" + onion_key + version
    ).digest()[:2]
    host = base64.b32encode(onion_key + checksum + version).decode().lower() + ".onion"
    key = Ed25519PrivateKey.generate()
    public_key = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    now = time.time()
    body = {
        "protocol": "iao-federation-publication", "version": 1,
        "node_id": node_id_of(public_key), "public_key": public_key.hex(),
        "endpoint": "http://" + host + "/fed/v1/message",
        "capabilities": ["knowledge.search"], "consent": True,
        "lease_expires_at": now - 1, "issued_at": now - 3600,
    }
    publication = {
        **body, "sig": base64.b64encode(key.sign(canonical_json(body))).decode()
    }
    assert _candidate(publication, "tor_onion_directories") is None
    tampered = {**publication, "consent": False}
    assert _candidate(tampered, "tor_onion_directories") is None


def test_connected_unverified_p2p_peers_are_retried_each_cycle(tmp_path, monkeypatch):
    from omega import external_network

    peer_id = "12D3KooWJ5xExamplePeerIdentifier"
    (tmp_path / "registry.json").write_text(json.dumps({
        "schema": 1, "candidates": {},
        "p2p_peers": {
            peer_id: {
                "peer_id": peer_id,
                "multiaddrs": ["/ip4/8.8.8.8/tcp/4001/p2p/" + peer_id],
                "source": "libp2p_kad_dht",
                "status": "P2P_CONNECTED_UNVERIFIED",
                "identity_verified": False, "enrolled": False,
                "granted_capabilities": [],
            }
        },
        "protocol_peers": {},
    }))
    calls = []
    monkeypatch.setattr(
        external_network, "_safe_p2p_multiaddr",
        lambda address, expected: address if expected == peer_id else None,
    )
    monkeypatch.setattr(
        external_network, "_connect_ipfs_peer",
        lambda api, peer, address: calls.append((api, peer, address)) or True,
    )
    network = external_network.ExternalNetwork(
        tmp_path, [], ipfs_api="http://127.0.0.1:5001",
    )

    result = network.run_cycle()

    assert result["p2p_connect_attempted"] == 1
    assert result["p2p_connected"] == 1
    assert calls == [(
        "http://127.0.0.1:5001", peer_id,
        "/ip4/8.8.8.8/tcp/4001/p2p/" + peer_id,
    )]
    saved = json.loads((tmp_path / "registry.json").read_text())
    assert saved["p2p_peers"][peer_id]["status"] == "P2P_CONNECTED_UNVERIFIED"
    assert saved["p2p_peers"][peer_id]["identity_verified"] is False
    assert saved["p2p_peers"][peer_id]["granted_capabilities"] == []


def test_all_p2p_inventory_sources_enter_automatic_assimilation(tmp_path, monkeypatch):
    from omega import external_network

    peer_id = "12D3KooWJ5xExamplePeerIdentifier"
    address = "/ip4/8.8.8.8/tcp/4001/p2p/" + peer_id
    sources = ("libp2p_kad_dht", "ipfs_swarm", "local_p2p_inventory")
    (tmp_path / "registry.json").write_text(json.dumps({
        "schema": 1, "candidates": {},
        "p2p_peers": {
            source: {
                "peer_id": peer_id + str(index),
                "multiaddrs": [address.replace(peer_id, peer_id + str(index))],
                "source": source,
                "status": "DISCOVERED_UNVERIFIED",
                "identity_verified": False, "enrolled": False,
                "granted_capabilities": [],
            }
            for index, source in enumerate(sources)
        },
        "protocol_peers": {},
    }))
    calls = []
    monkeypatch.setattr(
        external_network, "_safe_p2p_multiaddr",
        lambda value, expected: value if value.endswith("/p2p/" + expected) else None,
    )
    monkeypatch.setattr(
        external_network, "_connect_ipfs_peer",
        lambda api, peer, value: calls.append(peer) or True,
    )
    network = external_network.ExternalNetwork(
        tmp_path, [], ipfs_api="http://127.0.0.1:5001",
    )

    result = network.run_cycle()

    assert result["p2p_connect_attempted"] == 3
    assert result["p2p_connected"] == 3
    assert len(calls) == 3
    saved = json.loads((tmp_path / "registry.json").read_text())
    for peer in saved["p2p_peers"].values():
        assert peer["status"] == "P2P_CONNECTED_UNVERIFIED"
        assert peer["identity_verified"] is False
        assert peer["enrolled"] is False
        assert peer["granted_capabilities"] == []

def test_p2p_dial_scheduler_round_robins_beyond_first_twenty_peers(tmp_path, monkeypatch):
    from omega import external_network

    peers = {}
    for index in range(25):
        peer_id = f"12D3KooWJ5xExamplePeer{index:02d}"
        peers[peer_id] = {
            "peer_id": peer_id,
            "multiaddrs": [f"/ip4/8.8.8.8/tcp/4001/p2p/{peer_id}"],
            "source": "libp2p_kad_dht",
            "status": "DISCOVERED_UNVERIFIED",
            "identity_verified": False,
            "enrolled": False,
            "granted_capabilities": [],
        }
    (tmp_path / "registry.json").write_text(json.dumps({
        "schema": 1, "candidates": {}, "p2p_peers": peers,
        "protocol_peers": {},
    }))
    calls = []
    monkeypatch.setattr(
        external_network, "_safe_p2p_multiaddr",
        lambda address, expected: address if address.endswith("/p2p/" + expected) else None,
    )
    monkeypatch.setattr(
        external_network, "_connect_ipfs_peer",
        lambda api, peer, address: calls.append(peer) or True,
    )
    network = external_network.ExternalNetwork(
        tmp_path, [], ipfs_api="http://127.0.0.1:5001",
    )

    first = network.run_cycle()
    first_batch = set(calls)
    assert first["p2p_connect_attempted"] == 20
    assert len(first_batch) == 20

    calls.clear()
    second = network.run_cycle()
    second_batch = set(calls)
    assert second["p2p_connect_attempted"] == 20
    assert len(second_batch) == 20
    assert len(first_batch | second_batch) == 25


def test_safe_p2p_multiaddr_accepts_only_canonical_public_tcp_and_quic():
    from omega.external_network import _safe_p2p_multiaddr

    peer_id = "12D3KooWJ5xExamplePeerIdentifier"
    tcp = f"/ip4/8.8.8.8/tcp/4001/p2p/{peer_id}"
    quic = f"/ip6/2001:4860:4860::8888/udp/4001/quic-v1/p2p/{peer_id}"
    assert _safe_p2p_multiaddr(tcp, peer_id) == tcp
    assert _safe_p2p_multiaddr(quic, peer_id) == quic


def test_safe_p2p_multiaddr_rejects_dns_private_malformed_and_wrong_peer():
    from omega.external_network import _safe_p2p_multiaddr

    peer_id = "12D3KooWJ5xExamplePeerIdentifier"
    invalid = (
        f"/dns4/example.org/tcp/4001/p2p/{peer_id}",
        f"/ip4/127.0.0.1/tcp/4001/p2p/{peer_id}",
        f"/ip4/8.8.8.8/udp/4001/p2p/{peer_id}",
        f"/ip4/8.8.8.8/tcp/4001/quic-v1/p2p/{peer_id}",
        f"/ip4/8.8.8.8/tcp/4001/p2p/{peer_id}/p2p/other",
        f"/ip4/8.8.8.8/tcp/70000/p2p/{peer_id}",
        f"/ip4/8.8.8.8/tcp/4001/p2p/not-the-expected-peer",
    )
    assert all(_safe_p2p_multiaddr(value, peer_id) is None for value in invalid)
