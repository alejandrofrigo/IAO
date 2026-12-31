from __future__ import annotations

import json

from omega.libp2p_discovery import load_persisted_peers


def test_persisted_peer_addresses_load_for_restart_recovery(tmp_path):
    peer_id = "Qm" + "a" * 44
    document = {
        "schema": 1,
        "peers": {
            peer_id: {
                "peer_id": peer_id,
                "multiaddrs": [f"/ip4/8.8.8.8/tcp/4001/p2p/{peer_id}"],
                "status": "DISCOVERED_UNVERIFIED",
            }
        },
    }
    (tmp_path / "peers.json").write_text(json.dumps(document))
    assert load_persisted_peers(state_dir=tmp_path) == [
        {"peer_id": peer_id, "multiaddrs": [f"/ip4/8.8.8.8/tcp/4001/p2p/{peer_id}"]}
    ]


def test_persisted_peer_loader_rejects_malformed_registry(tmp_path):
    (tmp_path / "peers.json").write_text('{"schema":99,"peers":{}}')
    assert load_persisted_peers(state_dir=tmp_path) == []


def test_persisted_peer_loader_fails_closed_on_symlink(tmp_path):
    outside = tmp_path / "outside.json"
    outside.write_text('{"schema":1,"peers":{}}')
    (tmp_path / "peers.json").symlink_to(outside)
    assert load_persisted_peers(state_dir=tmp_path) == []



def test_independent_peer_registry_only_restores_verified_consented_peers(tmp_path):
    from omega.persistent_independent_peers import PersistentIndependentPeerRegistry

    peer_id = "Qm" + "b" * 44
    address = f"/ip4/8.8.4.4/tcp/4001/p2p/{peer_id}"
    registry = PersistentIndependentPeerRegistry(tmp_path / "independent-peers.json")
    registry.remember_verified(
        peer_id=peer_id,
        multiaddrs=[address],
        application_node_id="node-independent-b",
        application_public_key="ab" * 32,
        capabilities=["federation.message"],
        lease_expires_at=2000,
        now=1000,
    )
    restored = registry.load_verified(now=1001)
    assert len(restored) == 1
    assert restored[0]["peer_id"] == peer_id
    assert restored[0]["application_node_id"] == "node-independent-b"
    assert registry.status(now=1001)["active_verified"] == 1
    assert registry.load_verified(now=2001) == []


def test_independent_peer_registry_rejects_unbound_addresses_without_reserved_peer_ids(tmp_path):
    import pytest
    from omega.libp2p_discovery import DEFAULT_BOOTSTRAP, is_default_bootstrap_peer
    from omega.persistent_independent_peers import PersistentIndependentPeerRegistry

    assert DEFAULT_BOOTSTRAP == ()
    peer_id = "Qm" + "a" * 44
    assert not is_default_bootstrap_peer(peer_id)
    registry = PersistentIndependentPeerRegistry(tmp_path / "independent-peers.json")
    with pytest.raises(ValueError, match="INDEPENDENT_PEER_RECORD_INVALID"):
        registry.remember_verified(
            peer_id=peer_id,
            multiaddrs=["/ip4/192.0.2.10/tcp/4001/p2p/" + "Qm" + "b" * 44],
            application_node_id="unbound",
            application_public_key="cd" * 32,
            capabilities=[],
            lease_expires_at=2000,
            now=1000,
        )
    with pytest.raises(ValueError, match="INDEPENDENT_PEER_RECORD_INVALID"):
        registry.remember_verified(
            peer_id="Qm" + "c" * 44,
            multiaddrs=["/ip4/8.8.4.4/tcp/4001/p2p/Qm" + "d" * 44],
            application_node_id="node",
            application_public_key="ef" * 32,
            capabilities=[],
            lease_expires_at=2000,
            now=1000,
        )


def test_independent_peer_registry_fails_closed_on_symlink(tmp_path):
    import pytest
    from omega.persistent_independent_peers import PersistentIndependentPeerRegistry

    outside = tmp_path / "outside.json"
    outside.write_text('{"schema":1,"peers":{}}')
    link = tmp_path / "independent-peers.json"
    link.symlink_to(outside)
    registry = PersistentIndependentPeerRegistry(link)
    with pytest.raises(RuntimeError, match="SYMLINK_REFUSED"):
        registry.load_verified()
