from __future__ import annotations

import json

from omega.libp2p_bootstrap import bootstrap_addresses, cached_peer_multiaddrs


def test_bootstrap_addresses_accept_multiple_replaceable_seeds():
    values = bootstrap_addresses(
        "/ip4/8.8.8.8/tcp/4001/p2p/PeerA;"
        "/ip4/1.1.1.1/tcp/4001/p2p/PeerB"
    )
    assert values == [
        "/ip4/8.8.8.8/tcp/4001/p2p/PeerA",
        "/ip4/1.1.1.1/tcp/4001/p2p/PeerB",
    ]


def test_bootstrap_addresses_reject_invalid_entries_and_deduplicate():
    values = bootstrap_addresses(
        "https://central.example;"
        "/ip4/8.8.8.8/tcp/4001/p2p/PeerA;"
        "/ip4/8.8.8.8/tcp/4001/p2p/PeerA"
    )
    assert values == ["/ip4/8.8.8.8/tcp/4001/p2p/PeerA"]


def test_cached_peer_inventory_reconnects_only_public_validated_addresses(tmp_path):
    peer_id = "12D3KooWExamplePeerIdentity"
    registry = tmp_path / "peers.json"
    registry.write_text(json.dumps({
        "schema": 1,
        "peers": {
            peer_id: {
                "peer_id": peer_id,
                "multiaddrs": [
                    "/ip4/8.8.8.8/tcp/4001",
                    "/ip4/127.0.0.1/tcp/4001",
                    "/dns4/private.example/tcp/4001",
                ],
            }
        },
    }), encoding="utf-8")
    assert cached_peer_multiaddrs(registry) == [
        (peer_id, f"/ip4/8.8.8.8/tcp/4001/p2p/{peer_id}")
    ]


def test_cached_peer_inventory_fails_closed_for_invalid_registry(tmp_path):
    registry = tmp_path / "peers.json"
    registry.write_text("{broken", encoding="utf-8")
    assert cached_peer_multiaddrs(registry) == []


def test_cached_peer_inventory_rejects_symlink(tmp_path):
    target = tmp_path / "real.json"
    target.write_text('{"schema":1,"peers":{}}', encoding="utf-8")
    link = tmp_path / "peers.json"
    link.symlink_to(target)
    assert cached_peer_multiaddrs(link) == []
