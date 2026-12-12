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
