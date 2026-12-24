from __future__ import annotations

from types import SimpleNamespace

import pytest

trio = pytest.importorskip("trio")

from omega.libp2p_discovery import connect_discovered_peers


class Peerstore:
    def __init__(self):
        self.addresses = []

    def add_addrs(self, peer_id, addresses, ttl):
        self.addresses.append((str(peer_id), list(addresses), ttl))


class Host:
    def __init__(self):
        self.peerstore = Peerstore()
        self.connected = []

    def get_peerstore(self):
        return self.peerstore

    async def connect(self, info):
        self.connected.append(str(info.peer_id))


def _connect(host, peers, *, limit, cursor=0, local_peer_id=None):
    return trio.run(
        lambda: connect_discovered_peers(
            host,
            peers,
            info_from_p2p_addr=lambda address: SimpleNamespace(
                peer_id=address, addrs=[address],
            ),
            multiaddr_factory=lambda address: address,
            address_validator=lambda address, expected_peer_id: True,
            limit=limit,
            cursor=cursor,
            local_peer_id=local_peer_id,
        )
    )


def test_connection_cycle_rotates_a_bounded_batch_of_public_peers():
    host = Host()
    peers = [
        {"peer_id": peer, "multiaddrs": [peer]}
        for peer in ("peer-a", "peer-b", "peer-c")
    ]

    result = _connect(host, peers, limit=2, cursor=1)

    assert result == {
        "attempted": 2,
        "connected": 2,
        "failed": 0,
        "peer_ids": ["peer-b", "peer-c"],
        "next_cursor": 0,
    }
    assert host.connected == ["peer-b", "peer-c"]


def test_connection_cycle_rejects_address_peer_id_mismatch_and_tries_next_address():
    host = Host()
    peers = [{"peer_id": "peer-a", "multiaddrs": ["peer-spoof", "peer-a"]}]

    result = _connect(host, peers, limit=1)

    assert result["attempted"] == 2
    assert result["connected"] == 1
    assert result["failed"] == 1
    assert result["peer_ids"] == ["peer-a"]
    assert host.connected == ["peer-a"]


def test_connection_cycle_skips_local_peer_and_respects_candidate_limit():
    host = Host()
    peers = [
        {"peer_id": "self", "multiaddrs": ["self"]},
        {"peer_id": "peer-a", "multiaddrs": ["peer-a"]},
        {"peer_id": "peer-b", "multiaddrs": ["peer-b"]},
    ]

    result = _connect(host, peers, limit=2, local_peer_id="self")

    assert result["attempted"] == 1
    assert result["connected"] == 1
    assert result["peer_ids"] == ["peer-a"]


def test_federation_application_peer_batches_rotate_without_starvation():
    from tools.iao_libp2p_federation_node import _rotating_handshake_batch

    peers = [(f"peer-{index}", index) for index in range(7)]
    first, cursor = _rotating_handshake_batch(peers, 0, limit=3)
    second, cursor = _rotating_handshake_batch(peers, cursor, limit=3)
    third, cursor = _rotating_handshake_batch(peers, cursor, limit=3)

    assert [peer for peer, _ in first] == ["peer-0", "peer-1", "peer-2"]
    assert [peer for peer, _ in second] == ["peer-3", "peer-4", "peer-5"]
    assert [peer for peer, _ in third] == ["peer-6", "peer-0", "peer-1"]
    assert len({peer for peer, _ in first + second + third}) == 7


def test_federation_application_peer_rotation_handles_empty_and_oversized_batches():
    from tools.iao_libp2p_federation_node import _rotating_handshake_batch

    assert _rotating_handshake_batch([], 9, limit=2) == ([], 0)
    peers = [("peer-a", 1), ("peer-b", 2)]
    batch, cursor = _rotating_handshake_batch(peers, 1, limit=10)
    assert batch == [("peer-b", 2), ("peer-a", 1)]
    assert cursor == 1
