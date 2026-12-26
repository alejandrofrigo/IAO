from types import SimpleNamespace

from omega.federation_provider_discovery import (
    federation_provider_key,
    federation_provider_lookup_key,
    records_from_providers,
)


class PeerId:
    def __init__(self, value):
        self.value = value

    def pretty(self):
        return self.value


def test_federation_provider_key_is_a_deterministic_sha256_multihash():
    first = federation_provider_key()
    assert first == federation_provider_key()
    assert len(first) == 34
    assert first[:2] == b"\x12\x20"
    assert federation_provider_lookup_key() == first.hex()


def test_kad_provider_results_become_unverified_candidates_only():
    peer = SimpleNamespace(
        peer_id=PeerId("12D3KooWIAOGPTProviderPeerIdentity"),
        addrs=["/ip4/8.8.8.8/tcp/4001"],
    )
    records = records_from_providers(
        [peer],
        peer_record_factory=lambda peer_id, addrs: {
            "peer_id": peer_id.pretty(),
            "multiaddrs": list(addrs),
            "source": "raw",
        },
    )
    assert len(records) == 1
    assert records[0]["source"] == "iaogpt_kademlia_provider_record"
    assert records[0]["status"] == "DISCOVERED_UNVERIFIED"
    assert records[0]["granted_capabilities"] == []
    assert "REQUIRES_SIGNED_IAOGPT_HANDSHAKE" in records[0]["discovery_proof"]


def test_provider_candidates_are_deduplicated_and_bounded():
    peers = [
        SimpleNamespace(peer_id=PeerId("12D3KooWIAOGPTProviderPeerIdentity"), addrs=["/ip4/8.8.8.8/tcp/4001"]),
        SimpleNamespace(peer_id=PeerId("12D3KooWIAOGPTProviderPeerIdentity"), addrs=["/ip4/1.1.1.1/tcp/4001"]),
        SimpleNamespace(peer_id=PeerId("12D3KooWIAOGPTOtherProviderPeerIdentity"), addrs=[]),
    ]
    records = records_from_providers(
        peers,
        peer_record_factory=lambda peer_id, addrs: (
            {"peer_id": peer_id.pretty(), "multiaddrs": list(addrs)} if addrs else None
        ),
        limit=3,
    )
    assert len(records) == 1
    assert records[0]["peer_id"] == "12D3KooWIAOGPTProviderPeerIdentity"
