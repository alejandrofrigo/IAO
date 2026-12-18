from omega.libp2p_federation import is_public_dialable_multiaddr


PEER = "12D3KooWTestPeerIdentity"


def test_accepts_dns_and_quic_peer_addresses():
    assert is_public_dialable_multiaddr(
        f"/dns4/bootstrap.example/tcp/4001/p2p/{PEER}",
        expected_peer_id=PEER,
    )
    assert is_public_dialable_multiaddr(
        f"/ip4/203.0.113.10/udp/4001/quic-v1/p2p/{PEER}",
        expected_peer_id=PEER,
    )


def test_accepts_onion_and_webrtc_direct_candidates():
    assert is_public_dialable_multiaddr(
        f"/onion3/{'a' * 56}:443/p2p/{PEER}",
        expected_peer_id=PEER,
    )
    assert is_public_dialable_multiaddr(
        f"/ip4/192.0.2.10/udp/4001/webrtc-direct/p2p/{PEER}",
        expected_peer_id=PEER,
    )


def test_requires_expected_peer_binding_and_rejects_malformed_values():
    assert not is_public_dialable_multiaddr(
        f"/dns4/bootstrap.example/tcp/4001/p2p/{PEER}",
        expected_peer_id="different-peer",
    )
    assert not is_public_dialable_multiaddr("https://bootstrap.example")
    assert not is_public_dialable_multiaddr(f"/dns4/example.com/tcp/4001/p2p/{PEER} ")
