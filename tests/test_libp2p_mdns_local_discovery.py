from omega.libp2p_discovery import is_local_mdns_multiaddr


def test_mdns_accepts_only_private_or_link_local_peer_addresses():
    assert is_local_mdns_multiaddr("/ip4/192.168.1.24/tcp/4001")
    assert is_local_mdns_multiaddr("/ip4/10.20.30.40/tcp/4001")
    assert is_local_mdns_multiaddr("/ip6/fd12:3456:789a::2/tcp/4001")
    assert is_local_mdns_multiaddr("/ip6/fe80::1234/tcp/4001")


def test_mdns_rejects_public_loopback_unspecified_and_non_ip_addresses():
    assert not is_local_mdns_multiaddr("/ip4/8.8.8.8/tcp/4001")
    assert not is_local_mdns_multiaddr("/ip4/127.0.0.1/tcp/4001")
    assert not is_local_mdns_multiaddr("/ip4/0.0.0.0/tcp/4001")
    assert not is_local_mdns_multiaddr("/ip6/::1/tcp/4001")
    assert not is_local_mdns_multiaddr("/dns4/peer.local/tcp/4001")
    assert not is_local_mdns_multiaddr("https://peer.example")
