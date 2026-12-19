from omega.libp2p_discovery import tcp_candidate_addresses


def test_tcp_candidate_addresses_selects_only_bounded_direct_tcp_multiaddrs():
    values = [
        "/ip4/1.2.3.4/udp/4001/quic-v1/p2p/peer-quic",
        "/ip4/1.2.3.4/tcp/4001/p2p/peer-tcp",
        "/ip4/1.2.3.5/tcp/4001/p2p/peer-tcp-2",
        "/ip4/1.2.3.6/tcp/4001/p2p/peer-tcp-3",
        "/ip4/1.2.3.7/tcp/4001/p2p/peer-tcp-4",
        "/ip4/1.2.3.8/tcp/4001/p2p/peer-tcp-5",
        "not-a-multiaddr",
    ]
    assert tcp_candidate_addresses(values) == values[1:5]


def test_tcp_candidate_addresses_rejects_untrusted_shapes_and_duplicates():
    assert tcp_candidate_addresses(None) == []
    assert tcp_candidate_addresses("not-a-list") == []
    assert tcp_candidate_addresses([
        "/ip4/1.2.3.4/tcp/4001/p2p/peer",
        "/ip4/1.2.3.4/tcp/4001/p2p/peer",
        "/ip4/1.2.3.4/tcp/4001",
    ]) == ["/ip4/1.2.3.4/tcp/4001/p2p/peer"]
