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


def test_tcp_candidate_addresses_binds_peerstore_tcp_address_to_routing_peer_id():
    peer_id = "QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN"
    address = "/ip4/203.0.113.7/tcp/4001"
    assert tcp_candidate_addresses([address], peer_id=peer_id) == [
        address + "/p2p/" + peer_id
    ]


def test_tcp_candidate_addresses_rejects_a_conflicting_embedded_peer_id():
    peer_id = "QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN"
    assert tcp_candidate_addresses([
        "/ip4/203.0.113.7/tcp/4001/p2p/QmWrongPeerId"
    ], peer_id=peer_id) == []


def test_transport_classifier_distinguishes_advertised_transport_families():
    from omega.libp2p_discovery import classify_multiaddr_transport

    assert classify_multiaddr_transport(
        "/ip4/1.2.3.4/udp/4001/quic-v1/p2p/peer"
    ) == "quic"
    assert classify_multiaddr_transport(
        "/dns4/node.example/tcp/4001/ws/p2p/peer"
    ) == "websocket"
    assert classify_multiaddr_transport(
        "/onion3/" + "a" * 56 + ":443/p2p/peer"
    ) == "tor_onion"
    assert classify_multiaddr_transport(
        "/ip4/1.2.3.4/tcp/4001/p2p/peer"
    ) == "tcp"
    assert classify_multiaddr_transport(
        "/ip4/1.2.3.4/p2p-circuit/p2p/peer"
    ) == "circuit_relay"


def test_transport_summary_counts_unique_addresses_without_claiming_reachability():
    from omega.libp2p_discovery import summarize_transport_addresses

    peers = [
        {"multiaddrs": [
            "/ip4/1.2.3.4/tcp/4001/p2p/peer-a",
            "/ip4/1.2.3.4/udp/4001/quic-v1/p2p/peer-a",
        ]},
        {"multiaddrs": [
            "/ip4/1.2.3.4/tcp/4001/p2p/peer-a",
            "/onion3/" + "a" * 56 + ":443/p2p/peer-b",
        ]},
    ]
    assert summarize_transport_addresses(peers) == {
        "quic": 1,
        "tcp": 1,
        "tor_onion": 1,
    }



def test_dnsaddr_bootstrap_routes_expand_to_expected_tcp_peer_ids():
    from omega.libp2p_discovery import resolve_dnsaddr_bootstrap_addresses

    peer_id = "QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN"

    def fake_resolver(host, record_type, lifetime):
        assert host == "_dnsaddr.sg1.bootstrap.libp2p.io"
        assert record_type == "TXT"
        return [
            f'"dnsaddr=/ip4/104.131.131.82/tcp/4001/p2p/{peer_id}"',
            '"dnsaddr=/ip4/1.2.3.4/udp/4001/quic-v1/p2p/{peer_id}"',
        ]

    result = resolve_dnsaddr_bootstrap_addresses(
        [f"/dnsaddr/sg1.bootstrap.libp2p.io/p2p/{peer_id}"],
        resolver=fake_resolver,
    )
    assert result == [f"/ip4/104.131.131.82/tcp/4001/p2p/{peer_id}"]


def test_dnsaddr_bootstrap_rejects_wrong_peer_id_and_unresolved_records():
    from omega.libp2p_discovery import resolve_dnsaddr_bootstrap_addresses

    expected = "QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN"

    def wrong_peer_resolver(host, record_type, lifetime):
        return ['"dnsaddr=/ip4/1.2.3.4/tcp/4001/p2p/QmWrongPeerId"']

    assert resolve_dnsaddr_bootstrap_addresses(
        [f"/dnsaddr/sg1.bootstrap.libp2p.io/p2p/{expected}"],
        resolver=wrong_peer_resolver,
    ) == []
    assert resolve_dnsaddr_bootstrap_addresses(
        [f"/dnsaddr/sg1.bootstrap.libp2p.io/p2p/{expected}"],
        resolver=lambda *args, **kwargs: (_ for _ in ()).throw(OSError("DNS unavailable")),
    ) == []


def test_resolve_tcp_dns_multiaddr_converts_dns4_to_ip_literal():
    from omega.libp2p_discovery import resolve_tcp_dns_multiaddr

    peer = "QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN"
    address = f"/dns4/bootstrap.example/tcp/4001/p2p/{peer}"

    def fake_getaddrinfo(host, port, family, socktype):
        assert (host, port, family, socktype) == ("bootstrap.example", 4001, 2, 1)
        return [(2, 1, 6, "", ("203.0.113.7", 4001))]

    assert resolve_tcp_dns_multiaddr(address, resolver=fake_getaddrinfo) == [
        f"/ip4/203.0.113.7/tcp/4001/p2p/{peer}"
    ]


def test_resolve_tcp_dns_multiaddr_rejects_wss_without_registered_transport():
    from omega.libp2p_discovery import resolve_tcp_dns_multiaddr

    assert resolve_tcp_dns_multiaddr(
        "/dns4/bootstrap.example/tcp/443/wss/p2p/peer",
        resolver=lambda *args: (_ for _ in ()).throw(AssertionError("must not resolve")),
    ) == []



def test_dial_failure_classification_is_stable_and_does_not_expose_error_text():
    from omega.libp2p_dial_diagnostics import classify_dial_failure

    cases = [
        (TimeoutError("dial timed out"), "timeout"),
        (OSError("[Errno 111] Connection refused"), "connection_refused"),
        (OSError("[Errno -2] Name or service not known"), "dns_resolution"),
        (RuntimeError("multistream protocol negotiation failed"), "protocol_negotiation"),
        (ValueError("MULTIADDR_PEER_ID_MISMATCH"), "peer_id_mismatch"),
        (RuntimeError("opaque internal failure at secret.example"), "other_dial_failure"),
    ]
    for error, expected in cases:
        result = classify_dial_failure(error, phase="candidate_dial")
        assert result["failure_class"] == expected
        assert result["phase"] == "candidate_dial"
        assert "secret.example" not in str(result)
        assert "timed out" not in str(result)


def test_dial_failure_classification_bounds_exception_chain():
    from omega.libp2p_dial_diagnostics import classify_dial_failure

    error = OSError("network is unreachable")
    result = classify_dial_failure(error, phase="bootstrap_dial")
    assert result == {
        "phase": "bootstrap_dial", "status": "failed",
        "failure_class": "network_unreachable", "exception_type": "OSError",
    }



def test_tcp_probe_candidate_selection_spreads_first_attempts_across_peer_ids():
    from omega.libp2p_discovery import select_tcp_probe_candidates

    peer_a = "QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN"
    peer_b = "QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Nb"
    peer_c = "QmQCU2EcMqAqQPR2i9bChDtGNJchTbq5TbXJJ16u19uLTa"
    peers = [
        {"peer_id": peer_a, "multiaddrs": [
            "/ip4/203.0.113.1/tcp/4001", "/ip4/203.0.113.2/tcp/4001"
        ]},
        {"peer_id": peer_b, "multiaddrs": [
            "/ip4/203.0.113.3/tcp/4001", "/ip4/203.0.113.4/tcp/4001"
        ]},
        {"peer_id": peer_c, "multiaddrs": [
            "/ip4/203.0.113.5/tcp/4001"
        ]},
    ]

    selected = select_tcp_probe_candidates(peers, limit=3)

    assert [peer_id for peer_id, _ in selected] == [peer_a, peer_b, peer_c]
    assert all(address.endswith("/p2p/" + peer_id)
               for peer_id, address in selected)


def test_tcp_probe_candidate_selection_uses_alternative_routes_after_peer_diversity():
    from omega.libp2p_discovery import select_tcp_probe_candidates

    peer_a = "QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN"
    peer_b = "QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Nb"
    peers = [
        {"peer_id": peer_a, "multiaddrs": [
            "/ip4/203.0.113.1/tcp/4001", "/ip4/203.0.113.2/tcp/4001"
        ]},
        {"peer_id": peer_b, "multiaddrs": [
            "/ip4/203.0.113.3/tcp/4001", "/ip4/203.0.113.4/tcp/4001"
        ]},
    ]

    selected = select_tcp_probe_candidates(peers, limit=3)

    assert [peer_id for peer_id, _ in selected] == [peer_a, peer_b, peer_a]
    assert selected[2][1].endswith("/ip4/203.0.113.2/tcp/4001/p2p/" + peer_a)


def test_tcp_probe_candidate_selection_is_bounded_and_ignores_duplicate_peer_records():
    from omega.libp2p_discovery import select_tcp_probe_candidates

    peer = "QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN"
    record = {"peer_id": peer, "multiaddrs": [
        "/ip4/203.0.113.1/tcp/4001", "/ip4/203.0.113.2/tcp/4001"
    ]}

    assert select_tcp_probe_candidates([record, record], limit=40) == [
        (peer, "/ip4/203.0.113.1/tcp/4001/p2p/" + peer),
        (peer, "/ip4/203.0.113.2/tcp/4001/p2p/" + peer),
    ]

def test_multi_transport_candidate_addresses_selects_quic_tcp_and_websocket():
    from omega.libp2p_discovery import multi_transport_candidate_addresses

    peer = "QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN"
    values = [
        f"/ip4/1.2.3.4/tcp/4001/p2p/{peer}",
        f"/ip4/1.2.3.5/udp/4001/quic-v1/p2p/{peer}",
        f"/dns4/node.example/tcp/4002/ws/p2p/{peer}",
        f"/ip4/1.2.3.6/udp/4001/webrtc-direct/p2p/{peer}",
        f"/ip4/1.2.3.7/tcp/4001/p2p/QmWrongPeer",
    ]
    assert multi_transport_candidate_addresses(values, peer_id=peer) == [
        values[1], values[0], values[2],
    ]


def test_multi_transport_candidate_addresses_binds_peer_id_and_rejects_malformed_routes():
    from omega.libp2p_discovery import multi_transport_candidate_addresses

    peer = "QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN"
    assert multi_transport_candidate_addresses([
        "/ip4/1.2.3.4/udp/4001/quic-v1",
        "/ip4/1.2.3.5/tcp/4001/ws",
        "/ip4/1.2.3.6/tcp/4001/p2p/QmWrongPeer",
        "/ip4/1.2.3.7/udp/4001/quic-v1/p2p/" + peer + "/extra",
        "/ip4/10.0.0.8/udp/4001/quic-v1/p2p/" + peer,
        "/dns4/node.local/tcp/4002/ws/p2p/" + peer,
    ], peer_id=peer) == [
        "/ip4/1.2.3.4/udp/4001/quic-v1/p2p/" + peer,
        "/ip4/1.2.3.5/tcp/4001/ws/p2p/" + peer,
    ]


def test_multi_transport_probe_selection_keeps_peer_diversity_and_bounded_fallbacks():
    from omega.libp2p_discovery import select_multi_transport_probe_candidates

    peer_a = "QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN"
    peer_b = "QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Nb"
    peers = [
        {"peer_id": peer_a, "multiaddrs": [
            "/ip4/1.2.3.4/tcp/4001",
            "/ip4/1.2.3.5/udp/4001/quic-v1",
        ]},
        {"peer_id": peer_b, "multiaddrs": [
            "/dns4/node.example/tcp/4002/ws",
        ]},
    ]
    assert select_multi_transport_probe_candidates(peers, limit=1) == [
        (peer_a, [
            "/ip4/1.2.3.5/udp/4001/quic-v1/p2p/" + peer_a,
            "/ip4/1.2.3.4/tcp/4001/p2p/" + peer_a,
        ]),
    ]


def test_multi_transport_candidate_addresses_preserves_relay_and_destination_peer_ids():
    from omega.libp2p_discovery import multi_transport_candidate_addresses

    relay = "QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN"
    target = "QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Nb"
    route_without_target = f"/ip4/8.8.8.8/tcp/4001/p2p/{relay}/p2p-circuit"
    route_with_target = route_without_target + f"/p2p/{target}"

    assert multi_transport_candidate_addresses(
        [route_without_target], peer_id=target,
    ) == [route_with_target]
    assert multi_transport_candidate_addresses(
        [route_with_target], peer_id=target,
    ) == [route_with_target]
    assert multi_transport_candidate_addresses(
        [route_with_target], peer_id=relay,
    ) == []


def test_multi_transport_probe_keeps_one_relay_fallback_after_many_direct_routes():
    from omega.libp2p_discovery import multi_transport_candidate_addresses

    relay = "QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN"
    target = "QmbLHAnMoJPWSCR5Zhtx6BHJX9KiKNN6tpvbUcqanj75Nb"
    direct = [f"/ip4/8.8.8.{index}/tcp/4001/p2p/{target}" for index in range(1, 10)]
    relay_route = f"/ip4/1.1.1.1/tcp/4001/p2p/{relay}/p2p-circuit/p2p/{target}"

    selected = multi_transport_candidate_addresses(direct + [relay_route], peer_id=target)
    assert len(selected) == 8
    assert relay_route in selected
