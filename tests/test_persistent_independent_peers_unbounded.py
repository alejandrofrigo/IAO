from omega.persistent_independent_peers import PersistentIndependentPeerRegistry


def test_registry_does_not_impose_a_fixed_federation_peer_ceiling(tmp_path):
    registry = PersistentIndependentPeerRegistry(tmp_path / "independent-peers.json")
    for index in range(140):
        peer_id = f"12D3KooW{index:012d}"
        registry.remember_verified(
            peer_id=peer_id,
            multiaddrs=[f"/ip4/8.8.8.8/tcp/{10000 + index}/p2p/{peer_id}"],
            application_node_id=f"{index:064x}",
            application_public_key=f"{index:064x}",
            capabilities=["federation.message"],
            lease_expires_at=4_000_000_000,
            now=1_700_000_000,
        )

    active = registry.load_verified(now=1_700_000_001)
    assert len(active) == 140
    assert len({item["peer_id"] for item in active}) == 140
    assert all(item["independence_status"] == "UNVERIFIED_FAILURE_DOMAIN" for item in active)
    assert all(item["independent_operator_verified"] is False for item in active)
    status = registry.status(now=1_700_000_001)
    assert status["protocol_verified_peers"] == 140
    assert status["independent_operator_verified"] == 0
    assert status["independent_failure_domains_verified"] == 0
