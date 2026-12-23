from omega.libp2p_discovery import DEFAULT_BOOTSTRAP, MAX_BOOTSTRAP


def test_public_first_contact_routes_are_regionally_diverse():
    assert 2 <= len(DEFAULT_BOOTSTRAP) <= MAX_BOOTSTRAP
    hosts = {address.split("/")[2] for address in DEFAULT_BOOTSTRAP if address.startswith("/dnsaddr/")}
    peer_ids = {address.rsplit("/p2p/", 1)[1] for address in DEFAULT_BOOTSTRAP if "/p2p/" in address}
    assert len(hosts) >= 4
    assert len(peer_ids) == len(DEFAULT_BOOTSTRAP)
    assert all("bootstrap.libp2p.io" in host for host in hosts)


def test_bootstrap_routes_are_not_membership_authorities():
    from omega.libp2p_discovery import is_default_bootstrap_peer
    for address in DEFAULT_BOOTSTRAP:
        assert is_default_bootstrap_peer(address.rsplit("/p2p/", 1)[1]) is True
