from omega.libp2p_discovery import DEFAULT_BOOTSTRAP, is_default_bootstrap_peer


def test_default_bootstrap_peers_are_first_contact_only():
    for address in DEFAULT_BOOTSTRAP:
        assert is_default_bootstrap_peer(address.rsplit("/p2p/", 1)[1])


def test_independent_peer_is_eligible_for_restart_recovery():
    assert not is_default_bootstrap_peer("12D3KooWIndependentPeerIdentity")
    assert not is_default_bootstrap_peer(None)
