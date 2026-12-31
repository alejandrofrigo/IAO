from omega.libp2p_discovery import DEFAULT_BOOTSTRAP, is_default_bootstrap_peer, bootstrap_fallback_addresses


def test_no_default_bootstrap_peer_is_bundled():
    assert DEFAULT_BOOTSTRAP == ()
    assert not is_default_bootstrap_peer("QmPreviouslyBundledPeer")


def test_independent_peer_is_eligible_for_restart_recovery():
    assert not is_default_bootstrap_peer("12D3KooWIndependentPeerIdentity")
    assert not is_default_bootstrap_peer(None)


def test_bootstrap_is_not_consulted_when_a_known_peer_reconnects():
    public_bootstrap = ["/dnsaddr/bootstrap.libp2p.io/p2p/QmBootstrapPeer"]
    assert bootstrap_fallback_addresses(1, public_bootstrap) == []


def test_bootstrap_is_only_a_fallback_when_no_known_peer_reconnects():
    public_bootstrap = ["/dnsaddr/bootstrap.libp2p.io/p2p/QmBootstrapPeer"]
    assert bootstrap_fallback_addresses(0, public_bootstrap) == public_bootstrap
