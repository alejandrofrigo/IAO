from omega.libp2p_discovery import DEFAULT_BOOTSTRAP, is_default_bootstrap_peer, bootstrap_fallback_addresses


def test_no_vendor_bootstrap_peer_is_built_into_the_runtime():
    assert DEFAULT_BOOTSTRAP == ()
    assert not is_default_bootstrap_peer("12D3KooWPublicBootstrap")


def test_independent_peer_is_eligible_for_restart_recovery():
    assert not is_default_bootstrap_peer("12D3KooWIndependentPeerIdentity")
    assert not is_default_bootstrap_peer(None)


def test_bootstrap_is_not_consulted_when_a_known_peer_reconnects():
    public_bootstrap = ["/dnsaddr/bootstrap.libp2p.io/p2p/QmBootstrapPeer"]
    assert bootstrap_fallback_addresses(1, public_bootstrap) == []


def test_operator_supplied_peer_invitation_is_fallback_when_no_known_peer_reconnects():
    invited_peer = ["/dns4/peer.example/tcp/4001/p2p/12D3KooWInvitedPeer"]
    assert bootstrap_fallback_addresses(0, invited_peer) == invited_peer
