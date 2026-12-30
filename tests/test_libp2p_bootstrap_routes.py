from omega.libp2p_discovery import DEFAULT_BOOTSTRAP, MAX_BOOTSTRAP


def test_no_peer_or_bootstrap_address_is_preconfigured():
    assert DEFAULT_BOOTSTRAP == ()
    from omega.libp2p_discovery import _validate_bootstrap
    assert _validate_bootstrap(None) == []
    assert _validate_bootstrap([]) == []


def test_operator_supplied_first_contact_route_is_optional_and_not_authority():
    from omega.libp2p_discovery import _validate_bootstrap, is_default_bootstrap_peer
    supplied = "/ip4/192.0.2.10/tcp/4001/p2p/QmOptionalOperatorPeer"
    assert _validate_bootstrap([supplied]) == [supplied]
    assert not is_default_bootstrap_peer("QmOptionalOperatorPeer")


def test_default_p2p_state_dir_is_user_owned_and_platform_neutral(monkeypatch, tmp_path):
    import omega.libp2p_discovery as discovery

    monkeypatch.delenv("IAO_STATE_DIR", raising=False)
    monkeypatch.setattr(discovery.Path, "home", staticmethod(lambda: tmp_path))
    assert discovery._state_dir() == tmp_path / ".iao" / "federation" / "libp2p"


def test_explicit_p2p_state_dir_override_is_preserved(monkeypatch, tmp_path):
    import omega.libp2p_discovery as discovery

    configured = tmp_path / "custom-state"
    monkeypatch.setenv("IAO_STATE_DIR", str(configured))
    assert discovery._state_dir() == configured / "federation" / "libp2p"
