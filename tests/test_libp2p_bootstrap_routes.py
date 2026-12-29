from omega.libp2p_discovery import DEFAULT_BOOTSTRAP, MAX_BOOTSTRAP


def test_no_third_party_bootstrap_service_is_built_into_the_sovereign_runtime():
    assert DEFAULT_BOOTSTRAP == ()
    from omega.libp2p_discovery import is_default_bootstrap_peer
    assert is_default_bootstrap_peer("12D3KooWAnyPeer") is False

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
