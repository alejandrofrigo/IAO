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
