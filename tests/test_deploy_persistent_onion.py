from __future__ import annotations

from tools import deploy_persistent_onion


def test_write_public_origin_enables_tor_only_federation(tmp_path, monkeypatch):
    env_file = tmp_path / "api.env"
    env_file.write_text(
        "APP_ENV=production\n"
        "IAO_FEDERATION_PUBLIC_PEERING=false\n"
        "IAO_FEDERATION_TOR_ONLY=false\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(deploy_persistent_onion, "API_ENV", env_file)

    deploy_persistent_onion.write_public_origin("a" * 56 + ".onion")

    values = dict(
        line.split("=", 1)
        for line in env_file.read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    )
    assert values["APP_ENV"] == "production"
    assert values["IAO_FEDERATION_PUBLIC_ORIGIN"] == f"http://{'a' * 56}.onion"
    assert values["IAO_FEDERATION_PUBLIC_PEERING"] == "true"
    assert values["IAO_FEDERATION_TOR_ONLY"] == "true"


def test_deployment_starts_worker_then_five_motor_service(monkeypatch):
    calls = []
    monkeypatch.setattr(
        deploy_persistent_onion,
        "compose",
        lambda *args, **kwargs: calls.append(("compose", args)),
    )
    monkeypatch.setattr(
        deploy_persistent_onion,
        "wait_health",
        lambda service, timeout=900: calls.append(("health", service)),
    )
    monkeypatch.setattr(
        deploy_persistent_onion,
        "verify_peer_runtime",
        lambda: {"peer_id": "1" * 40, "onion_hostname": "a" * 56 + ".onion", "verified_peer_count": 1, "restart_recovery_e2e_verified": True, "dht_backend": "py-libp2p-persist_dir", "dht_persistence_enabled": True},
    )

    runtime = deploy_persistent_onion.start_worker_and_motors()

    assert calls == [
        ("compose", ("--profile", "worker", "up", "-d", "worker")),
        ("health", "worker"),
        ("compose", ("up", "-d", "motors")),
        ("health", "motors"),
        ("compose", ("up", "-d", "peer-tor")),
        ("health", "peer-tor"),
        ("compose", ("up", "-d", "p2p-node")),
        ("health", "p2p-node"),
        ("compose", ("up", "-d", "self-evolution")),
        ("health", "self-evolution"),
    ]
    assert runtime["peer"]["peer_id"] == "1" * 40
    assert runtime["p2p_node"] == "healthy"
    assert runtime["peer_tor"] == "healthy"
    assert runtime["self_evolution"] == "healthy"


def test_deploy_preflight_requires_tor_bootstrap_directory_config(tmp_path, monkeypatch):
    config = tmp_path / "network-discovery.json"
    monkeypatch.setattr(deploy_persistent_onion, "NETWORK_DISCOVERY_CONFIG", config)

    config.write_text('{"tor_https_feeds": []}', encoding="utf-8")
    try:
        deploy_persistent_onion.validate_network_discovery_config()
    except RuntimeError as exc:
        assert str(exc) == "TOR_HTTPS_BOOTSTRAP_DIRECTORY_REQUIRED"
    else:
        raise AssertionError("deployment must reject an empty Tor bootstrap source list")

    config.write_text(
        '{"tor_https_feeds":["https://directory.example/peers.json"]}',
        encoding="utf-8",
    )
    deploy_persistent_onion.validate_network_discovery_config()


def test_deploy_preflight_rejects_non_https_tor_directory(tmp_path, monkeypatch):
    config = tmp_path / "network-discovery.json"
    config.write_text(
        '{"tor_https_feeds":["http://directory.example/peers.json"]}',
        encoding="utf-8",
    )
    monkeypatch.setattr(deploy_persistent_onion, "NETWORK_DISCOVERY_CONFIG", config)

    try:
        deploy_persistent_onion.validate_network_discovery_config()
    except RuntimeError as exc:
        assert str(exc) == "TOR_HTTPS_BOOTSTRAP_DIRECTORY_INVALID"
    else:
        raise AssertionError("Tor HTTPS bootstrap must reject non-HTTPS feeds")


def test_onion_health_check_probes_public_chat_and_same_origin_config(monkeypatch):
    calls = []
    monkeypatch.setattr(
        deploy_persistent_onion,
        "run",
        lambda args, **kwargs: calls.append((args, kwargs)),
    )

    hostname = "a" * 56 + ".onion"
    deploy_persistent_onion.onion_health_check(hostname)

    assert len(calls) == 1
    args, kwargs = calls[0]
    probe = args[args.index("-c") + 1]
    assert 'get("/health/live")' in probe
    assert 'page = get("/")' in probe
    assert 'config = get("/api-config.js")' in probe
    assert "ONION_PUBLIC_CHAT_PASS" in probe
    assert "ONION_SAME_ORIGIN_API_CONFIG_PASS" in probe
    assert args[-1] == hostname
    assert kwargs["timeout"] == 240


def test_deployment_report_exposes_tor_browser_chat_url():
    source = (
        deploy_persistent_onion.ROOT / "tools" / "deploy_persistent_onion.py"
    ).read_text(encoding="utf-8")
    assert '"public_chat": f"http://{hostname}/"' in source
    assert '"public_chat_transport": "tor_v3_onion_same_origin"' in source


def _valid_peer_report():
    return {
        "schema": "IAOGPT_LIBP2P_FEDERATION_V1",
        "peer_id": "1" * 40,
        "protocol_verified_peers": 1,
        "tor_onion_service": {
            "present": True,
            "hostname": "a" * 56 + ".onion",
        },
        "dht_persistence": {
            "enabled": True,
            "backend": "py-libp2p-persist_dir",
            "restart_recovery_e2e_verified": True,
        },
    }


def test_peer_runtime_report_accepts_durable_store_without_claiming_restart_recovery():
    report = _valid_peer_report()
    report["dht_persistence"]["restart_recovery_e2e_verified"] = False

    validated = deploy_persistent_onion.validate_peer_runtime_report(report)
    assert validated["restart_recovery_e2e_verified"] is False
    assert validated["verified_peer_count"] == 1
    assert validated["external_peer_accreditation"] == "PEER_HANDSHAKE_OBSERVED"


def test_first_node_deployment_allows_restart_recovery_to_remain_unaccredited():
    report = _valid_peer_report()
    report["protocol_verified_peers"] = 0
    report["dht_persistence"]["restart_recovery_e2e_verified"] = False

    validated = deploy_persistent_onion.validate_peer_runtime_report(report)

    assert validated["verified_peer_count"] == 0
    assert validated["restart_recovery_e2e_verified"] is False
    assert validated["external_peer_accreditation"] == "PENDING"


def test_peer_runtime_report_rejects_invalid_peer_count():
    report = _valid_peer_report()
    report["protocol_verified_peers"] = -1
    try:
        deploy_persistent_onion.validate_peer_runtime_report(report)
    except RuntimeError as exc:
        assert str(exc) == "P2P_PROTOCOL_VERIFIED_PEER_COUNT_INVALID"
    else:
        raise AssertionError("deployment must reject invalid peer counts")


def test_first_persistent_node_can_deploy_before_remote_peer_exists():
    report = _valid_peer_report()
    report["protocol_verified_peers"] = 0

    validated = deploy_persistent_onion.validate_peer_runtime_report(report)

    assert validated["verified_peer_count"] == 0
    assert validated["external_peer_accreditation"] == "PENDING"


def test_peer_runtime_report_rejects_invalid_peer_identity():
    report = _valid_peer_report()
    report["peer_id"] = "not-a-libp2p-peer-id"
    try:
        deploy_persistent_onion.validate_peer_runtime_report(report)
    except RuntimeError as exc:
        assert str(exc) == "P2P_LIBP2P_PEER_ID_INVALID"
    else:
        raise AssertionError("deployment must reject malformed libp2p peer identities")
