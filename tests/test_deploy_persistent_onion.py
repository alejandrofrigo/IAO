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
        lambda service: calls.append(("health", service)),
    )

    deploy_persistent_onion.start_worker_and_motors()

    assert calls == [
        ("compose", ("--profile", "worker", "up", "-d", "worker")),
        ("health", "worker"),
        ("compose", ("up", "-d", "motors")),
        ("health", "motors"),
    ]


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
