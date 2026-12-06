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
