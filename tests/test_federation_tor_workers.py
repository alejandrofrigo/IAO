import json
import sys
from pathlib import Path
from types import SimpleNamespace

from omega import external_network, federation_transport
from tools import iao_federation_autonomy, iao_federation_candidate_verify


ROOT = Path(__file__).resolve().parents[1]


def test_federation_feed_fetch_uses_tor_when_production_tor_only(monkeypatch):
    calls = []
    monkeypatch.setenv("IAO_FEDERATION_TOR_ONLY", "true")
    monkeypatch.setattr(
        federation_transport,
        "fetch_tor_https_json",
        lambda url, **kwargs: calls.append((url, kwargs)) or {
            "endpoints": [{"endpoint": "https://peer.example/fed/v1/message"}]
        },
    )
    monkeypatch.setattr(
        federation_transport,
        "fetch_public_json",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("clearnet transport must not be used")
        ),
    )

    result = iao_federation_autonomy.fetch_feed(
        "https://directory.example/federation.json"
    )

    assert result == [{"endpoint": "https://peer.example/fed/v1/message"}]
    assert calls == [(
        "https://directory.example/federation.json",
        {"timeout": 10, "max_bytes": 131072},
    )]


def test_federation_feed_uses_pinned_public_transport_when_tor_only_disabled(monkeypatch):
    calls = []
    monkeypatch.delenv("IAO_FEDERATION_TOR_ONLY", raising=False)
    monkeypatch.setattr(
        federation_transport,
        "fetch_public_json",
        lambda url, **kwargs: calls.append((url, kwargs)) or {"endpoints": []},
    )
    monkeypatch.setattr(
        federation_transport,
        "fetch_tor_https_json",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("Tor must not be selected when disabled")
        ),
    )

    assert iao_federation_autonomy.fetch_feed(
        "https://directory.example/federation.json"
    ) == []
    assert calls[0][0] == "https://directory.example/federation.json"


def test_candidate_identity_get_uses_tor_and_never_falls_back(monkeypatch):
    calls = []
    monkeypatch.setenv("IAO_FEDERATION_TOR_ONLY", "true")
    monkeypatch.setattr(
        federation_transport,
        "fetch_tor_https_json_attested",
        lambda url, **kwargs: (
            calls.append(("GET", url, kwargs)) or {"node_id": "a" * 16},
            {"test_attestation": True},
        ),
    )
    monkeypatch.setattr(
        federation_transport,
        "fetch_public_json_attested",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("clearnet fallback forbidden")
        ),
    )

    result = iao_federation_candidate_verify.request_json(
        "https://peer.example/fed/v1/identity"
    )

    assert result == {"node_id": "a" * 16}
    assert calls[0][0] == "GET"


def test_candidate_handshake_post_uses_tor_and_checks_status(monkeypatch):
    calls = []
    monkeypatch.setenv("IAO_FEDERATION_TOR_ONLY", "true")
    monkeypatch.setattr(
        federation_transport,
        "post_tor_https_json_attested",
        lambda url, body, **kwargs: (
            calls.append((url, body, kwargs)) or {"ok": True},
            {"test_attestation": True},
        ),
    )
    monkeypatch.setattr(
        federation_transport,
        "post_public_federation_handshake_attested",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("clearnet fallback forbidden")
        ),
    )

    result = iao_federation_candidate_verify.request_json(
        "https://peer.example/fed/v1/handshake",
        "POST",
        {"nonce": "n" * 32},
    )

    assert result == {"ok": True}
    assert calls[0][0] == "https://peer.example/fed/v1/handshake"


def test_candidate_handshake_rejects_non_200_status(monkeypatch):
    monkeypatch.setenv("IAO_FEDERATION_TOR_ONLY", "true")
    monkeypatch.setattr(
        federation_transport,
        "post_tor_https_json_attested",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            federation_transport.FederationTransportError("HTTP_STATUS_NOT_OK")
        ),
    )

    try:
        iao_federation_candidate_verify.request_json(
            "https://peer.example/fed/v1/handshake", "POST", {"nonce": "n"}
        )
    except federation_transport.FederationTransportError as exc:
        assert exc.code == "HTTP_STATUS_NOT_OK"
    else:
        raise AssertionError("non-200 federation handshake must fail")


def test_production_motors_share_api_tor_network_and_wait_for_tor():
    compose = (ROOT / "compose.production.yaml").read_text(encoding="utf-8")
    motor_block = compose.split("  motors:\n", 1)[1].split("  worker:\n", 1)[0]
    assert 'network_mode: "service:api"' in motor_block
    assert 'IAO_FEDERATION_TOR_ONLY: "true"' in motor_block
    assert "IAO_TOR_SOCKS_HOST: 127.0.0.1" in motor_block
    assert "IAO_TOR_SOCKS_PORT: \"9050\"" in motor_block
    assert "http://127.0.0.1:8080/health/live" in motor_block
    assert "tor:\n        condition: service_healthy" in motor_block

    worker_block = compose.split("  worker:\n", 1)[1].split("\nvolumes:\n", 1)[0]
    assert 'network_mode: "service:api"' in worker_block
    assert 'IAO_FEDERATION_TOR_ONLY: "true"' in worker_block
    assert "IAO_TOR_SOCKS_HOST: 127.0.0.1" in worker_block
    assert "tor:\n        condition: service_healthy" in worker_block


def test_packaged_tor_bootstrap_directory_is_explicit_and_contains_no_fabricated_peers():
    config = json.loads(
        (ROOT / "config" / "network-discovery.json").read_text(encoding="utf-8")
    )
    directory = json.loads(
        (ROOT / "docs" / "federation" / "tor-directory.json").read_text(encoding="utf-8")
    )

    assert config["tor_onion_feeds"] == []
    assert config["tor_https_feeds"] == [
        "https://raw.githubusercontent.com/alejandrofrigo/IAO/main/docs/federation/tor-directory.json"
    ]
    assert directory == {
        "schema": "iao-tor-peer-directory",
        "version": 1,
        "peers": [],
    }


def test_tor_only_external_network_starts_with_packaged_https_directory(monkeypatch, tmp_path):
    config_path = tmp_path / "network-discovery.json"
    config_path.write_text(json.dumps({
        "tor_onion_feeds": [],
        "tor_https_feeds": ["https://directory.example/peers.json"],
    }), encoding="utf-8")
    monkeypatch.setenv("IAO_FEDERATION_TOR_ONLY", "true")
    monkeypatch.setenv("IAO_NETWORK_DISCOVERY_CONFIG", str(config_path))
    monkeypatch.setattr(
        federation_transport, "_tor_proxy", lambda: ("127.0.0.1", 9050),
    )
    monkeypatch.setitem(sys.modules, "socks", SimpleNamespace())

    network = external_network.build_network(tmp_path / "state")

    assert [source.name for source in network.sources] == [
        "tor_https_directories", "local_p2p_inventory",
    ]


def test_production_api_image_and_compose_include_tor_discovery_config():
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    compose = (ROOT / "compose.production.yaml").read_text(encoding="utf-8")
    assert "IAO_NETWORK_DISCOVERY_CONFIG=/app/config/network-discovery.json" in dockerfile
    assert "COPY config/network-discovery.json ./config/network-discovery.json" in dockerfile
    api_block = compose.split("  api:\\n", 1)[1].split("  tor:\\n", 1)[0]
    assert "IAO_NETWORK_DISCOVERY_CONFIG: /app/config/network-discovery.json" in api_block
