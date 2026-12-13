from __future__ import annotations

from pathlib import Path

import yaml

from tools.iao_libp2p_federation_node import (
    IAOGPT_DHT_PROTOCOL_PREFIX,
    PUBLIC_DISCOVERY_DHT_PROTOCOL_PREFIX,
    _build_persistent_dht,
    _build_public_discovery_dht,
    _rotating_handshake_batch,
    _prune_expired_verifications,
)


def test_python_application_dht_uses_the_rust_iaogpt_protocol_prefix(tmp_path):
    calls = {}

    class FakeDHT:
        def __init__(self, host, mode, **kwargs):
            calls.update(host=host, mode=mode, **kwargs)

    result = _build_persistent_dht(
        "host", "SERVER", tmp_path / "records", FakeDHT,
    )

    assert isinstance(result, FakeDHT)
    assert calls["protocol_prefix"] == IAOGPT_DHT_PROTOCOL_PREFIX == "/iaogpt"
    assert calls["persist_dir"] == str(tmp_path / "records")
    assert calls["enable_random_walk"] is True
    assert (tmp_path / "records").is_dir()


def test_public_ipfs_bootstrap_is_a_separate_discovery_overlay():
    calls = {}

    class FakeDHT:
        def __init__(self, host, mode, **kwargs):
            calls.update(host=host, mode=mode, **kwargs)

    result = _build_public_discovery_dht("host", "CLIENT", FakeDHT)

    assert isinstance(result, FakeDHT)
    assert calls["protocol_prefix"] == PUBLIC_DISCOVERY_DHT_PROTOCOL_PREFIX == "/ipfs"
    assert calls["mode"] == "CLIENT"
    assert calls["enable_random_walk"] is True
    assert IAOGPT_DHT_PROTOCOL_PREFIX != PUBLIC_DISCOVERY_DHT_PROTOCOL_PREFIX


def test_application_record_namespace_is_not_the_public_discovery_dht():
    assert IAOGPT_DHT_PROTOCOL_PREFIX + "/kad/1.0.0" == "/iaogpt/kad/1.0.0"
    assert PUBLIC_DISCOVERY_DHT_PROTOCOL_PREFIX + "/kad/1.0.0" == "/ipfs/kad/1.0.0"


def test_production_p2p_node_enables_only_consent_verified_admission():
    compose = yaml.safe_load(Path("compose.production.yaml").read_text(encoding="utf-8"))
    environment = compose["services"]["p2p-node"]["environment"]

    assert environment["IAO_LIBP2P_CONSENT"] == "true"
    assert environment["IAO_EDGE_ADMISSION_ENABLED"] == "true"


def test_handshake_batch_rotation_eventually_visits_every_discovered_peer():
    peers = [(f"peer-{index}", index) for index in range(29)]
    cursor = 0
    visited = []
    for _ in range(3):
        batch, cursor = _rotating_handshake_batch(peers, cursor, limit=12)
        visited.extend(peer for peer, _ in batch)
    assert visited[:len(peers)] == [f"peer-{index}" for index in range(29)]
    assert set(visited) == {f"peer-{index}" for index in range(29)}
    assert len(set(visited)) == len(peers)


def test_handshake_batch_is_bounded_and_handles_empty_input():
    batch, cursor = _rotating_handshake_batch([(str(i), i) for i in range(5)], 4, limit=2)
    assert [peer for peer, _ in batch] == ["4", "0"]
    assert cursor == 1
    assert _rotating_handshake_batch([], 99, limit=12) == ([], 0)


def test_expired_or_malformed_verification_leases_are_removed():
    verified = {
        "live": {"lease_expires_at": 101.0},
        "expired": {"lease_expires_at": 99.0},
        "malformed": {"lease_expires_at": "later"},
    }
    removed = _prune_expired_verifications(verified, now=100.0)
    assert removed == 2
    assert list(verified) == ["live"]
