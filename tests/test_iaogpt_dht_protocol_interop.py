from __future__ import annotations

from pathlib import Path

import yaml

from tools.iao_libp2p_federation_node import (
    IAOGPT_DHT_PROTOCOL_PREFIX,
    PUBLIC_DISCOVERY_DHT_PROTOCOL_PREFIX,
    _build_persistent_dht,
    _build_public_discovery_dht,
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
