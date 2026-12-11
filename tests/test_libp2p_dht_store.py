from __future__ import annotations

import stat
import time
import unittest

import pytest

from omega.libp2p_dht_store import install_durable_dht_stores

try:
    from libp2p import new_host
    from libp2p.kad_dht.kad_dht import DHTMode, KadDHT
    from libp2p.peer.peerinfo import PeerInfo
    from multiaddr import Multiaddr
    LIBP2P_AVAILABLE = True
except ImportError:
    LIBP2P_AVAILABLE = False


def _new_dht(host, path, *, limit=256, **store_limits):
    dht = KadDHT(host, DHTMode.SERVER, persist_dir=str(path))
    install_durable_dht_stores(
        dht, max_provider_records=limit, **store_limits,
    )
    return dht


@unittest.skipUnless(LIBP2P_AVAILABLE, "install the optional libp2p extra")
def test_provider_records_survive_restart_and_expire(tmp_path):
    host = new_host()
    provider_host = new_host()
    key = b"iaogpt-gpt-provider-key"
    address = Multiaddr("/ip4/8.8.8.8/tcp/4001")
    provider_info = PeerInfo(provider_host.get_id(), [address])

    first = _new_dht(host, tmp_path)
    first.provider_store.add_provider(key, provider_info)
    first.provider_store.providing_keys.add(key)
    first.provider_store._save()

    persisted = tmp_path / "providers.json"
    assert persisted.exists()
    assert stat.S_IMODE(persisted.stat().st_mode) == 0o600

    restarted = _new_dht(host, tmp_path)
    restored = restarted.provider_store.get_providers(key)
    assert len(restored) == 1
    assert restored[0].peer_id == provider_host.get_id()
    assert key in restarted.provider_store.providing_keys

    record = restarted.provider_store.providers[key][str(provider_host.get_id())]
    record.timestamp = time.time() - (49 * 60 * 60)
    restarted.provider_store.cleanup_expired()
    assert restarted.provider_store.get_providers(key) == []


@unittest.skipUnless(LIBP2P_AVAILABLE, "install the optional libp2p extra")
def test_provider_store_enforces_a_global_record_limit(tmp_path):
    host = new_host()
    providers = [new_host() for _ in range(3)]
    dht = _new_dht(host, tmp_path, limit=2)
    key = b"iaogpt-provider-cap"

    for provider_host in providers:
        dht.provider_store.add_provider(
            key,
            PeerInfo(
                provider_host.get_id(),
                [Multiaddr("/ip4/8.8.8.8/tcp/4001")],
            ),
        )

    assert dht.provider_store.size() == 2
    assert len(dht.provider_store.get_providers(key)) == 2


@unittest.skipUnless(LIBP2P_AVAILABLE, "install the optional libp2p extra")
def test_signed_value_records_survive_restart_and_expired_values_are_pruned(tmp_path):
    host = new_host()
    key = b"iaogpt-durable-value"
    first = _new_dht(host, tmp_path)
    first.value_store.put(key, b"durable-gpt-provider-manifest")

    persisted = tmp_path / "values.json"
    assert persisted.exists()
    assert stat.S_IMODE(persisted.stat().st_mode) == 0o600

    restarted = _new_dht(host, tmp_path)
    record = restarted.value_store.get(key)
    assert record is not None
    assert record.value == b"durable-gpt-provider-manifest"
    assert key in restarted.value_store.local_keys

    restarted.value_store.store[key] = (record, time.time() - 1)
    restarted.value_store._save()
    after_expiry = _new_dht(host, tmp_path)
    assert after_expiry.value_store.get(key) is None


@unittest.skipUnless(LIBP2P_AVAILABLE, "install the optional libp2p extra")
def test_value_store_enforces_per_record_and_total_byte_limits(tmp_path):
    host = new_host()
    dht = _new_dht(
        host, tmp_path, max_value_records=2,
        max_value_store_bytes=6, max_value_record_bytes=4,
    )

    dht.value_store.put(b"first-key", b"1234")
    dht.value_store.put(b"second-key", b"5678")
    assert dht.value_store.get(b"first-key") is None
    second = dht.value_store.get(b"second-key")
    assert second is not None
    assert second.value == b"5678"
    assert dht.value_store.size() == 1

    with pytest.raises(ValueError, match="IAOGPT_DHT_VALUE_RECORD_TOO_LARGE"):
        dht.value_store.put(b"oversized-key", b"12345")
