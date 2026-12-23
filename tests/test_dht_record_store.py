from __future__ import annotations

import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.dht_record_store import (
    DHTRecordRejected,
    DurableDHTRecordStore,
    IAORecordValidator,
    create_signed_peer_record,
    validate_iao_peer_record,
)


def _record(key=None, *, now=None):
    identity = key or Ed25519PrivateKey.generate()
    return identity, create_signed_peer_record(
        identity,
        libp2p_peer_id="12D3KooWPeerIdentifierForTest",
        listen_addresses=["/ip4/8.8.8.8/tcp/4001"],
        onion_hostname=None,
        capabilities=["federation.identity"],
        ttl_seconds=600,
        now=now,
    )


def test_signed_dht_record_persists_and_is_republished_after_restart(tmp_path):
    identity, (record_key, value) = _record()
    store_path = tmp_path / "node" / "records.sqlite3"
    store = DurableDHTRecordStore(store_path)
    store.put(record_key, value)
    assert store.get(record_key) == value
    assert IAORecordValidator().validate(record_key, value) is None
    pending = store.pending_republication(force=True)
    assert pending == [{"key": record_key, "value": value}]
    store.mark_published(record_key)
    assert store.pending_republication(interval_seconds=3600) == []
    restarted = DurableDHTRecordStore(store_path)
    assert restarted.get(record_key) == value
    assert restarted.pending_republication(force=True)[0]["key"] == record_key


def test_dht_record_expiration_and_quota_are_enforced(tmp_path):
    store = DurableDHTRecordStore(tmp_path / "records.sqlite3", max_records=1)
    now = time.time()
    _identity, (key1, value1) = _record(now=now)
    store.put(key1, value1, now=now)
    assert store.status(now=now)["active_records"] == 1
    assert store.get(key1, now=now + 601) is None
    _identity2, (key2, value2) = _record(now=now)
    store.put(key1, value1, now=now)
    with pytest.raises(DHTRecordRejected, match="QUOTA_EXCEEDED"):
        store.put(key2, value2, now=now)


def test_dht_record_signature_and_key_binding_are_verified():
    _identity, (record_key, value) = _record()
    assert validate_iao_peer_record(record_key, value)["key"] == record_key
    tampered = value.replace(b"federation.identity", b"federation.invalid")
    with pytest.raises(DHTRecordRejected, match="SIGNATURE_INVALID"):
        validate_iao_peer_record(record_key, tampered)
    with pytest.raises(DHTRecordRejected, match="KEY_BINDING_INVALID"):
        validate_iao_peer_record("/iao/peer/0000000000000000", value)
