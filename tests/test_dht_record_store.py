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
    validate_native_endpoints,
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



def test_native_transport_endpoints_are_bound_to_peer_signature():
    identity = Ed25519PrivateKey.generate()
    endpoints = [
        {"transport": "http", "address": "https://peer.example.org/iao/interop"},
        {"transport": "websocket", "address": "wss://peer.example.org/iao/ws"},
        {"transport": "mqtt", "address": "mqtts://peer.example.org:8883", "topic": "iaogpt/interop/peer-a"},
        {"transport": "quic", "address": "quic://peer.example.org:4433"},
        {"transport": "webrtc", "signaling_url": "https://peer.example.org/iao/signal"},
    ]
    record_key, value = create_signed_peer_record(
        identity, libp2p_peer_id="12D3KooWPeerIdentifierForTest",
        listen_addresses=["/ip4/8.8.8.8/tcp/4001"], onion_hostname=None,
        capabilities=["federation.identity"], native_endpoints=endpoints,
        ttl_seconds=600,
    )
    verified = validate_iao_peer_record(record_key, value)
    assert verified["native_endpoints"] == endpoints
    tampered = value.replace(b"peer.example.org", b"evil.example.org")
    with pytest.raises(DHTRecordRejected, match="SIGNATURE_INVALID"):
        validate_iao_peer_record(record_key, tampered)


@pytest.mark.parametrize("endpoint", [
    {"transport": "http", "address": "http://peer.example.org/interop"},
    {"transport": "websocket", "address": "ws://peer.example.org/interop"},
    {"transport": "mqtt", "address": "mqtt://peer.example.org"},
    {"transport": "webrtc", "signaling_url": "http://peer.example.org/signal"},
    {"transport": "http", "address": "https://user:pass@peer.example.org/interop"},
    {"transport": "http", "address": "https://peer.example.org/interop?token=secret"},
    {"transport": "http", "address": "https://[malformed/interop"},
    {"transport": "unknown", "address": "https://peer.example.org"},
    {"transport": "iroh", "address": "https://peer.example.org"},
])
def test_native_endpoint_advertisements_reject_insecure_or_unknown_endpoints(endpoint):
    with pytest.raises(DHTRecordRejected):
        validate_native_endpoints([endpoint])


def test_mqtt_native_endpoint_requires_and_preserves_a_safe_topic():
    endpoint = {
        "transport": "mqtt",
        "address": "mqtts://peer.example.org:8883",
        "topic": "iaogpt/interop/peer-a",
    }
    assert validate_native_endpoints([endpoint]) == [endpoint]
    for invalid in (None, "", "bad/+", "bad/#", "bad\x00topic", "x" * 257):
        with pytest.raises(DHTRecordRejected, match="MQTT_TOPIC_INVALID"):
            validate_native_endpoints([{
                "transport": "mqtt",
                "address": "mqtts://peer.example.org:8883",
                **({} if invalid is None else {"topic": invalid}),
            }])


def test_same_mqtt_broker_can_advertise_distinct_peer_topics():
    endpoints = [
        {"transport": "mqtt", "address": "mqtts://broker.example.org:8883", "topic": "iaogpt/peer/a"},
        {"transport": "mqtt", "address": "mqtts://broker.example.org:8883", "topic": "iaogpt/peer/b"},
    ]
    assert validate_native_endpoints(endpoints) == endpoints


def test_legacy_signed_peer_record_without_native_endpoints_remains_valid():
    _identity, (record_key, value) = _record()
    assert validate_iao_peer_record(record_key, value)["native_endpoints"] == []


def test_signed_record_store_pages_all_records_without_skipping_peers(tmp_path):
    store = DurableDHTRecordStore(tmp_path / "records.sqlite3")
    expected = []
    for _ in range(513):
        _identity, (key, value) = _record()
        store.put(key, value)
        expected.append(key)
    pages = []
    for offset in range(0, len(expected), 256):
        pages.extend(
            item["key"] for item in store.pending_republication(
                force=True, limit=256, offset=offset,
            )
        )
    assert pages == sorted(expected)
    assert len(set(pages)) == len(expected)




def test_native_endpoint_malformed_port_is_rejected_as_record_validation_error():
    with pytest.raises(DHTRecordRejected, match="NATIVE_ENDPOINT_PORT_INVALID"):
        validate_native_endpoints([
            {"transport": "http", "address": "https://peer.example.org:not-a-port/interop"},
        ])




def test_native_only_signed_peer_record_does_not_require_libp2p_identity():
    identity = Ed25519PrivateKey.generate()
    key, value = create_signed_peer_record(
        identity,
        libp2p_peer_id=None,
        listen_addresses=[],
        onion_hostname=None,
        capabilities=["federation.identity"],
        native_endpoints=[
            {"transport": "http", "address": "https://native-only.example.org/iao/interop"},
        ],
    )
    record = validate_iao_peer_record(key, value)
    assert record["libp2p_peer_id"] is None
    assert record["native_endpoints"][0]["transport"] == "http"




def test_dht_store_has_no_default_peer_count_or_byte_ceiling(tmp_path):
    store = DurableDHTRecordStore(tmp_path / "unbounded-records.sqlite3")
    assert store.max_records is None
    assert store.max_total_bytes is None




def test_federation_rotation_cursors_survive_store_restart(tmp_path):
    path = tmp_path / "cursor-store.sqlite3"
    first = DurableDHTRecordStore(path)
    assert first.get_cursor("native_endpoint_exchange") == 0
    first.set_cursor("native_endpoint_exchange", 513, now=1000)
    first.set_cursor("signed_record_gossip", 32, now=1000)

    restarted = DurableDHTRecordStore(path)
    assert restarted.get_cursor("native_endpoint_exchange") == 513
    assert restarted.get_cursor("signed_record_gossip") == 32
    with pytest.raises(DHTRecordRejected, match="CURSOR_NAME_INVALID"):
        restarted.get_cursor("../unsafe")
    with pytest.raises(DHTRecordRejected, match="CURSOR_VALUE_INVALID"):
        restarted.set_cursor("native_endpoint_exchange", -1)

def test_iroh_ticket_is_preserved_in_signed_peer_record_and_discovery_candidate():
    from omega.federation_gossipsub import extract_native_endpoint_candidates

    identity = Ed25519PrivateKey.generate()
    endpoint = {
        "transport": "iroh",
        "address": "endpoint1exampleticket",
    }
    record_key, value = create_signed_peer_record(
        identity,
        libp2p_peer_id=None,
        listen_addresses=[],
        onion_hostname=None,
        capabilities=["federation.identity"],
        native_endpoints=[endpoint],
    )
    record = validate_iao_peer_record(record_key, value)
    candidates = extract_native_endpoint_candidates([{
        "key": record_key,
        "value": value,
        "record": record,
    }])
    assert len(candidates) == 1
    assert candidates[0]["peer_id"] == record["node_id"]
    assert candidates[0]["endpoints"] == [endpoint]
