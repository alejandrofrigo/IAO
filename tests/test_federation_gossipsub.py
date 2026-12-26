from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.dht_record_store import create_signed_peer_record
from omega.federation_gossipsub import (
    MAX_CANDIDATES,
    MAX_EVENT_TTL_SECONDS,
    TOPIC,
    SIGNED_RECORD_TOPIC,
    build_candidate_batch,
    decode_candidate_batch,
    validate_candidate_message,
    build_signed_peer_record_batch,
    decode_signed_peer_record_batch,
    validate_signed_peer_record_message,
    extract_native_endpoint_candidates,
)


def _record(peer_id="12D3KooWJ5examplePeerIdentity000000000000000000000000"):
    return {
        "peer_id": peer_id,
        "multiaddrs": ["/ip4/8.8.8.8/tcp/4001/p2p/" + peer_id],
    }


def test_signed_gossip_candidate_batch_round_trips_with_bounds():
    payload = build_candidate_batch([_record()], now=1000)
    assert payload is not None
    assert decode_candidate_batch(payload, now=1001) == [_record()]


def test_gossip_candidate_batch_rejects_expired_or_tampered_events():
    payload = build_candidate_batch([_record()], now=1000)
    assert payload is not None
    assert decode_candidate_batch(payload, now=1000 + MAX_EVENT_TTL_SECONDS + 1) is None
    tampered = payload.replace(b"8.8.8.8", b"1.1.1.1")
    assert decode_candidate_batch(tampered, now=1001) is None


def test_gossip_candidate_batch_is_bounded_and_deduplicated():
    records = [_record() for _ in range(MAX_CANDIDATES + 4)]
    payload = build_candidate_batch(records, now=1000)
    assert payload is not None
    decoded = decode_candidate_batch(payload, now=1001)
    assert decoded is not None
    assert len(decoded) == 1
    assert build_candidate_batch([], now=1000) is None


def test_pubsub_validator_requires_signed_origin_and_valid_payload():
    payload = build_candidate_batch([_record()])
    assert payload is not None
    assert validate_candidate_message(
        SimpleNamespace(data=payload, from_id=b"peer", signature=b"signature")
    )
    assert not validate_candidate_message(
        SimpleNamespace(data=payload, from_id=b"peer", signature=b"")
    )


def test_gossip_topic_is_versioned_and_does_not_imply_membership():
    assert TOPIC == "/iaogpt/federation/candidates/1.0.0"


def _signed_native_record():
    identity = Ed25519PrivateKey.generate()
    return create_signed_peer_record(
        identity,
        libp2p_peer_id="12D3KooWPeerIdentityForNativeGossipTest000000000000",
        listen_addresses=["/ip4/8.8.8.8/tcp/4001"],
        onion_hostname=None,
        capabilities=["federation.identity"],
        native_endpoints=[
            {"transport": "http", "address": "https://peer.example.org/iao/interop"},
            {"transport": "websocket", "address": "wss://peer.example.org/iao/ws"},
        ],
        ttl_seconds=600,
    )


def test_signed_peer_record_gossip_round_trips_native_endpoint_advertisements():
    key, value = _signed_native_record()
    payload = build_signed_peer_record_batch([{"key": key, "value": value}], now=1000)
    assert payload is not None
    entries = decode_signed_peer_record_batch(payload, now=1001)
    assert entries is not None
    assert entries[0]["key"] == key
    assert entries[0]["record"]["native_endpoints"][0]["transport"] == "http"
    candidates = extract_native_endpoint_candidates(entries)
    assert len(candidates) == 1
    assert candidates[0]["peer_id"] == entries[0]["record"]["libp2p_peer_id"]
    assert candidates[0]["source"] == "ed25519-signed-dht-record-gossip"
    assert len(candidates[0]["endpoints"]) == 2


def test_signed_peer_record_gossip_rejects_tampered_records_and_expired_batches():
    key, value = _signed_native_record()
    payload = build_signed_peer_record_batch([{"key": key, "value": value}], now=1000)
    assert payload is not None
    assert decode_signed_peer_record_batch(payload, now=1000 + MAX_EVENT_TTL_SECONDS + 1) is None
    tampered = value.replace(b"peer.example.org", b"evil.example.org")
    assert build_signed_peer_record_batch([{"key": key, "value": tampered}], now=1000) is None


def test_signed_peer_record_pubsub_validator_requires_origin_signature():
    key, value = _signed_native_record()
    payload = build_signed_peer_record_batch([{"key": key, "value": value}])
    assert payload is not None
    assert validate_signed_peer_record_message(
        SimpleNamespace(data=payload, from_id=b"peer", signature=b"signature")
    )
    assert not validate_signed_peer_record_message(
        SimpleNamespace(data=payload, from_id=b"peer", signature=b"")
    )


def test_signed_peer_record_gossip_topic_is_versioned_and_does_not_grant_membership():
    assert SIGNED_RECORD_TOPIC == "/iaogpt/federation/signed-peer-records/1.0.0"

