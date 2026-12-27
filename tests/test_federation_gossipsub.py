from types import SimpleNamespace

import trio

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
from omega.universal_peer_interop import PeerTransportRegistry, communicate_with_peer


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
        libp2p_peer_id=None,
        listen_addresses=[],
        onion_hostname=None,
        capabilities=["federation.identity"],
        native_endpoints=[
            {"transport": "http", "address": "https://peer.example.org/iao/interop"},
            {"transport": "websocket", "address": "wss://peer.example.org/iao/ws"},
            {"transport": "mqtt", "address": "mqtts://peer.example.org:8883", "topic": "iaogpt/interop/peer"},
            {"transport": "quic", "address": "quic://peer.example.org:4433"},
            {"transport": "webrtc", "signaling_url": "https://peer.example.org/iao/signal"},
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
    assert candidates[0]["peer_id"] == entries[0]["record"]["node_id"]
    assert candidates[0]["libp2p_peer_id"] == entries[0]["record"]["libp2p_peer_id"]
    assert candidates[0]["source"] == "ed25519-signed-dht-record-gossip"
    assert len(candidates[0]["endpoints"]) == 5
    assert candidates[0]["endpoints"][2]["topic"] == "iaogpt/interop/peer"


def test_signed_peer_record_batch_ignores_unhashable_record_keys():
    assert build_signed_peer_record_batch([
        {"key": [], "value": b"not-a-record"},
        {"key": {}, "value": b"not-a-record"},
    ]) is None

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



def test_signed_record_candidate_reaches_authenticated_transport_without_membership():
    key, value = _signed_native_record()
    payload = build_signed_peer_record_batch([{"key": key, "value": value}], now=1000)
    entries = decode_signed_peer_record_batch(payload, now=1001)
    candidate = extract_native_endpoint_candidates(entries)[0]

    class FakeNativeAdapter:
        transport_id = "http"

        def __init__(self):
            self.closed = 0

        def supports(self, endpoint):
            return endpoint.get("transport") == "http"

        async def connect(self, endpoint):
            return {"endpoint": endpoint}

        async def authenticate(
            self, channel, *, expected_peer_id, local_membership_consent=False,
        ):
            return {
                "authenticated": True,
                "peer_id": expected_peer_id,
                "key_binding_verified": True,
                "federation_consent_verified": False,
            }

        async def exchange(self, channel, message):
            return {"type": "iaogpt.interop.negotiated", "agreed": {"protocols": []}}

        async def close(self, channel):
            self.closed += 1

    adapter = FakeNativeAdapter()
    registry = PeerTransportRegistry()
    registry.register(adapter)

    async def scenario():
        return await communicate_with_peer(
            {"peer_id": candidate["peer_id"], "endpoints": candidate["endpoints"]},
            registry=registry,
            message={"type": "interop.hello"},
            local_consent=True,
        )

    outcome = trio.run(scenario)
    assert outcome["status"] == "AUTHENTICATED_EXCHANGE_VERIFIED"
    assert outcome["peer_id"] == candidate["peer_id"]
    assert outcome["member"] is False
    assert outcome["application_message_sent"] is False
    assert adapter.closed == 1




def test_candidate_gossip_replay_is_rejected_before_evidence_ingestion(tmp_path):
    from omega.federation_gossipsub import FederationGossipBus, GossipReplayJournal

    payload = build_candidate_batch([_record()])
    observed = []

    class FakeInbox:
        def observe(self, records):
            observed.extend(records)

    class FakeSubscription:
        def __init__(self):
            self.count = 0

        async def get(self):
            self.count += 1
            if self.count <= 2:
                return SimpleNamespace(data=payload, from_id=b"stable-forwarder")
            await trio.sleep_forever()

    bus = object.__new__(FederationGossipBus)
    bus.evidence_inbox = FakeInbox()
    bus.replay_journal = GossipReplayJournal(tmp_path / "gossipsub-replay.sqlite3")
    bus.rejected_messages = 0
    bus.replayed_messages = 0
    bus.received_batches = 0
    bus.received_candidates = 0

    async def scenario():
        async with trio.open_nursery() as nursery:
            nursery.start_soon(bus.consume_forever, FakeSubscription())
            with trio.fail_after(2):
                while bus.replayed_messages < 1:
                    await trio.sleep(0.01)
            nursery.cancel_scope.cancel()

    trio.run(scenario)
    assert len(observed) == 1
    assert bus.received_batches == 1
    assert bus.replayed_messages == 1
    assert bus.rejected_messages == 0


def test_signed_peer_record_consumer_persists_verified_records(tmp_path):
    from omega.federation_gossipsub import FederationGossipBus, GossipReplayJournal

    key, value = _signed_native_record()
    payload = build_signed_peer_record_batch([{"key": key, "value": value}])
    stored = []
    persisted = trio.Event()

    class FakeSubscription:
        def __init__(self):
            self.sent = False

        async def get(self):
            if not self.sent:
                self.sent = True
                return SimpleNamespace(data=payload, from_id=b"gossip-source")
            await trio.sleep_forever()

    class FakeStore:
        def put(self, record_key, record_value):
            stored.append((record_key, record_value))
            persisted.set()

    bus = object.__new__(FederationGossipBus)
    bus.evidence_inbox = None
    bus.received_signed_peer_records = 0
    bus.rejected_signed_peer_records = 0
    bus.replayed_signed_peer_records = 0
    bus.replay_journal = GossipReplayJournal(tmp_path / "gossipsub-replay.sqlite3")

    async def scenario():
        async with trio.open_nursery() as nursery:
            nursery.start_soon(
                bus.consume_signed_peer_records_forever,
                FakeSubscription(),
                FakeStore(),
            )
            await persisted.wait()
            nursery.cancel_scope.cancel()

    trio.run(scenario)
    assert stored == [(key, value)]
    assert bus.received_signed_peer_records == 1
    assert bus.rejected_signed_peer_records == 0
    assert bus.replayed_signed_peer_records == 0
    assert bus.replay_journal.status()["tracked_event_sources"] == 1


def test_signed_peer_record_replay_is_rejected_after_restart(tmp_path):
    import json
    from omega.federation_gossipsub import GossipReplayJournal

    key, value = _signed_native_record()
    payload = build_signed_peer_record_batch([{"key": key, "value": value}])
    event = json.loads(payload.decode("utf-8"))
    path = tmp_path / "gossipsub-replay.sqlite3"
    first = GossipReplayJournal(path)
    assert first.accept(event["event_id"], "forwarder-a", event["expires_at"])
    restarted = GossipReplayJournal(path)
    assert not restarted.accept(event["event_id"], "forwarder-a", event["expires_at"])
    assert restarted.accept(event["event_id"], "forwarder-b", event["expires_at"])




def test_native_only_signed_record_gossip_discovers_peer_without_libp2p_id():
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
    payload = build_signed_peer_record_batch([{"key": key, "value": value}], now=1000)
    entries = decode_signed_peer_record_batch(payload, now=1001)
    candidates = extract_native_endpoint_candidates(entries)
    assert len(candidates) == 1
    assert candidates[0]["peer_id"] == entries[0]["record"]["node_id"]
    assert candidates[0]["libp2p_peer_id"] is None
    assert candidates[0]["endpoints"][0]["transport"] == "http"


