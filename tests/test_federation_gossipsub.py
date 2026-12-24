from types import SimpleNamespace

from omega.federation_gossipsub import (
    MAX_CANDIDATES,
    MAX_EVENT_TTL_SECONDS,
    GossipReplayJournal,
    decode_candidate_event,
    TOPIC,
    build_candidate_batch,
    decode_candidate_batch,
    validate_candidate_message,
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



def test_candidate_event_decoder_returns_content_addressed_expiry():
    payload = build_candidate_batch([_record()], now=1000)
    event = decode_candidate_event(payload, now=1001)
    assert event is not None
    assert len(event["event_id"]) == 64
    assert event["expires_at"] == 1000 + MAX_EVENT_TTL_SECONDS


def test_gossip_replay_journal_persists_and_bounds_forwarder_replays(tmp_path):
    path = tmp_path / "gossipsub-replay.sqlite3"
    journal = GossipReplayJournal(path)
    event_id = "a" * 64
    assert journal.accept(event_id, "peer-a", 1200, now=1000)
    assert not journal.accept(event_id, "peer-a", 1200, now=1001)

    # A bounded number of independent forwarding peers may contribute source
    # provenance, but repeated copies from any one forwarder are rejected.
    for index in range(2, 9):
        assert journal.accept(event_id, f"peer-{index}", 1200, now=1001)
    assert not journal.accept(event_id, "peer-9", 1200, now=1001)
    assert journal.status() == {"tracked_event_sources": 8, "tracked_events": 1}

    restarted = GossipReplayJournal(path)
    assert not restarted.accept(event_id, "peer-a", 1200, now=1002)


def test_gossip_replay_journal_expires_old_entries_and_rejects_invalid_ids(tmp_path):
    journal = GossipReplayJournal(tmp_path / "gossipsub-replay.sqlite3")
    assert not journal.accept("not-a-digest", "peer-a", 1200, now=1000)
    event_id = "b" * 64
    assert journal.accept(event_id, "peer-a", 1001, now=1000)
    assert not journal.accept("c" * 64, "peer-a", 1001, now=1002)
    assert journal.accept("c" * 64, "peer-a", 1300, now=1002)
    assert journal.status() == {"tracked_event_sources": 1, "tracked_events": 1}
