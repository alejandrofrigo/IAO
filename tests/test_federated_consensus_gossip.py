from __future__ import annotations

import base64
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from omega.federated_consensus_gossip import (
    SQLiteConsensusGossipInbox,
    build_consensus_message,
    decode_consensus_message,
    validate_consensus_gossip_message,
)


def _signed_proposal():
    key = Ed25519PrivateKey.generate()
    body = {
        "kind": "proposal",
        "epoch": 2,
        "peerId": "validator-a",
        "height": 7,
        "view": 0,
        "proposalDigest": "a" * 64,
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    envelope = {
        "body": body,
        "publicKey": base64.b64encode(public).decode("ascii"),
        "signature": base64.b64encode(key.sign(canonical)).decode("ascii"),
    }
    return envelope


def test_consensus_gossip_builds_and_validates_signed_proposal_envelope():
    payload = build_consensus_message("proposal", _signed_proposal(), now=1000)
    assert payload is not None
    event = decode_consensus_message(payload, now=1001)
    assert event is not None
    assert event["message_type"] == "proposal"
    assert event["envelope"]["body"]["peerId"] == "validator-a"


def test_consensus_gossip_rejects_expired_tampered_and_mismatched_messages():
    envelope = _signed_proposal()
    payload = build_consensus_message("proposal", envelope, now=1000)
    assert payload is not None
    assert decode_consensus_message(payload, now=1181) is None
    event = json.loads(payload)
    event["envelope"]["body"]["proposalDigest"] = "b" * 64
    tampered = json.dumps(event, sort_keys=True, separators=(",", ":")).encode()
    assert decode_consensus_message(tampered, now=1001) is None
    assert build_consensus_message("vote", envelope, now=1000) is None


def test_consensus_gossip_requires_exact_signature_and_vote_phase():
    envelope = _signed_proposal()
    envelope["signature"] = base64.b64encode(b"x" * 64).decode("ascii")
    assert build_consensus_message("proposal", envelope, now=1000) is None
    key = Ed25519PrivateKey.generate()
    body = {
        "kind": "consensus-vote", "epoch": 2, "peerId": "validator-a",
        "height": 7, "view": 0, "phase": "UNKNOWN", "proposalDigest": "a" * 64,
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )
    bad_vote = {
        "body": body,
        "publicKey": base64.b64encode(public).decode("ascii"),
        "signature": base64.b64encode(key.sign(canonical)).decode("ascii"),
    }
    assert build_consensus_message("vote", bad_vote, now=1000) is None


def test_consensus_gossip_inbox_is_durable_and_deduplicates_replayed_events(tmp_path):
    payload = build_consensus_message("proposal", _signed_proposal(), now=1000)
    event = decode_consensus_message(payload, now=1001)
    inbox = SQLiteConsensusGossipInbox(tmp_path / "consensus-gossip.sqlite3")
    assert inbox.accept(event, transport_peer_id="transport-peer-a", now=1001)
    assert not inbox.accept(event, transport_peer_id="transport-peer-b", now=1001)
    pending = inbox.pending(now=1001)
    assert len(pending) == 1
    assert pending[0]["event_id"] == event["event_id"]
    assert pending[0]["transport_peer_id"] == "transport-peer-a"
    assert inbox.mark_processed(event["event_id"], now=1002)
    assert not inbox.mark_processed(event["event_id"], now=1002)
    assert inbox.pending(now=1002) == []
    assert inbox.status()["processed"] == 1


def test_consensus_gossip_pubsub_validator_requires_outer_transport_signature():
    payload = build_consensus_message("proposal", _signed_proposal(), now=1000)
    class Message:
        from_id = b"transport-peer"
        signature = b"pubsub-signature"
        data = payload
    assert validate_consensus_gossip_message(Message())
    Message.signature = b""
    assert not validate_consensus_gossip_message(Message())
