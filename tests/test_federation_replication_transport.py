from __future__ import annotations

import hashlib
import json
import secrets
import time

import trio

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from omega.federation_crypto import open_message, public_encryption_key, seal_message
from omega.federation_replication import ReplicationJournal
from omega.federation_replication_transport import (
    ACK_DOMAIN,
    IDENTITY_DOMAIN,
    REPLICATION_CAPABILITY,
    enqueue_encrypted_event,
    make_replication_stream_handler,
    run_replication_transport_cycle,
)
from omega.sovereign_peer_cycle import (
    SovereignPeerLedger,
    canonical,
    create_consent_acceptance,
    create_consent_offer,
    identity,
)


PEER_A = "peer-operator-A-0001"
PEER_B = "peer-operator-B-0001"


def raw_public(key):
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def admit_both_sides(tmp_path, key_a, key_b):
    ledger_a = SovereignPeerLedger(tmp_path / "a.sqlite3")
    ledger_b = SovereignPeerLedger(tmp_path / "b.sqlite3")
    offer_a = create_consent_offer(
        key_a, sender_peer_id=PEER_A, recipient_peer_id=PEER_B,
        capabilities=[REPLICATION_CAPABILITY],
    )
    accept_b = create_consent_acceptance(key_b, offer_a, responder_peer_id=PEER_B)
    ledger_a.admit(
        offer_a, accept_b, local_peer_id=PEER_A, remote_peer_id=PEER_B,
    )
    offer_b = create_consent_offer(
        key_b, sender_peer_id=PEER_B, recipient_peer_id=PEER_A,
        capabilities=[REPLICATION_CAPABILITY],
    )
    accept_a = create_consent_acceptance(key_a, offer_b, responder_peer_id=PEER_A)
    ledger_a.admit_remote_offer(
        offer_b, accept_a, local_peer_id=PEER_A, remote_peer_id=PEER_B,
    )
    ledger_b.admit(
        offer_b, accept_a, local_peer_id=PEER_B, remote_peer_id=PEER_A,
    )
    ledger_b.admit_remote_offer(
        offer_a, accept_b, local_peer_id=PEER_B, remote_peer_id=PEER_A,
    )
    return ledger_a, ledger_b


def test_enqueue_seals_payload_to_recipient_and_binds_both_application_identities(tmp_path):
    key_a, key_b = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    box_b = X25519PrivateKey.generate()
    journal = ReplicationJournal(tmp_path / "rep.sqlite")
    event_id = "1" * 32
    result = enqueue_encrypted_event(
        journal, transport_peer_id=PEER_B,
        sender_node_id=identity(key_a)[0], recipient_node_id=identity(key_b)[0],
        recipient_encryption_public_key=public_encryption_key(box_b),
        sender_signing_key=key_a, payload={"kind": "replication.test", "value": 7},
        event_id=event_id,
    )
    assert result["state"] == "PENDING"
    queued = journal.lease_batch(PEER_B)[0]
    envelope = json.loads(queued["envelope"])
    assert envelope["from"] == identity(key_a)[0]
    assert envelope["to"] == identity(key_b)[0]
    plaintext = open_message(
        envelope, expected_sender_id=identity(key_a)[0],
        expected_recipient_id=identity(key_b)[0],
        sender_signing_public_key=raw_public(key_a),
        recipient_encryption_private_key=box_b,
    )
    assert json.loads(plaintext)["payload"]["value"] == 7


def test_transport_worker_acknowledges_only_a_valid_remote_signature(tmp_path, monkeypatch):
    import omega.libp2p_federation as wire

    key_a, key_b = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    box_b = X25519PrivateKey.generate()
    ledger_a, _ = admit_both_sides(tmp_path, key_a, key_b)
    journal = ReplicationJournal(tmp_path / "outbox.sqlite3")
    event_id = "2" * 32
    enqueue_encrypted_event(
        journal, transport_peer_id=PEER_B,
        sender_node_id=identity(key_a)[0], recipient_node_id=identity(key_b)[0],
        recipient_encryption_public_key=public_encryption_key(box_b),
        sender_signing_key=key_a, payload={"kind": "test"}, event_id=event_id,
    )
    captured = {}

    class Stream:
        muxed_conn = type("Muxed", (), {"peer_id": PEER_B})()

        async def close(self):
            return None

    class Host:
        def get_id(self):
            return PEER_A

        async def new_stream(self, peer_id, protocols):
            assert str(peer_id) == PEER_B
            return Stream()

    async def write_frame(stream, value):
        captured["request"] = value

    async def read_frame(stream):
        request = captured["request"]
        if request["type"] == "replication.identity.request":
            now = int(time.time())
            identity_body = {
                "type": "replication.identity", "peer_id": PEER_B,
                "node_id": identity(key_b)[0], "public_key": raw_public(key_b).hex(),
                "encryption_public_key": public_encryption_key(box_b),
                "challenge": request["challenge"], "issued_at": now,
                "expires_at": now + 120,
            }
            return {
                **identity_body,
                "signature": key_b.sign(IDENTITY_DOMAIN + canonical(identity_body)).hex(),
            }
        envelope = request["envelope"]
        encoded = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode()
        body = {
            "type": "replication.ack", "event_id": event_id,
            "sender_peer_id": PEER_B, "recipient_peer_id": PEER_A,
            "envelope_sha256": hashlib.sha256(encoded).hexdigest(),
            "received_at": int(time.time()), "nonce": secrets.token_hex(32),
        }
        return {**body, "signature": key_b.sign(ACK_DOMAIN + canonical(body)).hex()}

    monkeypatch.setattr(wire, "_write_frame", write_frame)
    monkeypatch.setattr(wire, "_read_frame", read_frame)
    async def run_cycle():
        return await run_replication_transport_cycle(
            Host(), local_node_id=identity(key_a)[0], signing_key=key_a,
            journal=journal, peer_ledger=ledger_a, peers={PEER_B: PEER_B},
            consent=True, max_peers=1, max_events_per_peer=1,
        )

    result = trio.run(run_cycle)
    assert result["delivered"] == 1
    assert journal.status()["outbox"]["ACKED"] == 1
    assert journal.status()["verified_remote_signed_receipts"] == 1
    with journal._connect() as db:
        stored = db.execute(
            "SELECT peer_id,receipt_json FROM replication_signed_receipts WHERE event_id=?",
            (event_id,),
        ).fetchone()
    assert stored["peer_id"] == PEER_B
    persisted_receipt = json.loads(stored["receipt_json"])
    assert persisted_receipt["signature"]


def test_inbound_handler_decrypts_persists_and_signs_receipt(tmp_path, monkeypatch):
    import omega.libp2p_federation as wire

    key_a, key_b = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    box_b = X25519PrivateKey.generate()
    _, ledger_b = admit_both_sides(tmp_path, key_a, key_b)
    journal = ReplicationJournal(tmp_path / "inbox.sqlite3")
    event_id = "3" * 32
    envelope = seal_message(
        canonical({"event_id": event_id, "payload": {"kind": "persist-me"}}),
        sender_id=identity(key_a)[0], recipient_id=identity(key_b)[0],
        recipient_encryption_public_key=public_encryption_key(box_b),
        sender_signing_key=key_a, message_id=event_id,
    )
    captured = {}

    class Stream:
        muxed_conn = type("Muxed", (), {"peer_id": PEER_A})()

        async def close(self):
            return None

    stream = Stream()
    async def read_frame(_stream):
        return {"type": "replication.envelope", "envelope": envelope}

    async def write_frame(_stream, value):
        captured["receipt"] = value

    monkeypatch.setattr(wire, "_read_frame", read_frame)
    monkeypatch.setattr(wire, "_write_frame", write_frame)
    host = type("Host", (), {"get_id": lambda self: PEER_B})()
    handler = make_replication_stream_handler(
        host, key_b, box_b, journal, ledger_b, consent=True,
    )
    trio.run(handler, stream)
    receipt = captured["receipt"]
    body = {k: v for k, v in receipt.items() if k != "signature"}
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    Ed25519PublicKey.from_public_bytes(raw_public(key_b)).verify(
        bytes.fromhex(receipt["signature"]), ACK_DOMAIN + canonical(body),
    )
    with journal._connect() as db:
        row = db.execute(
            "SELECT peer_id,digest,payload FROM replication_inbox WHERE event_id=?",
            (event_id,),
        ).fetchone()
    assert row["peer_id"] == PEER_A
    assert json.loads(bytes(row["payload"]))["payload"]["kind"] == "persist-me"


def test_disconnected_peer_retry_keeps_event_pending_and_reclaimable(tmp_path):
    now = [1000.0]
    journal = ReplicationJournal(tmp_path / "retry.sqlite3", clock=lambda: now[0])
    # Valid E2E-shaped envelope, addressed to the admitted recipient node ID.
    event_id = "4" * 32
    envelope = json.dumps({
        "protocol": "iao-federation-e2e", "from": "a" * 64,
        "to": "b" * 64, "message_id": event_id,
    }).encode()
    journal.enqueue(PEER_B, envelope, event_id=event_id)
    lease = journal.lease_batch(PEER_B, lease_seconds=5)[0]
    deferred = journal.defer(
        PEER_B, event_id, lease["lease_token"], retryable=True,
    )
    assert deferred["state"] == "PENDING"
    now[0] += deferred["retry_after"] + 1
    assert journal.lease_batch(PEER_B)[0]["event_id"] == event_id

def test_libp2p_connection_value_error_keeps_outbox_event_pending(tmp_path):
    key_a, key_b = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    box_b = X25519PrivateKey.generate()
    ledger_a, _ = admit_both_sides(tmp_path, key_a, key_b)
    journal = ReplicationJournal(tmp_path / "offline.sqlite3")
    event_id = "5" * 32
    enqueue_encrypted_event(
        journal, transport_peer_id=PEER_B,
        sender_node_id=identity(key_a)[0], recipient_node_id=identity(key_b)[0],
        recipient_encryption_public_key=public_encryption_key(box_b),
        sender_signing_key=key_a, payload={"kind": "offline"}, event_id=event_id,
    )

    class Host:
        def get_id(self):
            return PEER_A

        async def new_stream(self, peer_id, protocols):
            raise ValueError("remote peer is offline")

    async def run_cycle():
        return await run_replication_transport_cycle(
            Host(), local_node_id=identity(key_a)[0], signing_key=key_a,
            journal=journal, peer_ledger=ledger_a, peers={PEER_B: PEER_B},
            consent=True, max_peers=1, max_events_per_peer=1,
        )

    result = trio.run(run_cycle)
    assert result["retry_scheduled"] == 1
    assert journal.pending_count(PEER_B) == 1
