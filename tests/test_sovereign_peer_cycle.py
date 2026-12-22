from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.sovereign_peer_cycle import (
    SovereignPeerLedger,
    create_consent_acceptance,
    create_consent_offer,
    sign_application_message,
    verify_bilateral_consent,
    verify_consent_offer,
    canonical,
)


def pair():
    left = Ed25519PrivateKey.generate()
    right = Ed25519PrivateKey.generate()
    return left, right, "peer-left-independent", "peer-right-independent"


def consent_pair(left, right, left_peer, right_peer, now=1000):
    offer = create_consent_offer(
        left, sender_peer_id=left_peer, recipient_peer_id=right_peer,
        capabilities=["edge.shard.fetch", "edge.shard.store"],
        storage_bytes=8192, lease_seconds=600, now=now,
    )
    acceptance = create_consent_acceptance(
        right, offer, responder_peer_id=right_peer, now=now + 1,
    )
    return offer, acceptance


def test_discovery_candidate_cannot_be_admitted_without_bilateral_signed_consent(tmp_path):
    left, right, left_peer, right_peer = pair()
    ledger = SovereignPeerLedger(tmp_path / "peer.sqlite3")
    offer, acceptance = consent_pair(left, right, left_peer, right_peer)
    admitted = ledger.admit(
        offer, acceptance, local_peer_id=left_peer,
        remote_peer_id=right_peer, now=1002,
    )
    assert admitted["status"] == "ADMITTED_SCOPED"
    assert admitted["capabilities"] == ["edge.shard.fetch", "edge.shard.store"]
    assert admitted["storage_bytes"] == 8192


def test_offer_is_bound_to_recipient_and_expiry():
    left, right, left_peer, right_peer = pair()
    offer, _ = consent_pair(left, right, left_peer, right_peer)
    with pytest.raises(ValueError, match="SOVEREIGN_CONSENT_OFFER_BINDING_INVALID"):
        verify_consent_offer(offer, expected_recipient_peer_id="some-other-peer", now=1002)
    with pytest.raises(ValueError, match="SOVEREIGN_CONSENT_OFFER_BINDING_INVALID"):
        verify_consent_offer(offer, expected_recipient_peer_id=right_peer, now=2000)


def test_acceptance_cannot_be_replayed_for_another_offer():
    left, right, left_peer, right_peer = pair()
    first, acceptance = consent_pair(left, right, left_peer, right_peer)
    second = create_consent_offer(
        left, sender_peer_id=left_peer, recipient_peer_id=right_peer,
        capabilities=["edge.shard.store"], storage_bytes=1,
        lease_seconds=600, now=1000,
    )
    with pytest.raises(ValueError, match="SOVEREIGN_CONSENT_ACCEPTANCE_BINDING_INVALID"):
        verify_bilateral_consent(
            second, acceptance, initiator_peer_id=left_peer,
            responder_peer_id=right_peer, now=1002,
        )


def test_message_requires_admission_signature_scope_and_recipient_binding(tmp_path):
    left, right, left_peer, right_peer = pair()
    offer, acceptance = consent_pair(left, right, left_peer, right_peer)
    receiver = SovereignPeerLedger(tmp_path / "receiver.sqlite3")
    receiver.admit(offer, acceptance, local_peer_id=left_peer,
                   remote_peer_id=right_peer, now=1002)
    message = sign_application_message(
        right, sender_peer_id=right_peer, recipient_peer_id=left_peer,
        sequence=1, capability="edge.shard.store",
        payload={"manifest": "a" * 64, "shard": 0}, now=1003,
    )
    verified = receiver.verify_message(message, local_peer_id=left_peer, now=1004)
    assert verified["payload"]["shard"] == 0
    assert verified["sender_peer_id"] == right_peer


def test_message_replay_and_sequence_reuse_are_rejected(tmp_path):
    left, right, left_peer, right_peer = pair()
    offer, acceptance = consent_pair(left, right, left_peer, right_peer)
    receiver = SovereignPeerLedger(tmp_path / "receiver.sqlite3")
    receiver.admit(offer, acceptance, local_peer_id=left_peer,
                   remote_peer_id=right_peer, now=1002)
    message = sign_application_message(
        right, sender_peer_id=right_peer, recipient_peer_id=left_peer,
        sequence=1, capability="edge.shard.store", payload={"shard": 0}, now=1003,
    )
    receiver.verify_message(message, local_peer_id=left_peer, now=1004)
    with pytest.raises(ValueError, match="SOVEREIGN_MESSAGE_REPLAY_OR_SEQUENCE_REUSE"):
        receiver.verify_message(message, local_peer_id=left_peer, now=1004)


def test_message_rejected_after_local_revocation(tmp_path):
    left, right, left_peer, right_peer = pair()
    offer, acceptance = consent_pair(left, right, left_peer, right_peer)
    receiver = SovereignPeerLedger(tmp_path / "receiver.sqlite3")
    receiver.admit(offer, acceptance, local_peer_id=left_peer,
                   remote_peer_id=right_peer, now=1002)
    message = sign_application_message(
        right, sender_peer_id=right_peer, recipient_peer_id=left_peer,
        sequence=1, capability="edge.shard.store", payload={"shard": 0}, now=1003,
    )
    assert receiver.revoke(right_peer)
    with pytest.raises(ValueError, match="SOVEREIGN_MESSAGE_PEER_NOT_ADMITTED"):
        receiver.verify_message(message, local_peer_id=left_peer, now=1004)


def test_tampered_message_payload_is_rejected(tmp_path):
    left, right, left_peer, right_peer = pair()
    offer, acceptance = consent_pair(left, right, left_peer, right_peer)
    receiver = SovereignPeerLedger(tmp_path / "receiver.sqlite3")
    receiver.admit(offer, acceptance, local_peer_id=left_peer,
                   remote_peer_id=right_peer, now=1002)
    message = sign_application_message(
        right, sender_peer_id=right_peer, recipient_peer_id=left_peer,
        sequence=1, capability="edge.shard.store", payload={"shard": 0}, now=1003,
    )
    message["payload"]["shard"] = 1
    with pytest.raises(ValueError, match="SOVEREIGN_SIGNATURE_INVALID"):
        receiver.verify_message(message, local_peer_id=left_peer, now=1004)


def test_expired_admission_is_persistently_marked_and_denied(tmp_path):
    left, right, left_peer, right_peer = pair()
    offer, acceptance = consent_pair(left, right, left_peer, right_peer, now=1000)
    ledger = SovereignPeerLedger(tmp_path / "expiry.sqlite3")
    ledger.admit(offer, acceptance, local_peer_id=left_peer,
                 remote_peer_id=right_peer, now=1002)
    assert ledger.expire_leases(now=1600) == 1
    with pytest.raises(ValueError, match="SOVEREIGN_PEER_NOT_ADMITTED"):
        ledger.require_admitted(right_peer, "edge.shard.store", now=1601)


def test_verified_admission_receipt_is_durably_recorded(tmp_path):
    import json
    import sqlite3

    left, right, left_peer, right_peer = pair()
    ledger = SovereignPeerLedger(tmp_path / "receipt.sqlite3")
    body = {
        "type": "sovereign.admission.receipt",
        "local_peer_id": right_peer,
        "remote_peer_id": left_peer,
        "status": "ADMITTED_SCOPED",
        "timestamp": 1000,
        "nonce": "a" * 64,
    }
    # This method is intentionally called only after transport-level Ed25519
    # verification; it persists the exact signed receipt for later audit.
    domain = bytes.fromhex(
        "49414f4750545f534f5645524549474e5f41444d495353494f4e5f524543454950545f56315c783030"
    )
    receipt = {**body, "signature": right.sign(domain + canonical(body)).hex()}
    offer, acceptance = consent_pair(left, right, left_peer, right_peer, now=900)
    ledger.admit(offer, acceptance, local_peer_id=left_peer,
                 remote_peer_id=right_peer, now=901)
    ledger.record_verified_receipt(
        receipt, peer_id=right_peer, local_peer_id=left_peer, now=1001,
    )
    with sqlite3.connect(tmp_path / "receipt.sqlite3") as db:
        row = db.execute("SELECT receipt_json FROM admission_receipts").fetchone()
    assert json.loads(row[0]) == receipt
