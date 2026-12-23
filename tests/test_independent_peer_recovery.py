from __future__ import annotations

import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.independent_peer_recovery import (
    IndependentRecoveryProofStore, create_recovery_challenge,
    create_recovery_response, verify_recovery_response,
)


def test_independent_peer_recovers_hash_verified_shard_and_persists_signed_proof(tmp_path):
    requester = Ed25519PrivateKey.generate()
    source = "source-peer-000000000000"
    requester_id = "requester-peer-000000000000"
    replica_id = "replica-peer-000000000000"
    ciphertext = b"durable encrypted shard from independent replica"
    digest = hashlib.sha256(ciphertext).hexdigest()
    manifest_id = hashlib.sha256(b"manifest").hexdigest()
    challenge = create_recovery_challenge(
        requester, requester_peer_id=requester_id, source_peer_id=source,
        manifest_id=manifest_id, shard_index=0, shard_sha256=digest,
        source_unreachable_observed=True, now=1000,
    )
    responder = Ed25519PrivateKey.generate()
    response = create_recovery_response(
        responder, challenge,
        requester_public_key=requester.public_key().public_bytes_raw(),
        responder_peer_id=replica_id, ciphertext=ciphertext, now=1010,
    )
    recovered = verify_recovery_response(
        challenge, response,
        expected_requester_public_key=requester.public_key().public_bytes_raw(),
        expected_responder_public_key=responder.public_key().public_bytes_raw(),
        expected_requester_peer_id=requester_id,
        expected_responder_peer_id=replica_id, now=1010,
    )
    assert recovered == ciphertext
    store = IndependentRecoveryProofStore(tmp_path / "peer-ledger.sqlite3")
    result = store.record(
        challenge, response, requester_key=requester,
        expected_responder_public_key=responder.public_key().public_bytes_raw(),
        expected_responder_peer_id=replica_id, now=1010,
    )
    assert result["verified"] is True
    assert result["ciphertext"] == ciphertext
    assert store.verified_count() == 1


def test_recovery_rejects_source_as_its_own_replica_and_tampering():
    requester = Ed25519PrivateKey.generate()
    ciphertext = b"replica data"
    challenge = create_recovery_challenge(
        requester, requester_peer_id="requester-peer", source_peer_id="source-peer",
        manifest_id=hashlib.sha256(b"m").hexdigest(), shard_index=0,
        shard_sha256=hashlib.sha256(ciphertext).hexdigest(),
        source_unreachable_observed=True, now=2000,
    )
    responder = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="IAO_RECOVERY_REPLICA_INVALID"):
        create_recovery_response(
            responder, challenge,
            requester_public_key=requester.public_key().public_bytes_raw(),
            responder_peer_id="source-peer", ciphertext=ciphertext, now=2010,
        )
    response = create_recovery_response(
        responder, challenge,
        requester_public_key=requester.public_key().public_bytes_raw(),
        responder_peer_id="independent-peer", ciphertext=ciphertext, now=2010,
    )
    response["ciphertext_b64"] = "dGFtcGVyZWQ="
    with pytest.raises(ValueError, match="IAO_RECOVERY_RESPONSE_UNTRUSTED"):
        verify_recovery_response(
            challenge, response,
            expected_requester_public_key=requester.public_key().public_bytes_raw(),
            expected_responder_public_key=responder.public_key().public_bytes_raw(),
            expected_requester_peer_id="requester-peer",
            expected_responder_peer_id="independent-peer", now=2010,
        )


def test_recovery_challenge_requires_source_loss_observation():
    key = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="IAO_RECOVERY_CHALLENGE_INVALID"):
        create_recovery_challenge(
            key, requester_peer_id="requester", source_peer_id="source",
            manifest_id=hashlib.sha256(b"m").hexdigest(), shard_index=0,
            shard_sha256=hashlib.sha256(b"x").hexdigest(),
            source_unreachable_observed=False, now=3000,
        )
