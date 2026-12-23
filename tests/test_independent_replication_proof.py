import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from omega.independent_source_loss_proof import (
    DOMAIN, _canonical, _libp2p_peer_id_from_ed25519_public_key, verify_document,
)


def _attestation(role, operator, seed, binding):
    key = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    public = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    peer = _libp2p_peer_id_from_ed25519_public_key(public)
    value = {
        "schema": "iaogpt-independent-operator-attestation",
        "version": 2,
        "operator_id": operator,
        "peer_id": peer,
        "event": (
            "source_unavailable_and_plaintext_recovered"
            if role == "source" else "replica_restarted_and_served"
        ),
        **binding,
        "observed_at": 1_800_000_000 + seed,
        "public_key": public.hex(),
    }
    if role == "source":
        value["recovered_plaintext_sha256"] = binding["expected_plaintext_sha256"]
    value["signature"] = key.sign(DOMAIN + _canonical(value)).hex()
    return value


def _proof():
    binding = {
        "challenge_id": "cycle-2026-12-23-001",
        "challenge_nonce": "a" * 64,
        "manifest_id": "b" * 64,
        "shard_sha256": "c" * 64,
        "expected_plaintext_sha256": "d" * 64,
    }
    source = _attestation("source", "operator-A", 11, binding)
    replica = _attestation("replica", "operator-B", 12, binding)
    return {
        "schema": "iaogpt-independent-source-loss-proof",
        "version": 2,
        **binding,
        "source_peer_id": source["peer_id"],
        "replica_peer_id": replica["peer_id"],
        "source_attestation": source,
        "replica_attestation": replica,
        "source_loss_recovery": {
            "source_was_unavailable": True,
            "replica_restarted": True,
            "manifest_and_ciphertext_fetched_from_replica": True,
            "recovered_plaintext_sha256": "d" * 64,
        },
    }


def test_accepts_two_distinct_operator_attestations_with_signed_recovery_digest():
    result = verify_document(_proof())
    assert result["result"] == "INDEPENDENT_SOURCE_LOSS_PROOF_VALID"
    assert result["recovered_plaintext_sha256"] == "d" * 64
    assert result["worldwide_autonomy_proven"] is False


def test_rejects_same_operator_attesting_both_independent_peers():
    proof = _proof()
    proof["replica_attestation"]["operator_id"] = "operator-A"
    key = Ed25519PrivateKey.from_private_bytes(bytes([12]) * 32)
    unsigned = {k: v for k, v in proof["replica_attestation"].items() if k != "signature"}
    proof["replica_attestation"]["signature"] = key.sign(DOMAIN + _canonical(unsigned)).hex()
    with pytest.raises(ValueError, match="INDEPENDENT_OPERATORS_REQUIRED"):
        verify_document(proof)


def test_rejects_tampered_replica_attestation():
    proof = _proof()
    proof["replica_attestation"]["shard_sha256"] = "e" * 64
    with pytest.raises(ValueError, match="REPLICA_ATTESTATION_BINDING_MISMATCH:shard_sha256"):
        verify_document(proof)


def test_rejects_claim_without_source_unavailability():
    proof = _proof()
    proof["source_loss_recovery"]["source_was_unavailable"] = False
    with pytest.raises(ValueError, match="SOURCE_UNAVAILABILITY_NOT_ATTESTED"):
        verify_document(proof)


def test_rejects_recovered_plaintext_digest_not_bound_by_source_signature():
    proof = _proof()
    proof["source_loss_recovery"]["recovered_plaintext_sha256"] = "e" * 64
    with pytest.raises(ValueError, match="RECOVERED_CONTENT_HASH_NOT_SIGNED"):
        verify_document(proof)


def test_rejects_tampered_expected_plaintext_hash():
    proof = _proof()
    proof["expected_plaintext_sha256"] = "e" * 64
    with pytest.raises(
        ValueError,
        match="SOURCE_ATTESTATION_BINDING_MISMATCH:expected_plaintext_sha256",
    ):
        verify_document(proof)


def test_rejects_same_peer_as_source_and_replica():
    proof = _proof()
    proof["replica_peer_id"] = proof["source_peer_id"]
    with pytest.raises(ValueError, match="INDEPENDENT_PEERS_REQUIRED"):
        verify_document(proof)



def test_rejects_public_key_not_bound_to_claimed_source_peer():
    proof = _proof()
    other = Ed25519PrivateKey.from_private_bytes(bytes([99]) * 32)
    public = other.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    att = proof["source_attestation"]
    att["public_key"] = public.hex()
    unsigned = {k: v for k, v in att.items() if k != "signature"}
    att["signature"] = other.sign(DOMAIN + _canonical(unsigned)).hex()
    with pytest.raises(ValueError, match="SOURCE_PUBLIC_KEY_PEER_ID_MISMATCH"):
        verify_document(proof)


def test_rejects_malformed_recovery_object():
    proof = _proof()
    proof["source_loss_recovery"] = []
    with pytest.raises(ValueError, match="SOURCE_LOSS_RECOVERY_MISSING"):
        verify_document(proof)
