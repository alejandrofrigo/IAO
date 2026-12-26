import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.independent_source_loss_proof import (
    _libp2p_peer_id_from_ed25519_public_key,
    create_operator_attestation, verify_document,
)


def _key(seed):
    return Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)


def _attestation(role, node_seed, operator_seed, binding, observed_at):
    peer_key = _key(node_seed)
    operator_key = _key(operator_seed)
    peer_id = _libp2p_peer_id_from_ed25519_public_key(
        peer_key.public_key().public_bytes_raw()
    )
    return create_operator_attestation(
        role,
        peer_key=peer_key,
        operator_key=operator_key,
        peer_id=peer_id,
        binding=binding,
        observed_at=observed_at,
        recovered_plaintext_sha256=(
            binding["expected_plaintext_sha256"] if role == "source" else None
        ),
    )


def _proof():
    binding = {
        "challenge_id": "cycle-2026-12-23-001",
        "challenge_nonce": "a" * 64,
        "manifest_id": "b" * 64,
        "shard_sha256": "c" * 64,
        "expected_plaintext_sha256": "d" * 64,
    }
    source = _attestation("source", 11, 31, binding, 1_800_000_100)
    replica = _attestation("replica", 12, 32, binding, 1_800_000_000)
    return {
        "schema": "iaogpt-independent-source-loss-proof",
        "version": 3,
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


def test_accepts_two_distinct_dual_signed_operator_control_keys():
    result = verify_document(_proof(), now=1_800_000_200)
    assert result["result"] == "INDEPENDENT_SOURCE_LOSS_PROOF_VALID"
    assert result["recovered_plaintext_sha256"] == "d" * 64
    assert result["source_operator_control_key_id"] != result["replica_operator_control_key_id"]
    assert result["operator_identity_scope"] == (
        "DISTINCT_CRYPTOGRAPHIC_CONTROL_KEYS_NOT_HUMAN_IDENTITY_UNIQUENESS"
    )
    assert result["worldwide_autonomy_proven"] is False


def test_rejects_same_operator_control_key_attesting_both_peers():
    proof = _proof()
    proof["replica_attestation"] = _attestation(
        "replica", 12, 31,
        {key: proof[key] for key in (
            "challenge_id", "challenge_nonce", "manifest_id",
            "shard_sha256", "expected_plaintext_sha256",
        )},
        1_800_000_000,
    )
    with pytest.raises(ValueError, match="INDEPENDENT_OPERATOR_CONTROL_KEYS_REQUIRED"):
        verify_document(proof, now=1_800_000_200)


def test_rejects_tampered_replica_attestation_binding():
    proof = _proof()
    proof["replica_attestation"]["shard_sha256"] = "e" * 64
    with pytest.raises(ValueError, match="REPLICA_ATTESTATION_BINDING_MISMATCH:shard_sha256"):
        verify_document(proof, now=1_800_000_200)


def test_rejects_tampered_operator_control_signature():
    proof = _proof()
    proof["replica_attestation"]["operator_signature"] = "00" * 64
    with pytest.raises(ValueError, match="REPLICA_OPERATOR_CONTROL_SIGNATURE_INVALID"):
        verify_document(proof, now=1_800_000_200)


def test_rejects_operator_key_equal_to_peer_identity_key():
    peer_key = _key(11)
    peer_id = _libp2p_peer_id_from_ed25519_public_key(
        peer_key.public_key().public_bytes_raw()
    )
    binding = {
        "challenge_id": "cycle-001",
        "challenge_nonce": "a" * 64,
        "manifest_id": "b" * 64,
        "shard_sha256": "c" * 64,
        "expected_plaintext_sha256": "d" * 64,
    }
    with pytest.raises(ValueError, match="OPERATOR_CONTROL_KEY_MUST_DIFFER_FROM_PEER_KEY"):
        create_operator_attestation(
            "source", peer_key=peer_key, operator_key=peer_key,
            peer_id=peer_id, binding=binding, observed_at=1_800_000_000,
            recovered_plaintext_sha256="d" * 64,
        )


def test_rejects_replica_attestation_with_later_timestamp_than_source_recovery():
    proof = _proof()
    proof["replica_attestation"] = _attestation(
        "replica", 12, 32,
        {key: proof[key] for key in (
            "challenge_id", "challenge_nonce", "manifest_id",
            "shard_sha256", "expected_plaintext_sha256",
        )},
        1_800_000_200,
    )
    with pytest.raises(ValueError, match="REPLICA_RESTART_MUST_PRECEDE_SOURCE_RECOVERY"):
        verify_document(proof, now=1_800_000_200)


def test_rejects_claim_without_source_unavailability():
    proof = _proof()
    proof["source_loss_recovery"]["source_was_unavailable"] = False
    with pytest.raises(ValueError, match="SOURCE_UNAVAILABILITY_NOT_ATTESTED"):
        verify_document(proof, now=1_800_000_200)


def test_rejects_recovered_plaintext_digest_not_bound_by_source_signature():
    proof = _proof()
    proof["source_loss_recovery"]["recovered_plaintext_sha256"] = "e" * 64
    with pytest.raises(ValueError, match="RECOVERED_CONTENT_HASH_NOT_SIGNED"):
        verify_document(proof, now=1_800_000_200)


def test_rejects_tampered_expected_plaintext_hash():
    proof = _proof()
    proof["expected_plaintext_sha256"] = "e" * 64
    with pytest.raises(
        ValueError,
        match="SOURCE_ATTESTATION_BINDING_MISMATCH:expected_plaintext_sha256",
    ):
        verify_document(proof, now=1_800_000_200)


def test_rejects_same_peer_as_source_and_replica():
    proof = _proof()
    proof["replica_peer_id"] = proof["source_peer_id"]
    with pytest.raises(ValueError, match="INDEPENDENT_PEERS_REQUIRED"):
        verify_document(proof, now=1_800_000_200)


def test_rejects_public_key_not_bound_to_claimed_source_peer():
    proof = _proof()
    other = _key(99)
    operator = _key(31)
    att = create_operator_attestation(
        "source", peer_key=other, operator_key=operator,
        peer_id=_libp2p_peer_id_from_ed25519_public_key(other.public_key().public_bytes_raw()),
        binding={key: proof[key] for key in (
            "challenge_id", "challenge_nonce", "manifest_id",
            "shard_sha256", "expected_plaintext_sha256",
        )},
        observed_at=1_800_000_100,
        recovered_plaintext_sha256="d" * 64,
    )
    proof["source_attestation"] = att
    with pytest.raises(ValueError, match="SOURCE_PEER_ID_MISMATCH"):
        verify_document(proof, now=1_800_000_200)


def test_rejects_malformed_recovery_object():
    proof = _proof()
    proof["source_loss_recovery"] = []
    with pytest.raises(ValueError, match="SOURCE_LOSS_RECOVERY_MISSING"):
        verify_document(proof, now=1_800_000_200)


def test_rejects_legacy_v2_proof_schema():
    proof = _proof()
    proof["version"] = 2
    with pytest.raises(ValueError, match="PROOF_SCHEMA_INVALID"):
        verify_document(proof, now=1_800_000_200)


def test_rejects_stale_operator_attestation():
    proof = _proof()
    binding = {key: proof[key] for key in (
        "challenge_id", "challenge_nonce", "manifest_id",
        "shard_sha256", "expected_plaintext_sha256",
    )}
    proof["source_attestation"] = _attestation(
        "source", 11, 31, binding, 1_700_000_000,
    )
    proof["replica_attestation"] = _attestation(
        "replica", 12, 32, binding, 1_699_999_999,
    )
    with pytest.raises(ValueError, match="SOURCE_OPERATOR_ATTESTATION_STALE_OR_FUTURE"):
        verify_document(proof, now=1_800_000_200)


def test_rejects_future_operator_attestation():
    proof = _proof()
    binding = {key: proof[key] for key in (
        "challenge_id", "challenge_nonce", "manifest_id",
        "shard_sha256", "expected_plaintext_sha256",
    )}
    proof["source_attestation"] = _attestation(
        "source", 11, 31, binding, 1_800_001_000,
    )
    with pytest.raises(ValueError, match="SOURCE_OPERATOR_ATTESTATION_STALE_OR_FUTURE"):
        verify_document(proof, now=1_800_000_200)


def test_rejects_operator_control_key_reused_as_the_other_peers_node_key():
    proof = _proof()
    binding = {key: proof[key] for key in (
        "challenge_id", "challenge_nonce", "manifest_id",
        "shard_sha256", "expected_plaintext_sha256",
    )}
    proof["source_attestation"] = _attestation(
        "source", 11, 12, binding, 1_800_000_100,
    )
    with pytest.raises(
        ValueError,
        match="OPERATOR_CONTROL_KEY_MUST_BE_DISTINCT_FROM_ALL_PEER_KEYS",
    ):
        verify_document(proof, now=1_800_000_200)
