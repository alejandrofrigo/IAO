import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from omega.independent_source_loss_cycle import verify_source_loss_proof_inbox
from omega.independent_source_loss_proof import (
    DOMAIN, _canonical, _libp2p_peer_id_from_ed25519_public_key,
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
        "challenge_id": "cycle-001",
        "challenge_nonce": "a" * 64,
        "manifest_id": "b" * 64,
        "shard_sha256": "c" * 64,
        "expected_plaintext_sha256": "d" * 64,
    }
    source = _attestation("source", "operator-A", 21, binding)
    replica = _attestation("replica", "operator-B", 22, binding)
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


def test_missing_proof_inbox_is_a_neutral_cycle_result(tmp_path):
    result = verify_source_loss_proof_inbox(tmp_path / "not-created")
    assert result["status"] == "NO_OPERATOR_PROOFS_SUBMITTED"
    assert result["verified"] == 0
    assert result["rejected"] == 0


def test_cycle_verifies_two_operator_source_loss_proof(tmp_path):
    inbox = tmp_path / "source-loss-proof-inbox"
    inbox.mkdir()
    (inbox / "proof.json").write_text(json.dumps(_proof()), encoding="utf-8")
    result = verify_source_loss_proof_inbox(inbox)
    assert result["status"] == "OPERATOR_SOURCE_LOSS_PROOFS_VERIFIED"
    assert result["verified"] == 1
    assert result["proofs"][0]["status"] == "VERIFIED"


def test_cycle_rejects_unsigned_recovery_digest_mutation(tmp_path):
    inbox = tmp_path / "source-loss-proof-inbox"
    inbox.mkdir()
    proof = _proof()
    proof["source_loss_recovery"]["recovered_plaintext_sha256"] = "e" * 64
    (inbox / "tampered.json").write_text(json.dumps(proof), encoding="utf-8")
    result = verify_source_loss_proof_inbox(inbox)
    assert result["status"] == "OPERATOR_PROOFS_REJECTED"
    assert result["verified"] == 0
    assert result["rejected"] == 1
    assert result["proofs"][0]["reason"] == "RECOVERED_CONTENT_HASH_NOT_SIGNED"


def test_cycle_refuses_symlink_inbox(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)
    result = verify_source_loss_proof_inbox(link)
    assert result["status"] == "BLOCKED_INBOX_PATH_INVALID"
