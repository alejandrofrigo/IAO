from __future__ import annotations

import json
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.independent_source_loss_proof import (
    _libp2p_peer_id_from_ed25519_public_key,
    create_operator_attestation,
    verify_document,
)
from tools.iao_assemble_independent_source_loss_proof import main


def _key(seed):
    return Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)


def _attestations():
    now = int(time.time())
    binding = {
        "challenge_id": "cycle-assembly-001",
        "challenge_nonce": "a" * 64,
        "manifest_id": "b" * 64,
        "shard_sha256": "c" * 64,
        "expected_plaintext_sha256": "d" * 64,
    }
    source_key, replica_key = _key(81), _key(82)
    source = create_operator_attestation(
        "source", peer_key=source_key, operator_key=_key(91),
        peer_id=_libp2p_peer_id_from_ed25519_public_key(
            source_key.public_key().public_bytes_raw()
        ),
        binding=binding, observed_at=now,
        recovered_plaintext_sha256="d" * 64,
    )
    replica = create_operator_attestation(
        "replica", peer_key=replica_key, operator_key=_key(92),
        peer_id=_libp2p_peer_id_from_ed25519_public_key(
            replica_key.public_key().public_bytes_raw()
        ),
        binding=binding, observed_at=now - 1,
    )
    return source, replica


def test_assembler_creates_offline_verifiable_proof(tmp_path, capsys):
    source, replica = _attestations()
    source_file, replica_file = tmp_path / "source.json", tmp_path / "replica.json"
    output = tmp_path / "proof.json"
    source_file.write_text(json.dumps(source), encoding="utf-8")
    replica_file.write_text(json.dumps(replica), encoding="utf-8")
    assert main([
        "--source-attestation", str(source_file),
        "--replica-attestation", str(replica_file),
        "--output", str(output),
    ]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["result"] == "SOURCE_LOSS_PROOF_ASSEMBLED_AND_SIGNATURES_VERIFIED"
    assert report["physical_event_independently_verified"] is False
    proof = json.loads(output.read_text(encoding="utf-8"))
    verified = verify_document(proof, now=int(time.time()))
    assert verified["result"] == "INDEPENDENT_SOURCE_LOSS_PROOF_VALID"
    assert output.stat().st_mode & 0o777 == 0o600


def test_assembler_rejects_different_challenge_bindings(tmp_path, capsys):
    source, replica = _attestations()
    replica["challenge_id"] = "different"
    source_file, replica_file = tmp_path / "source.json", tmp_path / "replica.json"
    source_file.write_text(json.dumps(source), encoding="utf-8")
    replica_file.write_text(json.dumps(replica), encoding="utf-8")
    assert main([
        "--source-attestation", str(source_file),
        "--replica-attestation", str(replica_file),
        "--output", str(tmp_path / "proof.json"),
    ]) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["reason"] == "ATTESTATION_BINDING_MISMATCH"


def test_assembler_rejects_invalid_signature(tmp_path, capsys):
    source, replica = _attestations()
    replica["signature"] = "00" * 64
    source_file, replica_file = tmp_path / "source.json", tmp_path / "replica.json"
    source_file.write_text(json.dumps(source), encoding="utf-8")
    replica_file.write_text(json.dumps(replica), encoding="utf-8")
    assert main([
        "--source-attestation", str(source_file),
        "--replica-attestation", str(replica_file),
        "--output", str(tmp_path / "proof.json"),
    ]) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["reason"] == "REPLICA_SIGNATURE_INVALID"
    assert not (tmp_path / "proof.json").exists()
