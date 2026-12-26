from __future__ import annotations

import json

from omega.federation_identity import load_or_create_key
from omega.operator_control_identity import load_or_create_operator_control_key
from tools.iao_sign_operator_attestation import main
from omega.independent_source_loss_proof import verify_document


def _args(state_dir, role, output):
    return [
        "--state-dir", str(state_dir),
        "--role", role,
        "--challenge-id", "cycle-test-001",
        "--challenge-nonce", "a" * 64,
        "--manifest-id", "b" * 64,
        "--shard-sha256", "c" * 64,
        "--expected-plaintext-sha256", "d" * 64,
        "--confirm-observation",
        "--observed-at", "1800000100",
        "--output", str(output),
    ]


def test_signer_uses_existing_peer_and_operator_keys_without_exporting_them(tmp_path, capsys):
    state = tmp_path / "peer-a"
    state.mkdir()
    peer_key = load_or_create_key(state / "federation-node-ed25519.key")
    operator_key = load_or_create_operator_control_key(state)
    output = tmp_path / "source-attestation.json"

    assert main(_args(state, "source", output) + [
        "--recovered-plaintext-sha256", "d" * 64,
    ]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["result"] == "ATTESTATION_CREATED"
    attestation = json.loads(output.read_text(encoding="utf-8"))
    assert attestation["public_key"] == peer_key.public_key().public_bytes_raw().hex()
    assert attestation["operator_public_key"] == operator_key.public_key().public_bytes_raw().hex()
    assert "private_key" not in attestation
    assert output.stat().st_mode & 0o777 == 0o600


def test_signer_refuses_to_create_a_new_peer_identity(tmp_path, capsys):
    state = tmp_path / "empty-peer"
    state.mkdir()
    load_or_create_operator_control_key(state)
    output = tmp_path / "attestation.json"
    assert main(_args(state, "replica", output)) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["reason"] == "REQUIRED_LOCAL_IDENTITY_KEY_MISSING_OR_UNSAFE"
    assert not output.exists()


def test_signer_refuses_overwriting_an_existing_attestation(tmp_path, capsys):
    state = tmp_path / "peer"
    state.mkdir()
    load_or_create_key(state / "federation-node-ed25519.key")
    load_or_create_operator_control_key(state)
    output = tmp_path / "attestation.json"
    output.write_text("preserve", encoding="utf-8")
    assert main(_args(state, "replica", output)) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["reason"] == "OUTPUT_FILE_ALREADY_EXISTS_OR_UNSAFE"
    assert output.read_text(encoding="utf-8") == "preserve"


def test_signer_requires_source_recovery_digest(tmp_path, capsys):
    state = tmp_path / "peer"
    state.mkdir()
    load_or_create_key(state / "federation-node-ed25519.key")
    load_or_create_operator_control_key(state)
    output = tmp_path / "attestation.json"
    assert main(_args(state, "source", output)) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["reason"] == "SOURCE_RECOVERED_CONTENT_HASH_INVALID"
    assert not output.exists()
