import base64

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.federated_execution import canonical_json, public_key_b64, ContractError
from omega.federated_fencing_ledger import SQLiteFencingLedger


def _decision(key, *, decision_id="d-1", token=1, epoch=3, revocation_epoch=2):
    body = {
        "kind": "fencing-decision",
        "decisionId": decision_id,
        "taskId": "task-a",
        "epoch": epoch,
        "fencingToken": token,
        "revocationEpoch": revocation_epoch,
    }
    return {
        "body": body,
        "publicKey": public_key_b64(key),
        "signature": base64.b64encode(key.sign(canonical_json(body))).decode("ascii"),
    }


def test_fencing_ledger_persists_monotonic_tokens_across_restart(tmp_path):
    key = Ed25519PrivateKey.generate()
    trusted = {public_key_b64(key)}
    path = tmp_path / "replica.sqlite3"
    first = SQLiteFencingLedger(path)
    first.accept(_decision(key, token=8), trusted_public_keys=trusted)

    restarted = SQLiteFencingLedger(path)
    with pytest.raises(ContractError, match="STALE_FENCING_DECISION"):
        restarted.accept(_decision(key, decision_id="older", token=7), trusted_public_keys=trusted)
    assert restarted.current("task-a")["envelope"]["body"]["fencingToken"] == 8


def test_fencing_ledger_exact_replay_is_idempotent_but_mutation_is_rejected(tmp_path):
    key = Ed25519PrivateKey.generate()
    trusted = {public_key_b64(key)}
    ledger = SQLiteFencingLedger(tmp_path / "replica.sqlite3")
    original = _decision(key, decision_id="stable", token=4)
    assert ledger.accept(original, trusted_public_keys=trusted)["duplicate"] is False
    assert ledger.accept(original, trusted_public_keys=trusted)["duplicate"] is True

    altered = _decision(key, decision_id="stable", token=5)
    with pytest.raises(ContractError, match="FENCING_DECISION_ID_CONFLICT"):
        ledger.accept(altered, trusted_public_keys=trusted)


def test_fencing_ledger_rejects_untrusted_or_tampered_decisions(tmp_path):
    key = Ed25519PrivateKey.generate()
    other = Ed25519PrivateKey.generate()
    ledger = SQLiteFencingLedger(tmp_path / "replica.sqlite3")
    decision = _decision(key)
    with pytest.raises(ContractError, match="FENCING_DECISION_SIGNER_UNTRUSTED"):
        ledger.accept(decision, trusted_public_keys={public_key_b64(other)})

    tampered = {**decision, "body": {**decision["body"], "fencingToken": 99}}
    with pytest.raises(ContractError, match="FENCING_DECISION_SIGNATURE_INVALID"):
        ledger.accept(tampered, trusted_public_keys={public_key_b64(key)})


def test_fencing_ledger_never_rolls_back_revocation_epoch(tmp_path):
    key = Ed25519PrivateKey.generate()
    trusted = {public_key_b64(key)}
    ledger = SQLiteFencingLedger(tmp_path / "replica.sqlite3")
    ledger.accept(_decision(key, token=2, revocation_epoch=5), trusted_public_keys=trusted)
    with pytest.raises(ContractError, match="STALE_REVOCATION_EPOCH"):
        ledger.accept(_decision(key, decision_id="rollback", token=3, revocation_epoch=4),
                      trusted_public_keys=trusted)
