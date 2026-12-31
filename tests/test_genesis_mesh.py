import json
import pytest
from omega.genesis_mesh import initialize_genesis, verify_genesis

def test_genesis_initializes_with_zero_peers_and_no_bootstrap(tmp_path):
    record = initialize_genesis(tmp_path / "state")
    assert verify_genesis(record)
    assert record["body"]["state"] == "AUTONOMOUS_READY"
    assert record["body"]["peer_count"] == 0
    assert record["body"]["bootstrap_required"] is False
    assert record["body"]["central_authority"] is False

def test_genesis_is_idempotent_and_preserves_identity(tmp_path):
    state = tmp_path / "state"
    first = initialize_genesis(state)
    second = initialize_genesis(state)
    assert first == second
    assert first["genesis_id"] == second["genesis_id"]
    assert first["public_key"] == second["public_key"]

def test_genesis_signature_detects_tampering(tmp_path):
    record = initialize_genesis(tmp_path / "state")
    record["body"]["peer_count"] = 1
    assert not verify_genesis(record)

def test_genesis_record_tampering_is_rejected_on_reload(tmp_path):
    state = tmp_path / "state"
    initialize_genesis(state)
    path = state / "genesis.json"
    record = json.loads(path.read_text())
    record["body"]["central_authority"] = True
    path.write_text(json.dumps(record))
    with pytest.raises(RuntimeError, match="GENESIS_RECORD_SIGNATURE_OR_IDENTITY_INVALID"):
        initialize_genesis(state)

def test_genesis_rejects_symlinked_record(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    target = tmp_path / "target.json"
    target.write_text("{}")
    (state / "genesis.json").symlink_to(target)
    with pytest.raises(RuntimeError, match="GENESIS_RECORD_MUST_NOT_BE_SYMLINK"):
        initialize_genesis(state)
