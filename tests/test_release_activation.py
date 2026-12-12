from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from omega.federation_identity import load_or_create_key
from omega.peer_promotion import PeerPromotionCoordinator, TRUST_SCHEMA
from omega.release_activation import ReleaseActivationSupervisor
from omega.repair_stager import CodeRepairStager


def _prepare_promoted_release(tmp_path: Path, *, state_dir: Path | None = None, value: int = 2):
    state = state_dir or (tmp_path / "state")
    workspace = tmp_path / f"repair-workspace-{value}"
    target = workspace / "omega/tools/fix.py"
    target.parent.mkdir(parents=True)
    target.write_text("VALUE = 1\n", encoding="utf-8")
    before = hashlib.sha256(target.read_bytes()).hexdigest()
    staged = CodeRepairStager(workspace).stage({"files": {
        "omega/tools/fix.py": {"expected_sha256": before, "content": f"VALUE = {value}\n"}
    }})
    coordinator = PeerPromotionCoordinator(state, workspace, quorum=2)
    peers = []
    for _ in range(2):
        key = load_or_create_key(state / f"peer-{_}.key")
        public = key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        peer_id = hashlib.sha256(public).hexdigest()[:16]
        peers.append((key, public, peer_id))
    coordinator.trust_file.parent.mkdir(parents=True, exist_ok=True)
    coordinator.trust_file.write_text(json.dumps({
        "schema": TRUST_SCHEMA,
        "peers": [{"node_id": peer_id, "public_key": public.hex(), "enabled": True}
                  for _, public, peer_id in peers],
    }), encoding="utf-8")
    manifest = coordinator.build_manifest(staged["repair_id"])
    for key, _public, peer_id in peers:
        evidence = {
            "schema": "IAOGPT_ISOLATED_TEST_RESULT_V1",
            "manifest_digest": manifest["manifest_digest"],
            "suite": "isolated-test",
            "image": "iao-repair-test:test",
            "container_network": "none",
            "root_filesystem": "read_only",
            "capabilities": "dropped_all",
            "timeout_seconds": 60,
            "duration_seconds": 1.0,
            "exit_code": 0,
            "output": "tests passed",
            "validation": "VALID",
            "completed_at": __import__("time").time(),
        }
        receipt = PeerPromotionCoordinator.create_test_receipt(evidence, key)
        attestation = coordinator.create_attestation(
            manifest["manifest_digest"], key, test_suite="isolated-test",
            test_result_digest=receipt["result_digest"], test_receipt=receipt,
        )
        (coordinator.inbox / f"{manifest['manifest_digest']}-{peer_id}.json").write_text(
            json.dumps(attestation), encoding="utf-8"
        )
    promoted = coordinator.promote(staged["repair_id"])
    return state, Path(promoted["release_path"])


def test_activation_switches_pointer_only_after_signed_release_verification(tmp_path):
    state, release = _prepare_promoted_release(tmp_path)
    supervisor = ReleaseActivationSupervisor(state)
    result = supervisor.activate(
        release, health_command=["python", "-c", "import os; assert os.path.isdir(os.environ['IAO_ACTIVE_RELEASE'])"]
    )
    assert result["status"] == "HEALTHY_POINTER_SWITCH"
    assert (state / "federation" / "active-release").resolve() == release


def test_failed_health_check_restores_previous_release(tmp_path):
    state, release_a = _prepare_promoted_release(tmp_path, value=2)
    _state_b, release_b = _prepare_promoted_release(tmp_path, state_dir=state, value=3)
    supervisor = ReleaseActivationSupervisor(state)
    first = supervisor.activate(release_a, health_command=["python", "-c", "raise SystemExit(0)"])
    assert first["status"] == "HEALTHY_POINTER_SWITCH"
    second = supervisor.activate(release_b, health_command=["python", "-c", "raise SystemExit(7)"])
    assert second["status"] == "ROLLED_BACK"
    assert (state / "federation" / "active-release").resolve() == release_a


def test_activation_rejects_unsigned_or_tampered_release(tmp_path):
    state, release = _prepare_promoted_release(tmp_path)
    target = release / "omega/tools/fix.py"
    target.chmod(0o600)
    target.write_text("VALUE = 999\n", encoding="utf-8")
    supervisor = ReleaseActivationSupervisor(state)
    import pytest
    with pytest.raises(Exception, match="RELEASE_FILE_DIGEST_MISMATCH"):
        supervisor.activate(release, health_command=["python", "-c", "raise SystemExit(0)"])
