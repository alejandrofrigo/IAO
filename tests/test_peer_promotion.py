from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.peer_promotion import (
    PeerPromotionCoordinator,
    PromotionRejected,
    TRUST_SCHEMA,
    _node_id,
)
from omega.repair_stager import CodeRepairStager


def _peer_key_and_id():
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return key, public, _node_id(public)


def _signed_test_receipt(key, manifest_digest: str, suite: str, marker: str):
    evidence = {
        "schema": "IAOGPT_ISOLATED_TEST_RESULT_V1",
        "manifest_digest": manifest_digest,
        "suite": suite,
        "image": "iao-repair-test:test",
        "container_network": "none",
        "root_filesystem": "read_only",
        "capabilities": "dropped_all",
        "timeout_seconds": 60,
        "duration_seconds": 1.0,
        "exit_code": 0,
        "output": marker,
        "validation": "VALID",
        "completed_at": __import__("time").time(),
    }
    return PeerPromotionCoordinator.create_test_receipt(evidence, key)


def _prepare(tmp_path: Path, quorum: int = 2):
    state = tmp_path / "state"
    workspace = tmp_path / "repair-workspace"
    target = workspace / "omega/tools/fix.py"
    target.parent.mkdir(parents=True)
    target.write_text("VALUE = 1\n", encoding="utf-8")
    before = hashlib.sha256(target.read_bytes()).hexdigest()
    repair = CodeRepairStager(workspace).stage({"files": {
        "omega/tools/fix.py": {
            "expected_sha256": before,
            "content": "VALUE = 2\n",
        }
    }})
    coordinator = PeerPromotionCoordinator(state, workspace, quorum=quorum)
    peers = [_peer_key_and_id() for _ in range(quorum)]
    trust = {
        "schema": TRUST_SCHEMA,
        "peers": [
            {"node_id": peer_id, "public_key": public.hex(), "enabled": True}
            for _, public, peer_id in peers
        ],
    }
    coordinator.trust_file.parent.mkdir(parents=True, exist_ok=True)
    coordinator.trust_file.write_text(json.dumps(trust), encoding="utf-8")
    manifest = coordinator.build_manifest(repair["repair_id"])
    for key, _public, peer_id in peers:
        receipt = _signed_test_receipt(key, manifest["manifest_digest"],
                                       "isolated-peer-qualification-v1", peer_id)
        attestation = coordinator.create_attestation(
            manifest["manifest_digest"],
            key,
            test_suite="isolated-peer-qualification-v1",
            test_result_digest=receipt["result_digest"],
            test_receipt=receipt,
        )
        path = coordinator.inbox / f"{manifest['manifest_digest']}-{peer_id}.json"
        path.write_text(json.dumps(attestation), encoding="utf-8")
    return coordinator, repair["repair_id"], manifest, peers


def test_peer_quorum_promotes_immutable_local_release_and_recovers(tmp_path):
    coordinator, repair_id, manifest, peers = _prepare(tmp_path)
    result = coordinator.promote(repair_id)
    assert result["status"] == "PROMOTED_TO_IMMUTABLE_LOCAL_RELEASE"
    assert len(result["attesting_peers"]) == 2
    assert result["activation"] == "NOT_ACTIVATED_RUNNING_PROCESS_UNCHANGED"
    assert (Path(result["release_path"]) / "omega/tools/fix.py").read_text() == "VALUE = 2\n"
    assert coordinator.recovery_status()["status"] == "RECOVERY_READY"
    assert coordinator.promote(repair_id)["status"] == "ALREADY_PROMOTED"


def test_peer_quorum_fails_closed_without_trusted_peer_set(tmp_path):
    state = tmp_path / "state"
    workspace = tmp_path / "repair-workspace"
    target = workspace / "omega/tools/fix.py"
    target.parent.mkdir(parents=True)
    target.write_text("VALUE = 1\n")
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    repair = CodeRepairStager(workspace).stage({"files": {
        "omega/tools/fix.py": {"expected_sha256": digest, "content": "VALUE = 2\n"}
    }})
    coordinator = PeerPromotionCoordinator(state, workspace)
    with pytest.raises(PromotionRejected, match="LOCAL_PEER_TRUST_STORE_MISSING"):
        coordinator.promote(repair["repair_id"])


def test_peer_quorum_rejects_one_attestation_when_two_are_required(tmp_path):
    coordinator, repair_id, manifest, peers = _prepare(tmp_path)
    for path in coordinator.inbox.glob(manifest["manifest_digest"] + "-*.json"):
        if not path.name.endswith(peers[0][2] + ".json"):
            path.unlink()
    with pytest.raises(PromotionRejected, match="PEER_QUORUM_NOT_MET"):
        coordinator.promote(repair_id)


def test_peer_quorum_rejects_tampered_signature(tmp_path):
    coordinator, repair_id, manifest, _peers = _prepare(tmp_path)
    path = next(coordinator.inbox.glob(manifest["manifest_digest"] + "-*.json"))
    document = json.loads(path.read_text())
    document["test_result_digest"] = "0" * 64
    path.write_text(json.dumps(document))
    with pytest.raises(PromotionRejected, match="PEER_QUORUM_NOT_MET"):
        coordinator.promote(repair_id)


def test_libp2p_attestation_binding_requires_authenticated_sender_identity():
    from omega.libp2p_federation import _validate_promotion_attestation
    key, public, peer_id = _peer_key_and_id()
    receipt = _signed_test_receipt(key, "a" * 64, "independent-tests", "verified")
    attestation = PeerPromotionCoordinator.create_attestation(
        "a" * 64,
        key,
        test_suite="independent-tests",
        test_result_digest=receipt["result_digest"],
        test_receipt=receipt,
    )
    remote = {"node_id": peer_id, "public_key": public.hex()}
    assert _validate_promotion_attestation(attestation, remote)["node_id"] == peer_id
    with pytest.raises(ValueError, match="BINDING_INVALID"):
        _validate_promotion_attestation(
            attestation, {"node_id": "0" * 16, "public_key": public.hex()}
        )


def test_libp2p_node_constructs_dht_with_persistent_store(tmp_path):
    from tools.iao_libp2p_federation_node import _build_persistent_dht
    calls = {}
    def factory(host, mode, **kwargs):
        calls.update(kwargs)
        return object()
    _build_persistent_dht("host", "server-mode", tmp_path / "dht-store", factory)
    assert calls["enable_random_walk"] is True
    assert calls["persist_dir"] == str(tmp_path / "dht-store")
    assert (tmp_path / "dht-store").is_dir()
