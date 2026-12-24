from __future__ import annotations

import base64
import hashlib
import json
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.activation_supervisor import (
    ActivationRejected,
    ActivationSupervisor,
    PROMOTION_DOMAIN,
    REQUEST_DOMAIN,
    _canonical,
    create_activation_request,
)


def _node_id(key: Ed25519PrivateKey) -> str:
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(public).hexdigest()[:16]


def _supervisor(tmp_path: Path, key: Ed25519PrivateKey) -> ActivationSupervisor:
    supervisor = ActivationSupervisor.__new__(ActivationSupervisor)
    supervisor.state_dir = tmp_path
    supervisor.key = key
    return supervisor


def _write_release(tmp_path: Path, key: Ed25519PrivateKey) -> tuple[str, Path]:
    content = b"VALUE = 'qualified candidate'\n"
    digest_file = hashlib.sha256(content).hexdigest()
    manifest_body = {
        "schema": "IAOGPT_PEER_RELEASE_MANIFEST_V1",
        "repair_id": "a" * 32,
        "files": [{"path": "omega/p2p/candidate.py", "sha256": digest_file,
                   "bytes": len(content)}],
    }
    digest = hashlib.sha256(_canonical(manifest_body)).hexdigest()
    manifest = {**manifest_body, "manifest_digest": digest}
    envelope = {
        "schema": "IAOGPT_PEER_PROMOTED_RELEASE_V1",
        "manifest": manifest,
        "attesting_peers": ["a" * 16, "b" * 16],
        "promoted_by": _node_id(key),
        "promoted_at": 1.0,
        "attestations": [{"node_id": "a" * 16}, {"node_id": "b" * 16}],
    }
    envelope["signature"] = base64.b64encode(
        key.sign(PROMOTION_DOMAIN + _canonical(envelope))
    ).decode("ascii")
    release = tmp_path / "releases" / digest
    target = release / "omega/p2p/candidate.py"
    target.parent.mkdir(parents=True)
    target.write_bytes(content)
    (release / "promotion.json").write_text(json.dumps(envelope), encoding="utf-8")
    return digest, release


def test_activation_request_is_signed_and_bound_to_manifest(tmp_path):
    key = Ed25519PrivateKey.generate()
    supervisor = _supervisor(tmp_path, key)
    request = create_activation_request("a" * 64, key, now=time.time())
    assert supervisor._verify_request(request) == "a" * 64

    request["manifest_digest"] = "b" * 64
    with pytest.raises(ActivationRejected, match="ACTIVATION_REQUEST_SIGNATURE_INVALID"):
        supervisor._verify_request(request)


def test_activation_request_rejects_expired_request(tmp_path):
    key = Ed25519PrivateKey.generate()
    supervisor = _supervisor(tmp_path, key)
    request = create_activation_request("a" * 64, key, now=1)
    with pytest.raises(ActivationRejected, match="ACTIVATION_REQUEST_SCHEMA_INVALID"):
        supervisor._verify_request(request)


def test_release_requires_local_promotion_signature_and_exact_file_digests(tmp_path):
    key = Ed25519PrivateKey.generate()
    supervisor = _supervisor(tmp_path, key)
    digest, release = _write_release(tmp_path, key)

    verified, envelope = supervisor._verify_release(digest)
    assert verified == release
    assert envelope["manifest"]["manifest_digest"] == digest

    (release / "omega/p2p/candidate.py").write_text("VALUE = 'tampered'\n", encoding="utf-8")
    with pytest.raises(ActivationRejected, match="PROMOTION_FILE_DIGEST_INVALID"):
        supervisor._verify_release(digest)


def test_release_rejects_path_outside_runtime_allowlist(tmp_path):
    key = Ed25519PrivateKey.generate()
    supervisor = _supervisor(tmp_path, key)
    content = b"VALUE = 1\n"
    manifest_body = {
        "schema": "IAOGPT_PEER_RELEASE_MANIFEST_V1",
        "repair_id": "b" * 32,
        "files": [{"path": "omega/server.py", "sha256": hashlib.sha256(content).hexdigest(),
                   "bytes": len(content)}],
    }
    digest = hashlib.sha256(_canonical(manifest_body)).hexdigest()
    manifest = {**manifest_body, "manifest_digest": digest}
    envelope = {"schema": "IAOGPT_PEER_PROMOTED_RELEASE_V1", "manifest": manifest,
                "attesting_peers": ["a" * 16, "b" * 16], "promoted_by": _node_id(key),
                "promoted_at": 1.0, "attestations": [{"node_id": "a" * 16}, {"node_id": "b" * 16}]}
    envelope["signature"] = base64.b64encode(
        key.sign(PROMOTION_DOMAIN + _canonical(envelope))
    ).decode("ascii")
    release = tmp_path / "releases" / digest
    release.mkdir(parents=True)
    (release / "omega").mkdir()
    (release / "omega/server.py").write_bytes(content)
    (release / "promotion.json").write_text(json.dumps(envelope), encoding="utf-8")

    with pytest.raises(ActivationRejected, match="RELEASE_PATH_OUTSIDE_ALLOWLIST"):
        supervisor._verify_release(digest)


def test_failed_candidate_activation_rolls_back_to_previous_healthy_slot(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    digest, _release = _write_release(tmp_path, key)
    supervisor = _supervisor(tmp_path, key)
    supervisor.activation_dir = tmp_path / "activation"
    supervisor.slots_dir = supervisor.activation_dir / "slots"
    supervisor.activation_dir.mkdir()
    supervisor.slots_dir.mkdir()
    supervisor.active_path = supervisor.activation_dir / "active.json"
    supervisor.status_path = supervisor.activation_dir / "supervisor-status.json"
    supervisor.source_root = tmp_path / "source"
    (supervisor.source_root / "omega").mkdir(parents=True)
    supervisor.active_digest = "base"
    supervisor.active_root = tmp_path / "base"
    supervisor.child = None
    supervisor._stop_child = lambda: None
    attempts = []

    def start(root):
        attempts.append(root)
        return len(attempts) == 2

    monkeypatch.setattr(supervisor, "_start_child", start)
    result = supervisor.activate(digest)

    assert result == {"status": "ROLLED_BACK", "failed_digest": digest,
                      "active_digest": "base"}
    assert supervisor.active_digest == "base"
    assert len(attempts) == 2
    assert json.loads(supervisor.active_path.read_text())["digest"] == "base"
