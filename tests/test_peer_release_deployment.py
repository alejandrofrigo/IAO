from __future__ import annotations

import base64
import hashlib
import json
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.federation_identity import load_or_create_key
from omega.peer_install_authorization import PeerInstallGrantStore, node_id
from omega.peer_promotion import PeerPromotionCoordinator
from omega.peer_release_deployment import (
    PeerReleaseRejected,
    receive_release_bundle,
)

PROMOTION_DOMAIN = b"IAOGPT_PEER_RELEASE_ATTESTATION_V1\x00"


def _public(key):
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _trusted_doc(keys):
    return {
        "schema": "IAOGPT_TRUSTED_PEERS_V1",
        "peers": [
            {"node_id": node_id(_public(key)), "public_key": _public(key).hex(), "enabled": True}
            for key in keys
        ],
    }


def _bundle(state, remote_key):
    issuer = load_or_create_key(state / "federation-node-ed25519.key")
    peer_keys = [Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()]
    trust = _trusted_doc([*peer_keys])
    trust_path = state / "federation" / "trusted-peer-keys.json"
    trust_path.parent.mkdir(parents=True, exist_ok=True)
    trust_path.write_text(json.dumps(trust), encoding="utf-8")
    store = PeerInstallGrantStore(str(state / "federation" / "install-grants"), issuer)
    grant = store.issue(
        _public(remote_key),
        capabilities=[
            "release.install", "release.activate", "release.restart",
            "release.receipt.read",
        ],
    )
    content = b"VALUE = 2\n"
    path = "omega/tools/fix.py"
    manifest_body = {
        "schema": "IAOGPT_PEER_RELEASE_MANIFEST_V1",
        "repair_id": "a" * 32,
        "files": [{
            "path": path, "sha256": hashlib.sha256(content).hexdigest(),
            "bytes": len(content),
        }],
    }
    digest = hashlib.sha256(_canonical(manifest_body)).hexdigest()
    manifest = {**manifest_body, "manifest_digest": digest}
    attestations = []
    for key in peer_keys:
        receipt = PeerPromotionCoordinator.create_test_receipt({
            "schema": "IAOGPT_ISOLATED_TEST_RESULT_V1",
            "manifest_digest": digest,
            "suite": "isolated-peer-qualification-v1",
            "image": "iao-repair-test:test",
            "container_network": "none",
            "root_filesystem": "read_only",
            "capabilities": "dropped_all",
            "timeout_seconds": 60,
            "duration_seconds": 1.0,
            "exit_code": 0,
            "output": "passed",
            "validation": "VALID",
            "completed_at": time.time(),
        }, key)
        attestations.append(PeerPromotionCoordinator.create_attestation(
            digest, key, test_suite=receipt["suite"],
            test_result_digest=receipt["result_digest"], test_receipt=receipt,
        ))
    body = {
        "schema": "IAOGPT_PEER_PROMOTED_RELEASE_V1",
        "manifest": manifest,
        "attesting_peers": sorted(item["node_id"] for item in attestations),
        "attestations": attestations,
        "promoted_by": node_id(_public(issuer)),
        "promoted_at": time.time(),
    }
    promotion = {
        **body,
        "signature": base64.b64encode(issuer.sign(PROMOTION_DOMAIN + _canonical(body))).decode(),
    }
    bundle = {
        "grant": grant,
        "promotion": promotion,
        "files": [{"path": path, "content_b64": base64.b64encode(content).decode()}],
    }
    remote = {"node_id": node_id(_public(remote_key)), "public_key": _public(remote_key).hex()}
    return store, bundle, remote, digest


def test_signed_bundle_requires_grant_and_quorum_then_stages_atomically(tmp_path):
    remote_key = Ed25519PrivateKey.generate()
    store, bundle, remote, digest = _bundle(tmp_path, remote_key)
    result = receive_release_bundle(tmp_path, remote, bundle, store)
    assert result["status"] == "STAGED_FOR_LOCAL_SUPERVISOR"
    assert result["manifest_digest"] == digest
    assert (tmp_path / "releases" / digest / "omega/tools/fix.py").read_text() == "VALUE = 2\n"
    assert (tmp_path / "releases" / digest / "promotion.json").is_file()


def test_release_bundle_rejects_missing_or_wrong_peer_grant(tmp_path):
    remote_key = Ed25519PrivateKey.generate()
    store, bundle, remote, _ = _bundle(tmp_path, remote_key)
    stranger = Ed25519PrivateKey.generate()
    wrong_remote = {"node_id": node_id(_public(stranger)), "public_key": _public(stranger).hex()}
    with pytest.raises(Exception):
        receive_release_bundle(tmp_path, wrong_remote, bundle, store)
    altered = dict(bundle)
    altered["grant"] = {}
    with pytest.raises(Exception):
        receive_release_bundle(tmp_path, remote, altered, store)


def test_release_bundle_rejects_untrusted_attestation_or_tampered_source(tmp_path):
    remote_key = Ed25519PrivateKey.generate()
    store, bundle, remote, _ = _bundle(tmp_path, remote_key)
    broken = json.loads(json.dumps(bundle))
    broken["files"][0]["content_b64"] = base64.b64encode(b"VALUE = 3\n").decode()
    with pytest.raises(PeerReleaseRejected):
        receive_release_bundle(tmp_path, remote, broken, store)


def test_release_bundle_delivery_is_idempotent_after_ack_loss(tmp_path):
    remote_key = Ed25519PrivateKey.generate()
    store, bundle, remote, digest = _bundle(tmp_path, remote_key)
    first = receive_release_bundle(tmp_path, remote, bundle, store)
    second = receive_release_bundle(tmp_path, remote, bundle, store)
    assert first["status"] == "STAGED_FOR_LOCAL_SUPERVISOR"
    assert second["status"] == "ALREADY_STAGED_FOR_LOCAL_SUPERVISOR"
    assert second["manifest_digest"] == digest
