from __future__ import annotations

import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.edge_shards import (
    EncryptedShardStore,
    QuotaExceededError,
    build_encrypted_shards,
    decrypt_and_reassemble,
    verify_manifest,
)


def test_build_and_verify_signed_encrypted_shards():
    source = b"IAOGPT model material " * 9000
    key = b"K" * 32
    signing = Ed25519PrivateKey.generate()
    manifest, shards = build_encrypted_shards(
        source, encryption_key=key, signing_key=signing, chunk_bytes=32768,
    )
    assert verify_manifest(manifest)["ok"] is True
    assert len(shards) == manifest["shard_count"]
    assert all(not shard.startswith(source[:8]) for shard in shards)
    assert all(hashlib.sha256(shard).hexdigest() == item["sha256"]
               for shard, item in zip(shards, manifest["shards"]))


def test_manifest_tampering_is_rejected():
    manifest, _ = build_encrypted_shards(
        b"model", encryption_key=b"A" * 32,
        signing_key=Ed25519PrivateKey.generate(),
    )
    altered = {**manifest, "model_version": "attacker-version"}
    assert verify_manifest(altered)["error"] == "EDGE_MANIFEST_SIGNATURE_INVALID"


def test_storage_peer_stores_only_opaque_bytes_and_enforces_quota(tmp_path):
    manifest, shards = build_encrypted_shards(
        b"private model data " * 200,
        encryption_key=b"B" * 32,
        signing_key=Ed25519PrivateKey.generate(),
        chunk_bytes=1024,
    )
    entry = manifest["shards"][0]
    store = EncryptedShardStore(tmp_path / "edge", max_bytes=len(shards[0]), max_shards=1)
    result = store.put(entry["sha256"], shards[0])
    assert result["stored"] is True
    assert store.get(entry["sha256"]) == shards[0]
    assert store.status()["stored_shards"] == 1
    if len(shards) > 1:
        with pytest.raises(QuotaExceededError):
            store.put(manifest["shards"][1]["sha256"], shards[1])


def test_hash_mismatch_and_invalid_quota_are_rejected(tmp_path):
    store = EncryptedShardStore(tmp_path / "edge", max_bytes=1024)
    with pytest.raises(ValueError, match="EDGE_SHARD_(?:SIZE|HASH)_MISMATCH"):
        store.put("0" * 64, b"x" * 40)
    with pytest.raises(ValueError, match="QUOTA"):
        EncryptedShardStore(tmp_path / "bad", max_bytes=0)


def test_storage_deduplicates_identical_shard(tmp_path):
    manifest, shards = build_encrypted_shards(
        b"small payload", encryption_key=b"C" * 32,
        signing_key=Ed25519PrivateKey.generate(),
    )
    digest = manifest["shards"][0]["sha256"]
    store = EncryptedShardStore(tmp_path / "edge", max_bytes=4096)
    assert store.put(digest, shards[0])["duplicate"] is False
    assert store.put(digest, shards[0])["duplicate"] is True



def test_decrypt_reassembles_only_with_key_and_pinned_signer():
    source = b"heterogeneous mobile edge payload" * 2500
    key = b"R" * 32
    signer = Ed25519PrivateKey.generate()
    manifest, shards = build_encrypted_shards(
        source, encryption_key=key, signing_key=signer, chunk_bytes=4096,
    )
    public = signer.public_key().public_bytes_raw()
    assert decrypt_and_reassemble(
        manifest, shards, encryption_key=key,
        expected_signing_public_key=public,
    ) == source


def test_decrypt_rejects_untrusted_signer_wrong_key_and_reordered_shards():
    source = b"secret model fragment" * 500
    signer = Ed25519PrivateKey.generate()
    manifest, shards = build_encrypted_shards(
        source, encryption_key=b"S" * 32, signing_key=signer, chunk_bytes=1024,
    )
    with pytest.raises(ValueError, match="SIGNING_KEY_NOT_TRUSTED"):
        decrypt_and_reassemble(
            manifest, shards, encryption_key=b"S" * 32,
            expected_signing_public_key=Ed25519PrivateKey.generate().public_key().public_bytes_raw(),
        )
    with pytest.raises(ValueError, match="AUTHENTICATION_FAILED"):
        decrypt_and_reassemble(manifest, shards, encryption_key=b"T" * 32)
    if len(shards) > 1:
        with pytest.raises(ValueError, match="EDGE_SHARD_(?:SIZE|HASH)_MISMATCH"):
            decrypt_and_reassemble(manifest, list(reversed(shards)), encryption_key=b"S" * 32)
