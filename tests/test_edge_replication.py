from __future__ import annotations

import asyncio
import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.edge_replication import (
    EdgeShardReplicationRegistry,
    create_replica_receipt,
    replicate_to_peers,
    retrieve_shard_from_peers,
    run_replication_job,
    verify_replica_receipt,
    libp2p_peer_id_from_public_key,
)
from omega.edge_shards import build_encrypted_shards


def make_bundle():
    signer = Ed25519PrivateKey.generate()
    manifest, shards = build_encrypted_shards(
        b"encrypted distributed payload " * 400,
        encryption_key=b"K" * 32, signing_key=signer, chunk_bytes=1024,
    )
    public = signer.public_key().public_bytes_raw()
    return signer, public, manifest, shards


def test_replica_registry_counts_only_local_copy_and_signed_remote_receipts(tmp_path):
    signer, public, manifest, shards = make_bundle()
    registry = EdgeShardReplicationRegistry(
        tmp_path / "node", max_bytes=2_000_000, max_shards=100,
        signer_trust={public},
    )
    local_key = Ed25519PrivateKey.generate()
    local_peer_id = libp2p_peer_id_from_public_key(
        local_key.public_key().public_bytes_raw()
    )
    manifest_id = registry.enqueue_bundle(
        manifest, shards, local_peer_id=local_peer_id, desired_replicas=2,
    )
    assert registry.repair_plan(manifest_id, desired_replicas=2)["healthy"] is False

    remote_key = Ed25519PrivateKey.generate()
    remote_public = remote_key.public_key().public_bytes_raw()
    remote_peer_id = libp2p_peer_id_from_public_key(remote_public)
    for index, shard in enumerate(shards):
        receipt = create_replica_receipt(
            remote_key, manifest_id=manifest_id, shard_index=index,
            shard_sha256=hashlib.sha256(shard).hexdigest(),
            peer_id=remote_peer_id,
        )
        assert registry.record_replica_receipt(
            receipt, expected_public_key=remote_public,
            expected_node_id=hashlib.sha256(remote_public).hexdigest(),
            expected_peer_id=remote_peer_id,
        )
    assert registry.fetch_local(manifest_id, 0) == shards[0]
    assert registry.repair_plan(manifest_id, desired_replicas=2)["healthy"] is True
    assert len(registry.receipt_evidence(manifest_id)) == len(shards)

    reopened = EdgeShardReplicationRegistry(
        tmp_path / "node", max_bytes=2_000_000, max_shards=100,
        signer_trust={public},
    )
    assert len(reopened.locations(manifest_id)) == len(shards) * 2


def test_unreceipted_remote_claim_never_counts_toward_mesh_health(tmp_path):
    _, public, manifest, shards = make_bundle()
    registry = EdgeShardReplicationRegistry(
        tmp_path / "node", max_bytes=2_000_000, max_shards=100,
        signer_trust={public},
    )
    local_key = Ed25519PrivateKey.generate()
    local_peer = libp2p_peer_id_from_public_key(local_key.public_key().public_bytes_raw())
    manifest_id = registry.enqueue_bundle(
        manifest, shards, local_peer_id=local_peer, desired_replicas=2,
    )
    fake_key = Ed25519PrivateKey.generate()
    fake_peer = libp2p_peer_id_from_public_key(fake_key.public_key().public_bytes_raw())
    with registry._connect() as db, db:
        for index, shard in enumerate(shards):
            db.execute(
                "INSERT INTO replicas VALUES (?, ?, ?, ?, 'AVAILABLE', ?)",
                (manifest_id, index, hashlib.sha256(shard).hexdigest(), fake_peer, 1),
            )
    plan = registry.repair_plan(manifest_id, desired_replicas=2)
    assert plan["healthy"] is False
    assert all(item["available_replicas"] == 1 for item in plan["deficits"])
    assert registry.receipt_evidence(manifest_id) == []


def test_replica_store_rejects_untrusted_signer_and_bad_ciphertext(tmp_path):
    _, public, manifest, shards = make_bundle()
    registry = EdgeShardReplicationRegistry(
        tmp_path / "node", max_bytes=2_000_000, max_shards=100,
        signer_trust={Ed25519PrivateKey.generate().public_key().public_bytes_raw()},
    )
    with pytest.raises(ValueError, match="SIGNER_NOT_TRUSTED"):
        registry.store_local_replica(manifest, 0, shards[0], local_peer_id=libp2p_peer_id_from_public_key(public))
    trusted = EdgeShardReplicationRegistry(
        tmp_path / "trusted", max_bytes=2_000_000, max_shards=100,
        signer_trust={public},
    )
    with pytest.raises(ValueError, match="HASH_INVALID"):
        trusted.store_local_replica(manifest, 0, b"X" * len(shards[0]), local_peer_id=libp2p_peer_id_from_public_key(public))


def test_manifest_registry_can_pin_explicit_signer_without_global_trust(tmp_path):
    _, public, manifest, shards = make_bundle()
    registry = EdgeShardReplicationRegistry(
        tmp_path / "admitted-peer", max_bytes=2_000_000, max_shards=100,
        signer_trust=set(),
    )
    local_key = Ed25519PrivateKey.generate()
    local_peer_id = libp2p_peer_id_from_public_key(
        local_key.public_key().public_bytes_raw()
    )
    stored = registry.store_local_replica(
        manifest, 0, shards[0], local_peer_id=local_peer_id,
        expected_signer=public,
    )
    assert stored["status"] == "LOCAL_AVAILABLE"
    assert registry.fetch_local(stored["manifest_id"], 0) == shards[0]

    wrong_key = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    with pytest.raises(ValueError, match="SIGNER_NOT_TRUSTED"):
        registry.store_local_replica(
            manifest, 1, shards[1], local_peer_id=local_peer_id,
            expected_signer=wrong_key,
        )


def test_replica_receipt_requires_pinned_node_key():
    node = Ed25519PrivateKey.generate()
    receipt = create_replica_receipt(
        node, manifest_id="a" * 64, shard_index=0,
        shard_sha256="b" * 64,
        peer_id=libp2p_peer_id_from_public_key(node.public_key().public_bytes_raw()), stored_at=100,
    )
    public = node.public_key().public_bytes_raw()
    assert verify_replica_receipt(receipt, expected_public_key=public)
    assert not verify_replica_receipt(
        receipt, expected_public_key=Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    )


def test_replication_fanout_collects_receipts_and_reports_underreplication():
    _, _, manifest, shards = make_bundle()
    peers = {
        "peer-1": Ed25519PrivateKey.generate(),
        "peer-2": Ed25519PrivateKey.generate(),
    }
    async def send(peer, _manifest, index, shard):
        if peer == "offline":
            raise OSError("offline")
        key = peers[peer]
        public = key.public_key().public_bytes_raw()
        peer_id = libp2p_peer_id_from_public_key(public)
        node_id = hashlib.sha256(public).hexdigest()
        receipt = create_replica_receipt(
            key, manifest_id=EdgeShardReplicationRegistry.manifest_id(manifest),
            shard_index=index, shard_sha256=hashlib.sha256(shard).hexdigest(),
            peer_id=peer_id,
        )
        return {"attestation": {"node_id": node_id[:16], "libp2p_peer_id": peer_id,
                                 "public_key": public.hex(), "verified": True, "transport": "libp2p"},
                "receipt": receipt}
    result = asyncio.run(replicate_to_peers(
        manifest, shards, ["offline", "peer-1", "peer-2"],
        send_shard=send, desired_replicas=2,
    ))
    assert result["healthy"] is True
    assert all(len(item["replicas"]) == 2 for item in result["shards"])

    async def fetch(peer, _manifest_id, index):
        if peer == "offline":
            raise OSError("replica unavailable")
        return {"attestation": {"node_id": peer, "verified": True, "transport": "libp2p"}, "ciphertext": shards[index]}
    retrieved = asyncio.run(retrieve_shard_from_peers(
        manifest, 0, ["offline", "peer-1"], fetch_shard=fetch,
    ))
    assert retrieved["verified"] is True
    assert retrieved["ciphertext"] == shards[0]



def test_persistent_replication_job_runs_and_records_signed_remote_receipts(tmp_path):
    signer, public, manifest, shards = make_bundle()
    registry = EdgeShardReplicationRegistry(
        tmp_path / "source", max_bytes=2_000_000, max_shards=100,
        signer_trust={public},
    )
    local_key = Ed25519PrivateKey.generate()
    local_peer_id = libp2p_peer_id_from_public_key(local_key.public_key().public_bytes_raw())
    manifest_id = registry.enqueue_bundle(
        manifest, shards, local_peer_id=local_peer_id, desired_replicas=2,
    )
    assert registry.pending_jobs()[0]["status"] == "PENDING"
    remote_keys = {
        "peer-1": Ed25519PrivateKey.generate(),
        "peer-2": Ed25519PrivateKey.generate(),
    }

    async def send(peer, _manifest, index, shard):
        key = remote_keys[peer]
        remote_public = key.public_key().public_bytes_raw()
        peer_id = libp2p_peer_id_from_public_key(remote_public)
        node_id = hashlib.sha256(remote_public).hexdigest()
        receipt = create_replica_receipt(
            key, manifest_id=manifest_id, shard_index=index,
            shard_sha256=hashlib.sha256(shard).hexdigest(), peer_id=peer_id,
        )
        return {
            "attestation": {"node_id": node_id[:16], "libp2p_peer_id": peer_id,
                            "public_key": remote_public.hex(),
                            "verified": True, "transport": "libp2p"},
            "receipt": receipt,
        }

    result = asyncio.run(run_replication_job(
        registry, manifest_id, ["peer-1", "peer-2"], send_shard=send,
    ))
    assert result["healthy"] is True
    assert registry.repair_plan(manifest_id, desired_replicas=2)["healthy"] is True
    assert registry.pending_jobs() == []
    with registry._connect() as db:
        row = db.execute(
            "SELECT status, attempts FROM replication_jobs WHERE manifest_id=?",
            (manifest_id,),
        ).fetchone()
    assert row["status"] == "COMPLETE"
    assert row["attempts"] == 2


def test_peer_id_derivation_matches_libp2p_ed25519_vector():
    key = Ed25519PrivateKey.from_private_bytes(bytes([17]) * 32)
    public = key.public_key().public_bytes_raw()
    assert libp2p_peer_id_from_public_key(public) == (
        "12D3KooWPqT2nMDSiXUSx5D7fasaxhxKigVhcqfkKqrLghCq9jxz"
    )


def test_replica_receipt_rejects_peer_id_substitution():
    node = Ed25519PrivateKey.generate()
    public = node.public_key().public_bytes_raw()
    peer_id = libp2p_peer_id_from_public_key(public)
    receipt = create_replica_receipt(
        node, manifest_id="c" * 64, shard_index=0,
        shard_sha256="d" * 64, peer_id=peer_id, stored_at=200,
    )
    assert verify_replica_receipt(receipt, expected_public_key=public)
    substituted = dict(receipt)
    substituted["peer_id"] = libp2p_peer_id_from_public_key(
        Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    )
    assert not verify_replica_receipt(substituted, expected_public_key=public)


def test_libp2p_ed25519_peer_id_matches_spec_vector():
    assert libp2p_peer_id_from_public_key(bytes(range(32))) == (
        "12D3KooW9pP4Seg3kZYhySpuVjn1RPdQBsUFZKiFxGMGQN5MeL6A"
    )
