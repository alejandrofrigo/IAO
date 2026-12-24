from __future__ import annotations

import sqlite3

import pytest

from omega.edge_replication import EdgeShardReplicationRegistry
from omega.independent_recovery_cycle import select_independent_recovery_candidates


def test_recovery_inventory_is_bounded_and_reads_local_manifests(tmp_path):
    registry = EdgeShardReplicationRegistry(
        tmp_path / "replicas", max_bytes=1024 * 1024, max_shards=32,
    )
    with sqlite3.connect(registry.db_path) as db:
        db.execute(
            "INSERT INTO manifests VALUES (?, ?, ?, ?, ?, ?)",
            ("a" * 64, "{}", "b" * 64, "c" * 64, 1, 10),
        )
        db.execute(
            "INSERT INTO manifests VALUES (?, ?, ?, ?, ?, ?)",
            ("d" * 64, "{}", "b" * 64, "c" * 64, 1, 20),
        )
    assert registry.recovery_inventory(limit=1) == [
        {"manifest_id": "d" * 64, "shard_count": 1, "registered_at": 20}
    ]
    with pytest.raises(ValueError, match="EDGE_RECOVERY_INVENTORY_LIMIT_INVALID"):
        registry.recovery_inventory(limit=0)


def test_candidate_selection_requires_admitted_fetch_capability_and_excludes_endpoints():
    class Ledger:
        def require_admitted(self, peer_id, capability):
            if peer_id == "not-admitted":
                raise ValueError("SOVEREIGN_PEER_NOT_ADMITTED")
            assert capability == "edge.shard.fetch"

    verified = {
        "requester": {"negotiated_capabilities": ["edge.shard.fetch"]},
        "source": {"negotiated_capabilities": ["edge.shard.fetch"]},
        "not-admitted": {"negotiated_capabilities": ["edge.shard.fetch"]},
        "no-fetch": {"negotiated_capabilities": ["federation.message"]},
        "replica": {"negotiated_capabilities": ["edge.shard.fetch"]},
    }
    discovered = {
        peer: (object(), {"peer_id": peer}) for peer in verified
    }
    selected = select_independent_recovery_candidates(
        verified, discovered, Ledger(),
        requester_peer_id="requester", source_peer_id="source",
    )
    assert [peer_id for peer_id, _ in selected] == ["replica"]


def test_recovery_persists_independently_authored_manifest_without_global_signer_pin(
    tmp_path, monkeypatch,
):
    import asyncio
    import hashlib
    import sys
    from contextlib import nullcontext
    from types import ModuleType, SimpleNamespace

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from omega.edge_replication import (
        EdgeShardReplicationRegistry, create_replica_receipt,
        libp2p_peer_id_from_public_key,
    )
    from omega.edge_shards import build_encrypted_shards
    from omega.independent_recovery_cycle import run_independent_recovery_cycle
    import omega.independent_peer_recovery_transport as recovery_transport

    author_key = Ed25519PrivateKey.generate()
    author_public = author_key.public_key().public_bytes_raw()
    manifest, shards = build_encrypted_shards(
        b"source-loss recovery payload",
        encryption_key=b"R" * 32, signing_key=author_key, chunk_bytes=1024,
    )

    requester_key = Ed25519PrivateKey.generate()
    source_key = Ed25519PrivateKey.generate()
    responder_key = Ed25519PrivateKey.generate()
    requester_peer_id = libp2p_peer_id_from_public_key(
        requester_key.public_key().public_bytes_raw()
    )
    source_peer_id = libp2p_peer_id_from_public_key(
        source_key.public_key().public_bytes_raw()
    )
    responder_peer_id = libp2p_peer_id_from_public_key(
        responder_key.public_key().public_bytes_raw()
    )

    registry = EdgeShardReplicationRegistry(
        tmp_path / "requester", max_bytes=1_000_000, max_shards=32,
        signer_trust=set(),
    )
    manifest_id = registry.register_manifest(
        manifest, expected_signer=author_public,
    )
    source_public = source_key.public_key().public_bytes_raw()
    receipt = create_replica_receipt(
        source_key, manifest_id=manifest_id, shard_index=0,
        shard_sha256=hashlib.sha256(shards[0]).hexdigest(),
        peer_id=source_peer_id,
    )
    registry.record_replica_receipt(
        receipt, expected_public_key=source_public,
        expected_node_id=hashlib.sha256(source_public).hexdigest(),
        expected_peer_id=source_peer_id,
    )

    class Ledger:
        def require_admitted(self, peer_id, capability):
            assert peer_id == responder_peer_id
            assert capability == "edge.shard.fetch"

    class PeerStore:
        def peer_ids(self):
            return []

        def addrs(self, peer):
            return [f"/ip4/192.0.2.10/tcp/4001/p2p/{source_peer_id}"]

    class Host:
        def get_network(self):
            return SimpleNamespace(connections={})

        def get_peerstore(self):
            return PeerStore()

        async def connect(self, _info):
            raise OSError("source intentionally unavailable")

    monkeypatch.setitem(sys.modules, "trio", SimpleNamespace(fail_after=lambda _seconds: nullcontext()))
    multiaddr_module = ModuleType("multiaddr")
    multiaddr_module.Multiaddr = lambda value: value
    monkeypatch.setitem(sys.modules, "multiaddr", multiaddr_module)
    libp2p_module = ModuleType("libp2p")
    libp2p_module.__path__ = []
    libp2p_tools_module = ModuleType("libp2p.tools")
    libp2p_tools_module.__path__ = []
    libp2p_utils_module = ModuleType("libp2p.tools.utils")
    libp2p_utils_module.info_from_p2p_addr = lambda value: value
    monkeypatch.setitem(sys.modules, "libp2p", libp2p_module)
    monkeypatch.setitem(sys.modules, "libp2p.tools", libp2p_tools_module)
    monkeypatch.setitem(sys.modules, "libp2p.tools.utils", libp2p_utils_module)

    async def recover(*_args, **_kwargs):
        return {"ciphertext": shards[0]}

    monkeypatch.setattr(
        recovery_transport, "recover_shard_from_independent_peer", recover,
    )
    result = asyncio.run(run_independent_recovery_cycle(
        Host(), requester_key, Ledger(), registry, object(),
        {responder_peer_id: {"negotiated_capabilities": ["edge.shard.fetch"]}},
        {
            source_peer_id: (object(), {}),
            responder_peer_id: (object(), {}),
        },
        requester_peer_id=requester_peer_id,
        consent=True, max_manifests=1, max_attempts=1,
    ))

    assert result["status"] == "RECOVERY_PERSISTED"
    assert result["source_loss_observations"] == 1
    assert result["recovered_shards_persisted"] == 1
    assert registry.fetch_local(manifest_id, 0) == shards[0]
