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
