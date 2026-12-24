from __future__ import annotations

import base64
import hashlib
import json
import shutil
import sys
from contextlib import nullcontext
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.edge_replication import (
    EdgeShardReplicationRegistry,
    libp2p_peer_id_from_public_key,
    verify_replica_receipt,
)
from omega.edge_shards import build_encrypted_shards
from omega.libp2p_federation import (
    _canonical,
    _hello,
    _verify_document,
    make_stream_handler,
)
from omega.sovereign_peer_cycle import (
    SovereignPeerLedger,
    create_consent_acceptance,
    create_consent_offer,
)


class _Stream:
    def __init__(self, incoming: bytes, remote_peer_id: str):
        self.buffer = incoming
        self.writes: list[bytes] = []
        self.muxed_conn = SimpleNamespace(peer_id=remote_peer_id)

    async def read(self, count: int) -> bytes:
        chunk, self.buffer = self.buffer[:count], self.buffer[count:]
        return chunk

    async def write(self, data: bytes) -> None:
        self.writes.append(data)

    async def close(self) -> None:
        return None


class _Host:
    def __init__(self, peer_id: str):
        self.peer_id = peer_id

    def get_id(self) -> str:
        return self.peer_id


def _frame(value: dict) -> bytes:
    raw = _canonical(value)
    return len(raw).to_bytes(4, "big") + raw


def _decode_frame(value: bytes) -> dict:
    size = int.from_bytes(value[:4], "big")
    assert size == len(value) - 4
    return json.loads(value[4:])


def test_persistent_node_signed_stream_stores_and_recovers_remote_shards(tmp_path, monkeypatch):
    # The handler is the same inbound application protocol registered by the
    # persistent daemon. The fake stream isolates framing/crypto from transport;
    # this is not represented as a public-network or independent-host test.
    monkeypatch.setitem(
        sys.modules, "trio",
        SimpleNamespace(fail_after=lambda _seconds: nullcontext()),
    )

    author_key = Ed25519PrivateKey.generate()
    author_public = author_key.public_key().public_bytes_raw()
    manifest, shards = build_encrypted_shards(
        b"IAOGPT durable federated payload " * 90,
        encryption_key=b"E" * 32,
        signing_key=author_key,
        chunk_bytes=1024,
    )
    sender_key = Ed25519PrivateKey.generate()
    sender_transport_key = Ed25519PrivateKey.generate()
    sender_peer_id = libp2p_peer_id_from_public_key(
        sender_transport_key.public_key().public_bytes_raw()
    )
    storage_key = Ed25519PrivateKey.generate()
    storage_public = storage_key.public_key().public_bytes_raw()
    # Deliberately independent transport identity: this mirrors the daemon's
    # libp2p host key and federation application signing key.
    storage_transport_key = Ed25519PrivateKey.generate()
    storage_peer_id = libp2p_peer_id_from_public_key(
        storage_transport_key.public_key().public_bytes_raw()
    )
    storage_node_id = hashlib.sha256(storage_public).hexdigest()
    capabilities = ["edge.shard.store", "edge.shard.fetch"]

    storage_path = tmp_path / "persistent-storage-peer"
    # No global author-key pin is needed: the admitted sender authorizes
    # storage while the manifest's own signature authenticates its author.
    storage_registry = EdgeShardReplicationRegistry(
        storage_path,
        max_bytes=2_000_000,
        max_shards=100,
        signer_trust=set(),
    )
    sovereign_ledger = SovereignPeerLedger(
        tmp_path / "persistent-storage-peer" / "sovereign-peer-ledger.sqlite3",
    )
    consent_offer = create_consent_offer(
        storage_key, sender_peer_id=storage_peer_id,
        recipient_peer_id=sender_peer_id, capabilities=capabilities,
    )
    consent_acceptance = create_consent_acceptance(
        sender_key, consent_offer, responder_peer_id=sender_peer_id,
    )
    remote_offer = create_consent_offer(
        sender_key, sender_peer_id=sender_peer_id,
        recipient_peer_id=storage_peer_id, capabilities=capabilities,
    )
    remote_acceptance = create_consent_acceptance(
        storage_key, remote_offer, responder_peer_id=storage_peer_id,
    )
    sovereign_ledger.admit(
        consent_offer, consent_acceptance,
        local_peer_id=storage_peer_id, remote_peer_id=sender_peer_id,
    )
    sovereign_ledger.admit_remote_offer(
        remote_offer, remote_acceptance,
        local_peer_id=storage_peer_id, remote_peer_id=sender_peer_id,
    )
    handler = make_stream_handler(
        _Host(storage_peer_id),
        storage_key,
        capabilities,
        consent=True,
        replication_registry=storage_registry,
        sovereign_ledger=sovereign_ledger,
    )

    source_registry = EdgeShardReplicationRegistry(
        tmp_path / "source",
        max_bytes=2_000_000,
        max_shards=100,
        signer_trust={author_public},
    )
    manifest_id = source_registry.enqueue_bundle(
        manifest,
        shards,
        local_peer_id=sender_peer_id,
        desired_replicas=2,
    )

    for index, ciphertext in enumerate(shards):
        hello = _hello(
            sender_key,
            sender_peer_id,
            capabilities,
            f"{index + 1:064x}",
            consent=True,
        )
        request = {
            "type": "edge.shard.store",
            "manifest": manifest,
            "shard_index": index,
            "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        }
        stream = _Stream(
            _frame(hello) + _frame(request),
            remote_peer_id=sender_peer_id,
        )
        import asyncio
        asyncio.run(handler(stream))

        assert len(stream.writes) == 2
        signed_hello = _decode_frame(stream.writes[0])
        attestation = _verify_document(
            signed_hello,
            expected_peer_id=storage_peer_id,
            expected_challenge=hello["nonce"],
        )
        assert attestation["verified"] is True
        assert attestation["consent"] is True

        response = _decode_frame(stream.writes[1])
        assert response["type"] == "edge.shard.receipt"
        receipt = response["receipt"]
        assert verify_replica_receipt(
            receipt,
            expected_public_key=storage_public,
        )
        assert receipt["manifest_id"] == manifest_id
        assert receipt["shard_index"] == index
        assert receipt["node_id"] == storage_node_id
        assert receipt["peer_id"] == storage_peer_id
        source_registry.record_replica_receipt(
            receipt,
            expected_public_key=storage_public,
            expected_node_id=storage_node_id,
            expected_peer_id=storage_peer_id,
        )

    plan = source_registry.repair_plan(manifest_id, desired_replicas=2)
    assert plan["healthy"] is True
    assert plan["deficits"] == []
    assert len(source_registry.receipt_evidence(manifest_id)) == len(shards)

    # Simulate loss of the origin's persistent state. Only the remote peer's
    # independent storage directory remains available for recovery.
    shutil.rmtree(tmp_path / "source")

    # Reopen the storage registry as a restarted persistent peer.
    recovered_registry = EdgeShardReplicationRegistry(
        storage_path,
        max_bytes=2_000_000,
        max_shards=100,
        signer_trust={author_public},
    )
    for index, ciphertext in enumerate(shards):
        assert recovered_registry.fetch_local(manifest_id, index) == ciphertext
