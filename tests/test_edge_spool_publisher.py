from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.edge_replication import EdgeShardReplicationRegistry
from tools.iao_edge_spool_publisher import EdgeSpoolPublisher


def make_publisher(tmp_path, *, max_source_bytes=1024):
    inbox = tmp_path / "inbox"
    inbox.mkdir()
    state = tmp_path / "state" / "publisher.sqlite3"
    signing_key = Ed25519PrivateKey.generate()
    public_key = signing_key.public_key().public_bytes_raw()
    registry = EdgeShardReplicationRegistry(
        tmp_path / "replicas",
        max_bytes=1024 * 1024,
        max_shards=64,
        signer_trust={public_key},
    )
    publisher = EdgeSpoolPublisher(
        inbox,
        state,
        registry,
        encryption_key=b"e" * 32,
        signing_key=signing_key,
        local_peer_id="a" * 64,
        desired_replicas=3,
        chunk_bytes=64,
        max_source_bytes=max_source_bytes,
    )
    return publisher, registry, inbox


def test_spool_publisher_queues_only_ready_files_and_is_idempotent(tmp_path):
    publisher, registry, inbox = make_publisher(tmp_path)
    (inbox / "draft.bin").write_bytes(b"not eligible")
    (inbox / "model-v1.ready").write_bytes(b"IAOGPT model fragment source" * 8)

    first = publisher.scan_once()
    assert len(first) == 1
    assert first[0]["status"] == "QUEUED"
    manifest_id = first[0]["manifest_id"]
    assert registry.pending_jobs(limit=8)[0]["manifest_id"] == manifest_id

    second = publisher.scan_once()
    assert second[0]["status"] == "ALREADY_PUBLISHED"
    assert second[0]["manifest_id"] == manifest_id
    assert len(registry.pending_jobs(limit=8)) == 1


def test_spool_publisher_rejects_oversized_and_symlink_sources(tmp_path):
    publisher, _registry, inbox = make_publisher(tmp_path, max_source_bytes=8)
    oversized = inbox / "oversized.ready"
    oversized.write_bytes(b"x" * 9)
    result = publisher.process_file(oversized)
    assert result == {"status": "REJECTED", "reason": "SOURCE_SIZE_OUT_OF_POLICY"}

    outside = tmp_path / "outside.ready"
    outside.write_bytes(b"secret")
    link = inbox / "linked.ready"
    link.symlink_to(outside)
    result = publisher.process_file(link)
    assert result == {"status": "REJECTED", "reason": "SOURCE_NOT_REGULAR_FILE"}


def test_spool_publisher_ignores_non_ready_files(tmp_path):
    publisher, _registry, inbox = make_publisher(tmp_path)
    candidate = inbox / "payload.partial"
    candidate.write_bytes(b"not committed")
    assert publisher.process_file(candidate) == {
        "status": "IGNORED",
        "reason": "NOT_READY_SUFFIX",
    }


def test_spool_publisher_reuses_prepared_ciphertext_after_queue_ledger_crash(tmp_path):
    publisher, registry, inbox = make_publisher(tmp_path)
    (inbox / "model-v2.ready").write_bytes(b"same payload after simulated crash" * 4)

    first = publisher.scan_once()[0]
    assert first["status"] == "QUEUED"
    manifest_id = first["manifest_id"]

    # Simulate a crash after durable queue insertion but before the publisher
    # ledger commit. The retry must reuse the prepared manifest/ciphertext.
    with publisher._connect() as db:
        db.execute("DELETE FROM published_payloads")
        db.commit()

    retry = publisher.scan_once()[0]
    assert retry["status"] == "QUEUED"
    assert retry["manifest_id"] == manifest_id
    assert len(registry.pending_jobs(limit=8)) == 1
