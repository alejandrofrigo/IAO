import json
import os
import stat

import pytest

from omega.federation_replication import ReplicationError, ReplicationJournal


def envelope(payload=b"ciphertext"):
    return json.dumps({"protocol": "iao-federation-e2e", "ciphertext": payload.hex()}).encode()


def test_durable_queue_lease_ack_and_restart(tmp_path):
    path = tmp_path / "replication.sqlite3"
    journal = ReplicationJournal(path, clock=lambda: 1000)
    item = journal.enqueue("peer-00000001", envelope(), event_id="evt-1")
    assert item["inserted"] is True
    lease = journal.lease_batch("peer-00000001")
    assert len(lease) == 1
    restarted = ReplicationJournal(path, clock=lambda: 1001)
    assert restarted.acknowledge("peer-00000001", "evt-1", lease[0]["lease_token"],
                                 lease[0]["digest"])["state"] == "ACKED"
    assert restarted.status()["outbox"]["ACKED"] == 1


def test_idempotency_and_conflict(tmp_path):
    journal = ReplicationJournal(tmp_path / "rep.sqlite")
    assert journal.enqueue("peer-00000001", envelope(), event_id="same")["inserted"]
    assert not journal.enqueue("peer-00000001", envelope(), event_id="same")["inserted"]
    with pytest.raises(ReplicationError, match="EVENT_ID_CONTENT_CONFLICT"):
        journal.enqueue("peer-00000001", envelope(b"different"), event_id="same")


def test_backpressure_and_e2e_envelope_required(tmp_path):
    journal = ReplicationJournal(tmp_path / "rep.sqlite", max_pending_per_peer=1)
    journal.enqueue("peer-00000001", envelope())
    with pytest.raises(ReplicationError, match="PEER_BACKPRESSURE_LIMIT"):
        journal.enqueue("peer-00000001", envelope(b"next"))
    with pytest.raises(ReplicationError, match="E2E_ENVELOPE_REQUIRED"):
        journal.enqueue("peer-00000002", b'{"protocol":"plain"}')


def test_ack_requires_owned_lease_and_matching_digest(tmp_path):
    journal = ReplicationJournal(tmp_path / "rep.sqlite")
    journal.enqueue("peer-00000001", envelope(), event_id="evt")
    lease = journal.lease_batch("peer-00000001")[0]
    with pytest.raises(ReplicationError, match="ACK_LEASE_OR_DIGEST_INVALID"):
        journal.acknowledge("peer-00000001", "evt", lease["lease_token"], "0" * 64)


def test_inbox_deduplicates_and_rejects_conflicting_replay(tmp_path):
    journal = ReplicationJournal(tmp_path / "rep.sqlite")
    first = journal.record_inbound("peer-00000001", "evt", envelope())
    assert first["duplicate"] is False
    assert journal.record_inbound("peer-00000001", "evt", envelope())["duplicate"] is True
    with pytest.raises(ReplicationError, match="INBOUND_EVENT_CONFLICT"):
        journal.record_inbound("peer-00000001", "evt", envelope(b"tampered"))


def test_retry_is_bounded_and_eventually_dead(tmp_path):
    now = [1000]
    journal = ReplicationJournal(tmp_path / "rep.sqlite", clock=lambda: now[0])
    journal.enqueue("peer-00000001", envelope(), event_id="evt")
    for _ in range(12):
        lease = journal.lease_batch("peer-00000001")[0]
        result = journal.defer("peer-00000001", "evt", lease["lease_token"])
        now[0] += result["retry_after"] + 1
    assert journal.status()["outbox"]["DEAD"] == 1

def test_retryable_disconnects_never_dead_letter_pending_replication(tmp_path):
    now = [1000]
    journal = ReplicationJournal(tmp_path / "retryable.sqlite", clock=lambda: now[0])
    journal.enqueue("peer-00000001", envelope(), event_id="offline")
    for _ in range(20):
        lease = journal.lease_batch("peer-00000001")[0]
        result = journal.defer(
            "peer-00000001", "offline", lease["lease_token"], retryable=True,
        )
        assert result["state"] == "PENDING"
        now[0] += result["retry_after"] + 1
    assert journal.status()["outbox"]["PENDING"] == 1


def test_inbound_payload_is_durable_after_database_reopen(tmp_path):
    path = tmp_path / "inbound.sqlite"
    journal = ReplicationJournal(path)
    journal.record_inbound(
        "peer-00000001", "event-1", envelope(),
        plaintext_payload=b'{"kind":"durable"}',
    )
    restarted = ReplicationJournal(path)
    with restarted._connect() as db:
        row = db.execute(
            "SELECT payload FROM replication_inbox WHERE event_id=?",
            ("event-1",),
        ).fetchone()
    assert bytes(row["payload"]) == b'{"kind":"durable"}'

def test_pending_count_is_peer_scoped(tmp_path):
    journal = ReplicationJournal(tmp_path / "pending.sqlite")
    journal.enqueue("peer-00000001", envelope(), event_id="one")
    journal.enqueue("peer-00000002", envelope(), event_id="two")
    assert journal.pending_count("peer-00000001") == 1
    assert journal.pending_count("peer-00000002") == 1


def test_replication_database_is_private_after_creation_and_reopen(tmp_path):
    if os.name == "nt":
        pytest.skip("POSIX permission bits are not portable to Windows")
    path = tmp_path / "private" / "replication.sqlite3"
    journal = ReplicationJournal(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600

    os.chmod(path, 0o644)
    restarted = ReplicationJournal(path)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert restarted.status()["inbox_events"] == 0


def test_replication_journal_rejects_symlinked_parent(tmp_path):
    real_parent = tmp_path / "real-state"
    real_parent.mkdir()
    linked_parent = tmp_path / "linked-state"
    linked_parent.symlink_to(real_parent, target_is_directory=True)

    with pytest.raises(
        RuntimeError, match="REPLICATION_PATH_ANCESTOR_MUST_NOT_BE_SYMLINK",
    ):
        ReplicationJournal(linked_parent / "replication.sqlite3")


def test_replication_journal_rejects_symlinked_database_file(tmp_path):
    real_path = tmp_path / "real.sqlite3"
    real_path.write_bytes(b"not a database")
    linked_path = tmp_path / "linked.sqlite3"
    linked_path.symlink_to(real_path)

    with pytest.raises(
        RuntimeError, match="REPLICATION_PATH_ANCESTOR_MUST_NOT_BE_SYMLINK",
    ):
        ReplicationJournal(linked_path)
