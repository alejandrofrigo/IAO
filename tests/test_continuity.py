import json

import pytest

from omega.continuity import ContinuityError, ContinuityJournal


def test_checkpoint_and_journal_recover_after_restart(tmp_path):
    first = ContinuityJournal(tmp_path)
    first.append("DISCOVERY", {"peer_count": 3}, event_id="discovery-1")
    saved = first.checkpoint({"goal": "resume", "cursor": 7})
    first.append("AFTER_CHECKPOINT", {"cursor": 8})

    restarted = ContinuityJournal(tmp_path)
    recovered = restarted.recover()

    assert recovered["checkpoint"]["checkpoint_hash"] == saved["checkpoint_hash"]
    assert recovered["checkpoint"]["state"] == {"goal": "resume", "cursor": 7}
    assert [event["event_type"] for event in recovered["events_after_checkpoint"]] == [
        "CHECKPOINT_COMMITTED", "AFTER_CHECKPOINT"
    ]
    assert recovered["journal"]["valid"] is True


def test_idempotent_event_and_task_submission(tmp_path):
    journal = ContinuityJournal(tmp_path)
    first = journal.append("INPUT", {"value": 1}, event_id="input-1")
    duplicate = journal.append("INPUT", {"value": 1}, event_id="input-1")
    assert first == duplicate

    task = journal.submit("task-1", {"operation": "inspect"}, "idem-1")
    assert journal.submit("task-1", {"operation": "inspect"}, "idem-1") == task
    with pytest.raises(ContinuityError, match="TASK_ID_CONFLICT"):
        journal.submit("task-1", {"operation": "delete"}, "idem-1")


def test_interrupted_task_is_requeued_and_old_owner_is_fenced(tmp_path):
    journal = ContinuityJournal(tmp_path)
    journal.submit("task-2", {"operation": "scan"}, "idem-2")
    old_claim = journal.claim("task-2", "peer-a")

    recovered = ContinuityJournal(tmp_path).recover()
    assert recovered["recovered_task_ids"] == ["task-2"]

    new_claim = journal.claim("task-2", "peer-b")
    assert new_claim["fencing_token"] > old_claim["fencing_token"]
    with pytest.raises(ContinuityError, match="STALE_FENCING_TOKEN"):
        journal.complete("task-2", old_claim["fencing_token"], {"done": True})

    completed = journal.complete("task-2", new_claim["fencing_token"], {"done": True})
    assert completed["status"] == "COMPLETED"


def test_journal_tampering_fails_closed(tmp_path):
    journal = ContinuityJournal(tmp_path)
    journal.append("SAFE", {"value": 1})
    lines = journal.events_path.read_text("utf-8").splitlines()
    record = json.loads(lines[0])
    record["payload"]["value"] = 2
    journal.events_path.write_text(json.dumps(record) + "\n", encoding="utf-8")

    with pytest.raises(ContinuityError, match="JOURNAL_CHAIN_INVALID"):
        journal.verify()


def test_checkpoint_tampering_fails_closed(tmp_path):
    journal = ContinuityJournal(tmp_path)
    journal.checkpoint({"state": "trusted"})
    data = json.loads(journal.checkpoint_path.read_text("utf-8"))
    data["state"]["state"] = "modified"
    journal.checkpoint_path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(ContinuityError, match="CHECKPOINT_HASH_INVALID"):
        journal.recover()
