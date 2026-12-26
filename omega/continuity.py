"""Crash-recoverable, tamper-evident local journal for IAO agent work.

This module provides durable local checkpoints and idempotent task recovery.
It does not claim distributed consensus or cross-operator fencing: those require
a peer protocol and independently persisted acknowledgements.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import uuid
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


class ContinuityError(RuntimeError):
    pass


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


class ContinuityJournal:
    """Single-writer local journal with crash-safe checkpoints and fencing tokens."""

    def __init__(self, state_dir: str | Path):
        self.root = Path(state_dir)
        self.root.mkdir(parents=True, exist_ok=True)
        self.events_path = self.root / "events.jsonl"
        self.checkpoint_path = self.root / "checkpoint.json"
        self.tasks_path = self.root / "tasks.json"
        self.lock = threading.RLock()
        if not self.tasks_path.exists():
            self._atomic_json(self.tasks_path, {"schema": 1, "tasks": {}})
        if not self.events_path.exists():
            self.events_path.touch()

    def _atomic_json(self, path: Path, value: Any) -> None:
        tmp = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
        try:
            with tmp.open("w", encoding="utf-8") as stream:
                stream.write(json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(tmp, path)
            try:
                fd = os.open(str(path.parent), os.O_RDONLY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            except OSError:
                pass
        finally:
            try:
                tmp.unlink()
            except FileNotFoundError:
                pass

    def _read_tasks(self) -> dict:
        try:
            value = json.loads(self.tasks_path.read_text("utf-8"))
        except (OSError, ValueError) as exc:
            raise ContinuityError("TASK_STATE_CORRUPT") from exc
        if not isinstance(value, dict) or value.get("schema") != 1 or not isinstance(value.get("tasks"), dict):
            raise ContinuityError("TASK_STATE_INVALID")
        return value

    def verify(self) -> dict:
        """Verify every event hash and the complete previous-hash chain."""
        previous = GENESIS
        count = 0
        seen_ids = set()
        try:
            with self.events_path.open("r", encoding="utf-8") as stream:
                for line_number, line in enumerate(stream, 1):
                    if not line.strip():
                        continue
                    event = json.loads(line)
                    event_hash = event.pop("event_hash", None)
                    if (
                        not isinstance(event, dict)
                        or event.get("seq") != count + 1
                        or event.get("previous_hash") != previous
                        or not isinstance(event.get("event_id"), str)
                        or event["event_id"] in seen_ids
                        or event_hash != _digest(event)
                    ):
                        raise ContinuityError("JOURNAL_CHAIN_INVALID_LINE_%d" % line_number)
                    seen_ids.add(event["event_id"])
                    previous = event_hash
                    count += 1
        except (OSError, ValueError) as exc:
            raise ContinuityError("JOURNAL_UNREADABLE_OR_INVALID") from exc
        return {"valid": True, "event_count": count, "head_hash": previous}

    def _events(self) -> list[dict]:
        verified = self.verify()
        events = []
        with self.events_path.open("r", encoding="utf-8") as stream:
            for line in stream:
                if line.strip():
                    events.append(json.loads(line))
        if len(events) != verified["event_count"]:
            raise ContinuityError("JOURNAL_CHANGED_DURING_READ")
        return events

    def append(self, event_type: str, payload: dict, event_id: str | None = None) -> dict:
        if not isinstance(event_type, str) or not event_type or len(event_type) > 80:
            raise ContinuityError("INVALID_EVENT_TYPE")
        if not isinstance(payload, dict) or len(_canonical(payload)) > 65536:
            raise ContinuityError("INVALID_EVENT_PAYLOAD")
        event_id = event_id or uuid.uuid4().hex
        with self.lock:
            events = self._events()
            for existing in events:
                if existing["event_id"] == event_id:
                    if existing["event_type"] != event_type or existing["payload"] != payload:
                        raise ContinuityError("IDEMPOTENCY_KEY_CONFLICT")
                    return existing
            previous = events[-1]["event_hash"] if events else GENESIS
            event = {
                "seq": len(events) + 1,
                "event_id": event_id,
                "event_type": event_type,
                "payload": payload,
                "previous_hash": previous,
            }
            event["event_hash"] = _digest(event)
            with self.events_path.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(event, sort_keys=True, ensure_ascii=False) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            return event

    def checkpoint(self, state: dict) -> dict:
        if not isinstance(state, dict) or len(_canonical(state)) > 1_000_000:
            raise ContinuityError("INVALID_CHECKPOINT_STATE")
        with self.lock:
            head = self.verify()
            document = {
                "schema": 1,
                "state": state,
                "journal_event_count": head["event_count"],
                "journal_head_hash": head["head_hash"],
            }
            document["checkpoint_hash"] = _digest(document)
            self._atomic_json(self.checkpoint_path, document)
            self.append(
                "CHECKPOINT_COMMITTED",
                {"checkpoint_hash": document["checkpoint_hash"],
                 "journal_head_hash": head["head_hash"]},
                event_id="checkpoint:" + document["checkpoint_hash"],
            )
            return document

    def recover(self) -> dict:
        """Load a verified checkpoint and report all later journal events."""
        with self.lock:
            journal = self._events()
            if not self.checkpoint_path.exists():
                checkpoint = None
                after = journal
            else:
                try:
                    checkpoint = json.loads(self.checkpoint_path.read_text("utf-8"))
                except (OSError, ValueError) as exc:
                    raise ContinuityError("CHECKPOINT_UNREADABLE") from exc
                claimed_hash = checkpoint.pop("checkpoint_hash", None)
                if checkpoint.get("schema") != 1 or claimed_hash != _digest(checkpoint):
                    raise ContinuityError("CHECKPOINT_HASH_INVALID")
                checkpoint["checkpoint_hash"] = claimed_hash
                count = checkpoint.get("journal_event_count")
                if not isinstance(count, int) or count < 0 or count > len(journal):
                    raise ContinuityError("CHECKPOINT_JOURNAL_POSITION_INVALID")
                expected = journal[count - 1]["event_hash"] if count else GENESIS
                if checkpoint.get("journal_head_hash") != expected:
                    raise ContinuityError("CHECKPOINT_JOURNAL_MISMATCH")
                after = journal[count:]
            tasks = self._read_tasks()
            recovered = []
            for task_id, task in tasks["tasks"].items():
                if task.get("status") == "RUNNING":
                    task["status"] = "QUEUED"
                    task["recovery_reason"] = "PROCESS_INTERRUPTED"
                    task["fencing_token"] = int(task.get("fencing_token", 0)) + 1
                    recovered.append(task_id)
            if recovered:
                self._atomic_json(self.tasks_path, tasks)
                self.append("INTERRUPTED_TASKS_RECOVERED", {"task_ids": sorted(recovered)})
            return {
                "checkpoint": checkpoint,
                "events_after_checkpoint": after,
                "recovered_task_ids": sorted(recovered),
                "journal": self.verify(),
            }

    def submit(self, task_id: str, payload: dict, idempotency_key: str) -> dict:
        if not task_id or not idempotency_key or not isinstance(payload, dict):
            raise ContinuityError("INVALID_TASK")
        with self.lock:
            state = self._read_tasks()
            existing = state["tasks"].get(task_id)
            if existing:
                if existing.get("idempotency_key") != idempotency_key or existing.get("payload") != payload:
                    raise ContinuityError("TASK_ID_CONFLICT")
                return existing
            task = {
                "task_id": task_id, "idempotency_key": idempotency_key,
                "payload": payload, "status": "QUEUED", "fencing_token": 0,
            }
            state["tasks"][task_id] = task
            self._atomic_json(self.tasks_path, state)
            self.append("TASK_SUBMITTED", {"task_id": task_id, "idempotency_key": idempotency_key},
                        event_id="task-submit:" + idempotency_key)
            return task

    def claim(self, task_id: str, owner_id: str) -> dict:
        if not owner_id:
            raise ContinuityError("INVALID_OWNER")
        with self.lock:
            state = self._read_tasks()
            task = state["tasks"].get(task_id)
            if task is None:
                raise ContinuityError("TASK_NOT_FOUND")
            if task["status"] != "QUEUED":
                raise ContinuityError("TASK_NOT_QUEUED")
            token = int(task.get("fencing_token", 0)) + 1
            task.update(status="RUNNING", owner_id=owner_id, fencing_token=token)
            self._atomic_json(self.tasks_path, state)
            self.append("TASK_CLAIMED", {"task_id": task_id, "owner_id": owner_id, "fencing_token": token})
            return {"task_id": task_id, "owner_id": owner_id, "fencing_token": token,
                    "payload": task["payload"]}

    def complete(self, task_id: str, fencing_token: int, result: dict) -> dict:
        if not isinstance(result, dict):
            raise ContinuityError("INVALID_TASK_RESULT")
        with self.lock:
            state = self._read_tasks()
            task = state["tasks"].get(task_id)
            if task is None:
                raise ContinuityError("TASK_NOT_FOUND")
            if task["status"] != "RUNNING" or task.get("fencing_token") != fencing_token:
                raise ContinuityError("STALE_FENCING_TOKEN")
            task.update(status="COMPLETED", result=result)
            self._atomic_json(self.tasks_path, state)
            self.append("TASK_COMPLETED", {"task_id": task_id, "fencing_token": fencing_token,
                                           "result_hash": _digest(result)})
            return task
