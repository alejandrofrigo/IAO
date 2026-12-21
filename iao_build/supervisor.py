from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import signal
import socket
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

LOG = logging.getLogger("iao.build")
DEFAULT_ALLOWLIST = frozenset({"self_check", "run_tests", "build_container", "checkpoint", "plan", "review", "security_audit"})

@dataclass(frozen=True)
class Task:
    task_id: str
    kind: str
    payload: dict[str, Any]
    dedupe_key: str
    status: str
    lease_owner: str | None
    lease_until: float | None
    attempts: int
    checkpoint: dict[str, Any] | None

class Queue:
    def __init__(self, path: str | os.PathLike[str], *, lease_seconds: int = 120):
        self.path = str(path)
        self.lease_seconds = lease_seconds
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self.db = sqlite3.connect(self.path, check_same_thread=False, timeout=30)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("PRAGMA busy_timeout=30000")
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS tasks(
              task_id TEXT PRIMARY KEY,
              kind TEXT NOT NULL,
              payload TEXT NOT NULL,
              dedupe_key TEXT NOT NULL UNIQUE,
              status TEXT NOT NULL,
              lease_owner TEXT,
              lease_until REAL,
              attempts INTEGER NOT NULL DEFAULT 0,
              checkpoint TEXT,
              created_at REAL NOT NULL,
              updated_at REAL NOT NULL,
              last_error TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_tasks_claim ON tasks(status, lease_until, created_at);
            CREATE TABLE IF NOT EXISTS audit(
              id INTEGER PRIMARY KEY AUTOINCREMENT,
              ts REAL NOT NULL,
              event TEXT NOT NULL,
              task_id TEXT,
              detail TEXT NOT NULL
            );
            """
        )
        self.db.commit()

    def _audit(self, event: str, task_id: str | None, detail: dict[str, Any]) -> None:
        safe = {k: v for k, v in detail.items() if k not in {"secret", "token", "signature", "payload"}}
        self.db.execute("INSERT INTO audit(ts,event,task_id,detail) VALUES (?,?,?,?)",
                        (time.time(), event, task_id, json.dumps(safe, sort_keys=True)))
        self.db.commit()

    def enqueue(self, kind: str, payload: dict[str, Any], dedupe_key: str) -> tuple[str, bool]:
        now = time.time()
        task_id = str(uuid.uuid4())
        with self._lock:
            cur = self.db.execute(
                "INSERT OR IGNORE INTO tasks(task_id,kind,payload,dedupe_key,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?)",
                (task_id, kind, json.dumps(payload, sort_keys=True), dedupe_key, "queued", now, now),
            )
            self.db.commit()
            if cur.rowcount == 0:
                row = self.db.execute("SELECT task_id FROM tasks WHERE dedupe_key=?", (dedupe_key,)).fetchone()
                return row["task_id"], False
            self._audit("enqueue", task_id, {"kind": kind, "dedupe_key": dedupe_key})
            return task_id, True

    def enqueue_authorized(self, authorizer: "Authorizer", kind: str, payload: dict[str, Any], dedupe_key: str, signature: str) -> tuple[str, bool]:
        """Enqueue only a task carrying a valid primary-device authorization proof."""
        if not authorizer.verify(kind, payload, signature):
            self._audit("enqueue_rejected", None, {"kind": kind, "dedupe_key": dedupe_key, "reason": "invalid_signature_or_allowlist"})
            raise PermissionError("task_authorization_failed")
        return self.enqueue(kind, payload, dedupe_key)

    def recover_expired(self) -> int:
        now = time.time()
        with self._lock:
            cur = self.db.execute(
                "UPDATE tasks SET status='queued', lease_owner=NULL, lease_until=NULL, updated_at=? "
                "WHERE status='running' AND lease_until IS NOT NULL AND lease_until < ?",
                (now, now),
            )
            self.db.commit()
            if cur.rowcount:
                self._audit("recover_expired", None, {"count": cur.rowcount})
            return cur.rowcount

    def claim(self, owner: str) -> Task | None:
        # Expire old leases first, then serialize selection + lease assignment
        # across *all* Queue instances/processes using SQLite's write lock.
        self.recover_expired()
        now = time.time()
        until = now + self.lease_seconds
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    "SELECT * FROM tasks WHERE status='queued' ORDER BY created_at LIMIT 1"
                ).fetchone()
                if row is None:
                    self.db.commit()
                    return None
                claimed = self.db.execute(
                    "UPDATE tasks SET status='running',lease_owner=?,lease_until=?,"
                    "attempts=attempts+1,updated_at=? WHERE task_id=? AND status='queued'",
                    (owner, until, now, row["task_id"]),
                )
                if claimed.rowcount != 1:
                    self.db.rollback()
                    return None
                self._audit("claim", row["task_id"], {"owner": owner})
                row = self.db.execute(
                    "SELECT * FROM tasks WHERE task_id=?", (row["task_id"],)
                ).fetchone()
                return Task(
                    row["task_id"], row["kind"], json.loads(row["payload"]),
                    row["dedupe_key"], row["status"], row["lease_owner"],
                    row["lease_until"], row["attempts"],
                    json.loads(row["checkpoint"]) if row["checkpoint"] else None,
                )
            except Exception:
                self.db.rollback()
                raise

    def heartbeat(self, task_id: str, owner: str) -> bool:
        now = time.time()
        with self._lock:
            cur = self.db.execute(
                "UPDATE tasks SET lease_until=?,updated_at=? WHERE task_id=? AND status='running' AND lease_owner=? AND lease_until IS NOT NULL AND lease_until>=?",
                (now + self.lease_seconds, now, task_id, owner, now),
            )
            self.db.commit()
            return cur.rowcount == 1

    def checkpoint(self, task_id: str, owner: str, value: dict[str, Any]) -> bool:
        with self._lock:
            cur = self.db.execute(
                "UPDATE tasks SET checkpoint=?,updated_at=? WHERE task_id=? AND status='running' AND lease_owner=? AND lease_until IS NOT NULL AND lease_until>=?",
                (json.dumps(value, sort_keys=True), time.time(), task_id, owner, time.time()),
            )
            self.db.commit()
            if cur.rowcount:
                self._audit("checkpoint", task_id, {"owner": owner, "keys": sorted(value)})
            return cur.rowcount == 1

    def finish(self, task_id: str, owner: str, *, ok: bool, error: str | None = None) -> bool:
        with self._lock:
            cur = self.db.execute(
                "UPDATE tasks SET status=?,lease_owner=NULL,lease_until=NULL,updated_at=?,last_error=? "
                "WHERE task_id=? AND status='running' AND lease_owner=? AND lease_until IS NOT NULL AND lease_until>=?",
                ("done" if ok else "failed", time.time(), error[:500] if error else None, task_id, owner, time.time()),
            )
            self.db.commit()
            if cur.rowcount:
                self._audit("finish", task_id, {"owner": owner, "ok": ok, "error": bool(error)})
            return cur.rowcount == 1

    def metrics(self) -> dict[str, int]:
        rows = self.db.execute("SELECT status,COUNT(*) c FROM tasks GROUP BY status").fetchall()
        out = {r["status"]: r["c"] for r in rows}
        out["audit_events"] = self.db.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
        return out

class Authorizer:
    def __init__(self, key: bytes, allowlist: Iterable[str] = DEFAULT_ALLOWLIST):
        self.key = key
        self.allowlist = frozenset(allowlist)

    def verify(self, kind: str, payload: dict[str, Any], signature: str) -> bool:
        if kind not in self.allowlist:
            return False
        body = json.dumps({"kind": kind, "payload": payload}, sort_keys=True, separators=(",", ":")).encode()
        expected = hmac.new(self.key, body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, signature)

class Supervisor:
    def __init__(self, queue: Queue, authorizer: Authorizer, handlers: dict[str, Callable[[Task, Callable[[dict[str, Any]], None]], None]],
                 *, max_concurrency: int = 1, poll_seconds: float = 1.0, worker_id: str | None = None):
        self.queue, self.authorizer, self.handlers = queue, authorizer, handlers
        self.max_concurrency, self.poll_seconds = max_concurrency, poll_seconds
        self.worker_id = worker_id or f"{socket.gethostname()}:{os.getpid()}"
        self.stop_event = threading.Event()
        self._active = 0
        self._guard = threading.Lock()

    def request_stop(self, *_: Any) -> None:
        LOG.info("shutdown_requested")
        self.stop_event.set()

    def run(self) -> None:
        signal.signal(signal.SIGTERM, self.request_stop)
        signal.signal(signal.SIGINT, self.request_stop)
        LOG.info("supervisor_started worker_id=%s max_concurrency=%d", self.worker_id, self.max_concurrency)
        while not self.stop_event.is_set():
            if self._active >= self.max_concurrency:
                time.sleep(self.poll_seconds)
                continue
            task = self.queue.claim(self.worker_id)
            if task is None:
                time.sleep(self.poll_seconds)
                continue
            with self._guard:
                self._active += 1
            threading.Thread(target=self._execute, args=(task,), daemon=True).start()

    def _execute(self, task: Task) -> None:
        hb_stop = threading.Event()
        def heartbeat() -> None:
            while not hb_stop.wait(max(1.0, self.queue.lease_seconds / 3)):
                if not self.queue.heartbeat(task.task_id, self.worker_id):
                    return
        threading.Thread(target=heartbeat, daemon=True).start()
        try:
            if task.kind not in self.authorizer.allowlist:
                raise PermissionError(f"task_kind_not_allowlisted:{task.kind}")
            handler = self.handlers.get(task.kind)
            if handler is None:
                raise RuntimeError(f"handler_not_allowlisted:{task.kind}")
            handler(task, lambda cp: self.queue.checkpoint(task.task_id, self.worker_id, cp))
            self.queue.finish(task.task_id, self.worker_id, ok=True)
        except Exception as exc:
            LOG.error("task_failed task_id=%s kind=%s error=%s", task.task_id, task.kind, type(exc).__name__)
            self.queue.finish(task.task_id, self.worker_id, ok=False, error=type(exc).__name__)
        finally:
            hb_stop.set()
            with self._guard:
                self._active -= 1

def build_hmac_signature(key: bytes, kind: str, payload: dict[str, Any]) -> str:
    body = json.dumps({"kind": kind, "payload": payload}, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(key, body, hashlib.sha256).hexdigest()
