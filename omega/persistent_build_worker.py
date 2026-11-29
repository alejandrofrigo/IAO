"""Durable, signed-task build worker for an authorized dedicated host."""
from __future__ import annotations
import hashlib, hmac, json, os, signal, sqlite3, threading, time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

ALLOWED_ACTIONS = {"self_check", "capability_scan", "improvement_plan"}
TERMINAL = {"SUCCEEDED", "FAILED", "CANCELLED"}
SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks(
 id TEXT PRIMARY KEY, action TEXT NOT NULL, payload TEXT NOT NULL,
 signature TEXT NOT NULL, status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
 lease_owner TEXT, lease_until REAL, heartbeat_at REAL, checkpoint TEXT,
 result TEXT, created_at REAL NOT NULL, updated_at REAL NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_task_dedupe ON tasks(action, signature);
CREATE TABLE IF NOT EXISTS audit(
 id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT, event TEXT NOT NULL,
 detail TEXT NOT NULL, ts REAL NOT NULL
);
"""

@dataclass(frozen=True)
class Task:
    task_id: str
    action: str
    payload: dict[str, Any]
    signature: str

class DurableQueue:
    def __init__(self, db_path: str, worker_id: str, lease_seconds: int = 60):
        self.db_path, self.worker_id, self.lease_seconds = db_path, worker_id, lease_seconds
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as c: c.executescript(SCHEMA)

    def _connect(self):
        c = sqlite3.connect(self.db_path, timeout=30, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=FULL")
        return c

    def submit(self, task: Task) -> str:
        if task.action not in ALLOWED_ACTIONS: raise ValueError("action_not_allowlisted")
        now = time.time()
        with self._connect() as c:
            try:
                c.execute("INSERT INTO tasks VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                          (task.task_id, task.action, json.dumps(task.payload, sort_keys=True),
                           task.signature, "QUEUED", 0, None, None, None, None, None, now, now))
                self._audit(c, task.task_id, "QUEUED", "accepted")
                return task.task_id
            except sqlite3.IntegrityError:
                row = c.execute("SELECT id FROM tasks WHERE action=? AND signature=?",
                                (task.action, task.signature)).fetchone()
                return row["id"]

    def claim(self):
        now = time.time()
        with self._connect() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT * FROM tasks WHERE status='QUEUED' OR (status='RUNNING' AND lease_until<?) ORDER BY created_at LIMIT 1", (now,)).fetchone()
            if not row:
                c.execute("COMMIT"); return None
            c.execute("UPDATE tasks SET status='RUNNING', lease_owner=?, lease_until=?, heartbeat_at=?, attempts=attempts+1, updated_at=? WHERE id=?",
                      (self.worker_id, now+self.lease_seconds, now, now, row["id"]))
            self._audit(c, row["id"], "RUNNING", "lease_acquired")
            c.execute("COMMIT")
            return c.execute("SELECT * FROM tasks WHERE id=?", (row["id"],)).fetchone()

    def heartbeat(self, task_id: str):
        now = time.time()
        with self._connect() as c:
            c.execute("UPDATE tasks SET heartbeat_at=?, lease_until=?, updated_at=? WHERE id=? AND status='RUNNING' AND lease_owner=?",
                      (now, now+self.lease_seconds, now, task_id, self.worker_id))

    def checkpoint(self, task_id: str, value: dict[str, Any]):
        with self._connect() as c:
            c.execute("UPDATE tasks SET checkpoint=?, updated_at=? WHERE id=? AND lease_owner=?",
                      (json.dumps(value, sort_keys=True), time.time(), task_id, self.worker_id))
            self._audit(c, task_id, "CHECKPOINT", json.dumps(value, sort_keys=True))

    def finish(self, task_id: str, status: str, result: dict[str, Any]):
        if status not in TERMINAL: raise ValueError("invalid_terminal_status")
        with self._connect() as c:
            c.execute("UPDATE tasks SET status=?, result=?, updated_at=? WHERE id=? AND lease_owner=?",
                      (status, json.dumps(result, sort_keys=True), time.time(), task_id, self.worker_id))
            self._audit(c, task_id, status, json.dumps(result, sort_keys=True))

    def metrics(self):
        with self._connect() as c:
            rows = c.execute("SELECT status, COUNT(*) n FROM tasks GROUP BY status").fetchall()
        return {r["status"]: r["n"] for r in rows}

    @staticmethod
    def _audit(c, task_id, event, detail):
        c.execute("INSERT INTO audit(task_id,event,detail,ts) VALUES(?,?,?,?)",
                  (task_id, event, detail.replace("\n", " ")[:1000], time.time()))

class SignedTaskVerifier:
    def __init__(self, secret: bytes): self.secret = secret
    def sign(self, action, payload):
        msg = json.dumps({"action": action, "payload": payload}, sort_keys=True).encode()
        return hmac.new(self.secret, msg, hashlib.sha256).hexdigest()
    def verify(self, task: Task):
        return hmac.compare_digest(task.signature, self.sign(task.action, task.payload))

class Worker:
    def __init__(self, queue, verifier, handlers, max_concurrency=1):
        self.queue, self.verifier, self.handlers = queue, verifier, handlers
        self.max_concurrency, self.stop_event = max_concurrency, threading.Event()
        self.active = threading.Semaphore(max_concurrency)

    def run_forever(self, poll_seconds=1.0):
        def stop(*_): self.stop_event.set()
        signal.signal(signal.SIGTERM, stop); signal.signal(signal.SIGINT, stop)
        while not self.stop_event.is_set():
            row = self.queue.claim()
            if not row:
                self.stop_event.wait(poll_seconds); continue
            self.active.acquire()
            threading.Thread(target=self._run_one, args=(row,), daemon=True).start()

    def _run_one(self, row):
        try:
            task = Task(row["id"], row["action"], json.loads(row["payload"]), row["signature"])
            if not self.verifier.verify(task):
                self.queue.finish(task.task_id, "FAILED", {"error": "invalid_signature"}); return
            handler = self.handlers.get(task.action)
            if not handler:
                self.queue.finish(task.task_id, "FAILED", {"error": "handler_not_allowlisted"}); return
            result = handler(task.payload, lambda cp: self.queue.checkpoint(task.task_id, cp))
            self.queue.finish(task.task_id, "SUCCEEDED", result)
        except Exception as exc:
            self.queue.finish(row["id"], "FAILED", {"error": type(exc).__name__})
        finally: self.active.release()
