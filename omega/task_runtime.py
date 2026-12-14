"""Durable, bounded task queue for IAO workers.

Only explicitly registered handlers can perform work. Payloads are data, never
executable code. SQLite transactions make claims atomic across processes.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable


@dataclass(frozen=True)
class Task:
    task_id: str
    task_type: str
    payload: dict[str, Any]
    attempts: int
    max_attempts: int


class DurableTaskQueue:
    """SQLite-backed queue with idempotency, leases, retries and dead lettering."""

    def __init__(self, database: str | Path, *, lease_seconds: int = 300) -> None:
        if lease_seconds < 15:
            raise ValueError("lease_seconds must be at least 15")
        self.database = str(database)
        self.lease_seconds = lease_seconds
        Path(self.database).parent.mkdir(parents=True, exist_ok=True)
        with self._connection() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""
                CREATE TABLE IF NOT EXISTS tasks (
                    task_id TEXT PRIMARY KEY,
                    task_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    priority INTEGER NOT NULL DEFAULT 0,
                    state TEXT NOT NULL CHECK(state IN
                        ('queued','running','succeeded','failed')),
                    attempts INTEGER NOT NULL DEFAULT 0,
                    max_attempts INTEGER NOT NULL,
                    available_at REAL NOT NULL,
                    lease_owner TEXT,
                    lease_until REAL,
                    last_error TEXT,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS tasks_ready_idx ON tasks(state, available_at, priority DESC, created_at)")
            db.execute("CREATE INDEX IF NOT EXISTS tasks_lease_idx ON tasks(state, lease_until)")

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database, timeout=10, isolation_level=None, check_same_thread=False)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA busy_timeout=10000")
        return db

    @contextmanager
    def _connection(self):
        db = self._connect()
        try:
            yield db
        finally:
            db.close()

    def enqueue(self, task_type: str, payload: dict[str, Any], idempotency_key: str,
                *, priority: int = 0, max_attempts: int = 3) -> tuple[str, bool]:
        if not task_type or len(task_type) > 96:
            raise ValueError("invalid task_type")
        if not idempotency_key or len(idempotency_key) > 200:
            raise ValueError("invalid idempotency_key")
        if not isinstance(payload, dict):
            raise ValueError("payload must be an object")
        if not 1 <= max_attempts <= 20:
            raise ValueError("max_attempts must be between 1 and 20")
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        now, task_id = time.time(), str(uuid.uuid4())
        with self._connection() as db:
            try:
                db.execute(
                    """INSERT INTO tasks
                    (task_id,task_type,payload_json,idempotency_key,priority,state,
                     max_attempts,available_at,created_at,updated_at)
                    VALUES (?,?,?,?,?,'queued',?,?,?,?)""",
                    (task_id, task_type, encoded, idempotency_key, int(priority),
                     max_attempts, now, now, now),
                )
                return task_id, True
            except sqlite3.IntegrityError:
                row = db.execute("SELECT task_id FROM tasks WHERE idempotency_key=?",
                                 (idempotency_key,)).fetchone()
                if row is None:
                    raise
                return str(row["task_id"]), False

    def _requeue_expired(self, db: sqlite3.Connection, now: float) -> None:
        db.execute(
            """UPDATE tasks SET
                 state=CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'queued' END,
                 lease_owner=NULL, lease_until=NULL,
                 last_error=COALESCE(last_error,'worker lease expired'),
                 available_at=?, updated_at=?
               WHERE state='running' AND lease_until < ?""", (now, now, now)
        )

    def claim(self, worker_id: str) -> Task | None:
        if not worker_id:
            raise ValueError("worker_id is required")
        now = time.time()
        with self._connection() as db:
            db.execute("BEGIN IMMEDIATE")
            self._requeue_expired(db, now)
            row = db.execute(
                """SELECT * FROM tasks WHERE state='queued' AND available_at <= ?
                   ORDER BY priority DESC, created_at ASC LIMIT 1""", (now,)
            ).fetchone()
            if row is None:
                db.commit()
                return None
            changed = db.execute(
                """UPDATE tasks SET state='running', attempts=attempts+1,
                     lease_owner=?, lease_until=?, updated_at=?
                   WHERE task_id=? AND state='queued'""",
                (worker_id, now + self.lease_seconds, now, row["task_id"])
            ).rowcount
            db.commit()
            if changed != 1:
                return None
            return Task(str(row["task_id"]), str(row["task_type"]),
                        json.loads(row["payload_json"]), int(row["attempts"]) + 1,
                        int(row["max_attempts"]))

    def heartbeat(self, task_id: str, worker_id: str) -> bool:
        now = time.time()
        with self._connection() as db:
            changed = db.execute(
                """UPDATE tasks SET lease_until=?,updated_at=?
                   WHERE task_id=? AND state='running' AND lease_owner=?""",
                (now + self.lease_seconds, now, task_id, worker_id)
            ).rowcount
            return changed == 1

    def complete(self, task_id: str, worker_id: str) -> bool:
        with self._connection() as db:
            changed = db.execute(
                """UPDATE tasks SET state='succeeded',lease_owner=NULL,
                     lease_until=NULL,updated_at=?
                   WHERE task_id=? AND state='running' AND lease_owner=?""",
                (time.time(), task_id, worker_id)
            ).rowcount
            return changed == 1

    def fail(self, task_id: str, worker_id: str, error: str) -> bool:
        now, safe_error = time.time(), str(error).replace("\n", " ")[:500]
        with self._connection() as db:
            row = db.execute(
                """SELECT attempts,max_attempts FROM tasks
                   WHERE task_id=? AND state='running' AND lease_owner=?""",
                (task_id, worker_id)
            ).fetchone()
            if row is None:
                return False
            terminal = int(row["attempts"]) >= int(row["max_attempts"])
            delay = min(300, 2 ** min(int(row["attempts"]), 8))
            changed = db.execute(
                """UPDATE tasks SET state=?,available_at=?,lease_owner=NULL,
                     lease_until=NULL,last_error=?,updated_at=?
                   WHERE task_id=? AND state='running' AND lease_owner=?""",
                ("failed" if terminal else "queued", now + delay, safe_error,
                 now, task_id, worker_id)
            ).rowcount
            return changed == 1

    def counts(self) -> dict[str, int]:
        with self._connection() as db:
            rows = db.execute("SELECT state,COUNT(*) AS n FROM tasks GROUP BY state").fetchall()
        result = {"queued": 0, "running": 0, "succeeded": 0, "failed": 0}
        result.update({str(row["state"]): int(row["n"]) for row in rows})
        return result


Handler = Callable[[dict[str, Any]], Any]


class AdaptiveWorkerPool:
    """Bounded worker pool that scales concurrency from queue pressure."""

    def __init__(self, queue: DurableTaskQueue, handlers: dict[str, Handler], *,
                 worker_id: str | None = None, initial_concurrency: int = 1,
                 max_concurrency: int = 8, scale_up_after: int = 3,
                 idle_down_after: int = 10) -> None:
        if not handlers:
            raise ValueError("at least one explicit task handler is required")
        if not 1 <= initial_concurrency <= max_concurrency <= 64:
            raise ValueError("concurrency must satisfy 1 <= initial <= max <= 64")
        self.queue, self.handlers = queue, dict(handlers)
        self.worker_id = worker_id or f"iao-{uuid.uuid4()}"
        self.concurrency, self.max_concurrency = initial_concurrency, max_concurrency
        self.scale_up_after, self.idle_down_after = max(1, scale_up_after), max(1, idle_down_after)
        self._busy_streak = self._idle_streak = 0
        self._executor = ThreadPoolExecutor(max_workers=max_concurrency, thread_name_prefix="iao-task")
        self._futures: set[Future[Any]] = set()
        self._lock = threading.Lock()

    def _execute(self, task: Task) -> None:
        handler = self.handlers.get(task.task_type)
        if handler is None:
            self.queue.fail(task.task_id, self.worker_id, "no handler registered")
            return
        stop_heartbeat = threading.Event()

        def keep_lease_alive() -> None:
            interval = max(5.0, self.queue.lease_seconds / 3)
            while not stop_heartbeat.wait(interval):
                if not self.queue.heartbeat(task.task_id, self.worker_id):
                    return

        heartbeat = threading.Thread(target=keep_lease_alive, daemon=True)
        heartbeat.start()
        try:
            handler(task.payload)
        except Exception as exc:
            self.queue.fail(task.task_id, self.worker_id, type(exc).__name__)
        else:
            self.queue.complete(task.task_id, self.worker_id)
        finally:
            stop_heartbeat.set()
            heartbeat.join(timeout=2)

    def run_once(self) -> dict[str, int]:
        with self._lock:
            self._futures = {future for future in self._futures if not future.done()}
            free = max(0, self.concurrency - len(self._futures))
            started = 0
            for _ in range(free):
                task = self.queue.claim(self.worker_id)
                if task is None:
                    break
                self._futures.add(self._executor.submit(self._execute, task))
                started += 1
            backlog = self.queue.counts()["queued"]
            if backlog > 0 and started > 0:
                self._busy_streak += 1
                self._idle_streak = 0
                if self._busy_streak >= self.scale_up_after:
                    self.concurrency = min(self.max_concurrency, self.concurrency + 1)
                    self._busy_streak = 0
            elif started == 0 and not self._futures:
                self._idle_streak += 1
                self._busy_streak = 0
                if self._idle_streak >= self.idle_down_after:
                    self.concurrency = max(1, self.concurrency - 1)
                    self._idle_streak = 0
            else:
                self._idle_streak = 0
            return {"started": started, "active": len(self._futures),
                    "concurrency": self.concurrency, "queued": backlog}

    def serve(self, stop_event: threading.Event, poll_seconds: float = 1.0) -> None:
        if poll_seconds < 0.1:
            raise ValueError("poll_seconds must be at least 0.1")
        try:
            while not stop_event.is_set():
                self.run_once()
                stop_event.wait(poll_seconds)
        finally:
            self._executor.shutdown(wait=True, cancel_futures=False)


def configured_worker_limits() -> tuple[int, int]:
    initial = int(os.environ.get("IAO_WORKER_CONCURRENCY", "1"))
    maximum = int(os.environ.get("IAO_WORKER_MAX_CONCURRENCY", "8"))
    if not 1 <= initial <= maximum <= 64:
        raise ValueError("invalid IAO worker concurrency configuration")
    return initial, maximum
