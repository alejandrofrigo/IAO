"""Durable, lease-based supervisor for authorized IAO construction tasks.

This process is intentionally independent from GitHub Actions. It is designed to
run as a long-lived process on an authorized host, with all state kept in a
SQLite database on the persistent state volume. It never executes arbitrary
payloads: only registered task kinds with signed authorization metadata may run.
"""
from __future__ import annotations

import hashlib
import json
import os
import signal
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Mapping

AuthorizationVerifier = Callable[[str, str, Mapping[str, object]], bool]


class BuildLeaseLost(RuntimeError):
    """Raised when a handler tries to checkpoint after losing its lease."""


SCHEMA_VERSION = 1
DEFAULT_LEASE_SECONDS = 120
DEFAULT_HEARTBEAT_SECONDS = 20
MAX_CONCURRENCY = 4
_SENSITIVE_EVENT_KEY_PARTS = ("authorization", "token", "secret", "signature", "credential", "password", "api_key", "private_key", "payload")
ALLOWED_KINDS = frozenset({"self_check", "capability_scan", "improvement_plan"})


def _sanitize_metadata(value: object, *, depth: int = 0) -> object:
    """Bound and redact structured metadata before it reaches state or audit events."""
    if depth > 6:
        return "[TRUNCATED]"
    if isinstance(value, Mapping):
        clean: dict[str, object] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= 64:
                clean["_truncated"] = True
                break
            name = str(key)[:128]
            lowered = name.lower().replace("-", "_")
            if any(part in lowered for part in _SENSITIVE_EVENT_KEY_PARTS):
                clean[name] = "[REDACTED]"
            else:
                clean[name] = _sanitize_metadata(item, depth=depth + 1)
        return clean
    if isinstance(value, (list, tuple)):
        return [_sanitize_metadata(item, depth=depth + 1) for item in value[:64]]
    if isinstance(value, str):
        return value[:512]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return f"[UNSUPPORTED:{type(value).__name__}]"


def _digest(value: object) -> str:
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


@dataclass(frozen=True)
class BuildTask:
    task_id: str
    dedupe_key: str
    kind: str
    payload: Mapping[str, object]
    authorization_digest: str


class PersistentBuildQueue:
    def __init__(self, db_path: str | Path, *, authorization_verifier: AuthorizationVerifier) -> None:
        if not callable(authorization_verifier):
            raise RuntimeError("BUILD_AUTHORIZATION_VERIFIER_REQUIRED")
        self.db_path = Path(db_path)
        self.authorization_verifier = authorization_verifier
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self.db_path, timeout=30, isolation_level=None, check_same_thread=False
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.executescript(
                """
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=FULL;
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS build_tasks (
                    task_id TEXT PRIMARY KEY,
                    dedupe_key TEXT NOT NULL UNIQUE,
                    kind TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    authorization_digest TEXT NOT NULL,
                    state TEXT NOT NULL CHECK (state IN
                      ('QUEUED','RUNNING','CHECKPOINTED','SUCCEEDED','FAILED','CANCELLED')),
                    attempts INTEGER NOT NULL DEFAULT 0,
                    lease_owner TEXT,
                    lease_until REAL,
                    checkpoint_json TEXT,
                    result_json TEXT,
                    error_code TEXT,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_build_tasks_claim
                    ON build_tasks(state, lease_until, created_at);
                CREATE TABLE IF NOT EXISTS build_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    task_id TEXT,
                    event_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at REAL NOT NULL
                );
                """
            )
            self._conn.execute(
                "INSERT OR IGNORE INTO meta(key,value) VALUES('schema_version',?)",
                (str(SCHEMA_VERSION),),
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def enqueue(
        self,
        *,
        kind: str,
        payload: Mapping[str, object],
        authorization_digest: str,
        dedupe_key: str | None = None,
    ) -> str:
        if kind not in ALLOWED_KINDS:
            raise ValueError("BUILD_TASK_KIND_NOT_ALLOWLISTED")
        if not authorization_digest or len(authorization_digest) > 128:
            raise ValueError("BUILD_AUTHORIZATION_DIGEST_REQUIRED")
        # Never persist raw task metadata: redact secret-bearing fields before
        # authorization, deduplication, storage, or later worker execution.
        safe_payload = _sanitize_metadata(payload)
        if not isinstance(safe_payload, dict):
            raise ValueError("BUILD_TASK_PAYLOAD_INVALID")
        if not self.authorization_verifier(authorization_digest, kind, safe_payload):
            raise ValueError("BUILD_AUTHORIZATION_NOT_AUTHORIZED")
        if dedupe_key is not None:
            if not isinstance(dedupe_key, str) or not dedupe_key or len(dedupe_key) > 512:
                raise ValueError("BUILD_DEDUPE_KEY_INVALID")
            # Caller-provided idempotency keys can accidentally contain tokens or
            # user data. Persist and audit only a one-way, kind-scoped digest.
            dedupe = _digest({"kind": kind, "caller_dedupe_key": dedupe_key})
        else:
            dedupe = _digest({"kind": kind, "payload": safe_payload})
        task_id = "build-" + uuid.uuid4().hex
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT task_id FROM build_tasks WHERE dedupe_key=?", (dedupe,)
            ).fetchone()
            if row:
                return str(row["task_id"])
            self._conn.execute(
                """INSERT INTO build_tasks(
                    task_id,dedupe_key,kind,payload_json,authorization_digest,state,
                    created_at,updated_at
                ) VALUES(?,?,?,?,?,'QUEUED',?,?)""",
                (
                    task_id,
                    dedupe,
                    kind,
                    json.dumps(safe_payload, sort_keys=True),
                    authorization_digest,
                    now,
                    now,
                ),
            )
            self._event(task_id, "QUEUED", {"kind": kind, "dedupe_key": dedupe})
        return task_id

    def _event(self, task_id: str, event_type: str, payload: Mapping[str, object]) -> None:
        self._conn.execute(
            "INSERT INTO build_events(task_id,event_type,payload_json,created_at) VALUES(?,?,?,?)",
            (task_id, event_type, json.dumps(_sanitize_metadata(payload), sort_keys=True), time.time()),
        )

    def recover_expired(self) -> int:
        now = time.time()
        with self._lock:
            rows = self._conn.execute(
                """SELECT task_id FROM build_tasks
                   WHERE state IN ('RUNNING','CHECKPOINTED')
                     AND lease_until IS NOT NULL AND lease_until < ?""",
                (now,),
            ).fetchall()
            for row in rows:
                self._conn.execute(
                    """UPDATE build_tasks
                       SET state='QUEUED', lease_owner=NULL, lease_until=NULL,
                           updated_at=?
                       WHERE task_id=?""",
                    (now, row["task_id"]),
                )
                self._event(row["task_id"], "LEASE_EXPIRED_REQUEUED", {})
            return len(rows)

    def claim(self, owner: str, lease_seconds: int = DEFAULT_LEASE_SECONDS) -> sqlite3.Row | None:
        now = time.time()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    """SELECT * FROM build_tasks
                       WHERE state='QUEUED'
                       ORDER BY created_at LIMIT 1"""
                ).fetchone()
                if row is None:
                    self._conn.execute("COMMIT")
                    return None
                # Revalidate persisted authorization at claim time. Queue contents
                # may survive process restarts and must not become trusted merely
                # because they were once written to SQLite.
                payload = json.loads(row["payload_json"])
                if not self.authorization_verifier(
                    str(row["authorization_digest"]), str(row["kind"]), payload
                ):
                        self._conn.execute(
                            """UPDATE build_tasks SET state='FAILED',
                               error_code='BUILD_AUTHORIZATION_NOT_AUTHORIZED',
                               updated_at=? WHERE task_id=? AND state='QUEUED'""",
                            (now, row["task_id"]),
                        )
                        self._event(
                            str(row["task_id"]),
                            "AUTHORIZATION_REJECTED_AT_CLAIM",
                            {},
                        )
                        self._conn.execute("COMMIT")
                        return None
                until = now + lease_seconds
                self._conn.execute(
                    """UPDATE build_tasks SET state='RUNNING', lease_owner=?,
                       lease_until=?, attempts=attempts+1, updated_at=?
                       WHERE task_id=? AND state='QUEUED'""",
                    (owner, until, now, row["task_id"]),
                )
                self._event(row["task_id"], "CLAIMED", {"owner": owner, "lease_until": until})
                self._conn.execute("COMMIT")
                return self._conn.execute(
                    "SELECT * FROM build_tasks WHERE task_id=?", (row["task_id"],)
                ).fetchone()
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def heartbeat(self, task_id: str, owner: str, lease_seconds: int = DEFAULT_LEASE_SECONDS) -> bool:
        now = time.time()
        with self._lock:
            cur = self._conn.execute(
                """UPDATE build_tasks SET lease_until=?, updated_at=?
                   WHERE task_id=? AND lease_owner=? AND state IN ('RUNNING','CHECKPOINTED')
                     AND lease_until IS NOT NULL AND lease_until>=?""",
                (now + lease_seconds, now, task_id, owner, now),
            )
            if cur.rowcount:
                self._event(task_id, "HEARTBEAT", {"owner": owner})
            return cur.rowcount == 1

    def checkpoint(self, task_id: str, owner: str, checkpoint: Mapping[str, object]) -> bool:
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT kind FROM build_tasks WHERE task_id=? AND lease_owner=? AND state IN ('RUNNING','CHECKPOINTED') AND lease_until IS NOT NULL AND lease_until>=?",
                (task_id, owner, now),
            ).fetchone()
            if row is None:
                return False
            enriched = _sanitize_metadata({"kind": str(row["kind"]), **dict(checkpoint)})
            cur = self._conn.execute(
                """UPDATE build_tasks SET state='CHECKPOINTED', checkpoint_json=?, updated_at=?
                   WHERE task_id=? AND lease_owner=? AND state IN ('RUNNING','CHECKPOINTED')
                     AND lease_until IS NOT NULL AND lease_until>=?""",
                (json.dumps(enriched, sort_keys=True), now, task_id, owner, now),
            )
            if cur.rowcount:
                self._event(task_id, "CHECKPOINT", {"checkpoint": checkpoint})
            return cur.rowcount == 1

    def finish(self, task_id: str, owner: str, *, success: bool, result: Mapping[str, object] | None = None, error_code: str | None = None) -> bool:
        now = time.time()
        state = "SUCCEEDED" if success else "FAILED"
        with self._lock:
            cur = self._conn.execute(
                """UPDATE build_tasks SET state=?, result_json=?, error_code=?,
                   lease_owner=NULL, lease_until=NULL, updated_at=?
                   WHERE task_id=? AND lease_owner=? AND state IN ('RUNNING','CHECKPOINTED')
                     AND lease_until IS NOT NULL AND lease_until>=?""",
                (
                    state,
                    json.dumps(_sanitize_metadata(result or {}), sort_keys=True),
                    error_code,
                    now,
                    task_id,
                    owner,
                    now,
                ),
            )
            if cur.rowcount:
                self._event(task_id, state, {"error_code": error_code})
            return cur.rowcount == 1

    def status(self, task_id: str) -> dict[str, object]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM build_tasks WHERE task_id=?", (task_id,)
            ).fetchone()
            if row is None:
                raise KeyError(task_id)
            return dict(row)

    def metrics(self) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT state, COUNT(*) AS n FROM build_tasks GROUP BY state"
            ).fetchall()
            out = {str(row["state"]).lower(): int(row["n"]) for row in rows}
            out["events"] = int(self._conn.execute("SELECT COUNT(*) FROM build_events").fetchone()[0])
            return out


class BuildSupervisor:
    def __init__(
        self,
        queue: PersistentBuildQueue,
        handlers: Mapping[str, Callable[[BuildTask, Callable[[Mapping[str, object]], None]], Mapping[str, object]]],
        *,
        max_concurrency: int = 1,
        lease_seconds: int = DEFAULT_LEASE_SECONDS,
        heartbeat_seconds: int = DEFAULT_HEARTBEAT_SECONDS,
        worker_id: str | None = None,
    ) -> None:
        if not 1 <= max_concurrency <= MAX_CONCURRENCY:
            raise ValueError("BUILD_MAX_CONCURRENCY_INVALID")
        self.queue = queue
        self.handlers = dict(handlers)
        self.max_concurrency = max_concurrency
        self.lease_seconds = lease_seconds
        self.heartbeat_seconds = heartbeat_seconds
        self.worker_id = worker_id or ("build-supervisor-" + uuid.uuid4().hex)
        self._stop = threading.Event()
        self._threads: set[threading.Thread] = set()

    def stop(self) -> None:
        self._stop.set()

    def run_once(self) -> bool:
        if self._stop.is_set():
            return False
        self.queue.recover_expired()
        claimed = 0
        while not self._stop.is_set() and len(self._threads) < self.max_concurrency:
            row = self.queue.claim(self.worker_id, self.lease_seconds)
            if row is None:
                break
            claimed += 1
            thread = threading.Thread(target=self._run_task, args=(row,), daemon=True)
            self._threads.add(thread)
            thread.start()
        self._threads = {thread for thread in self._threads if thread.is_alive()}
        return claimed > 0

    def _run_task(self, row: sqlite3.Row) -> None:
        task_id = str(row["task_id"])
        kind = str(row["kind"])
        payload = json.loads(row["payload_json"])
        task = BuildTask(task_id, str(row["dedupe_key"]), kind, payload, str(row["authorization_digest"]))
        handler = self.handlers.get(kind)
        if handler is None:
            self.queue.finish(task_id, self.worker_id, success=False, error_code="HANDLER_NOT_REGISTERED")
            return
        stop_heartbeat = threading.Event()
        lease_lost = threading.Event()

        def heartbeat() -> None:
            while not stop_heartbeat.wait(self.heartbeat_seconds):
                if not self.queue.heartbeat(task_id, self.worker_id, self.lease_seconds):
                    lease_lost.set()
                    return

        def checkpoint(value: Mapping[str, object]) -> None:
            if lease_lost.is_set() or not self.queue.checkpoint(task_id, self.worker_id, value):
                lease_lost.set()
                raise BuildLeaseLost("BUILD_LEASE_LOST")

        hb = threading.Thread(target=heartbeat, name=f"build-heartbeat-{task_id}", daemon=True)
        hb.start()
        try:
            result = handler(task, checkpoint)
            if lease_lost.is_set():
                raise BuildLeaseLost("BUILD_LEASE_LOST")
            self.queue.finish(task_id, self.worker_id, success=True, result=result)
        except BuildLeaseLost:
            # Leave the expired lease for the recovery path. A stale worker must
            # not convert lost ownership into a terminal result.
            return
        except Exception as exc:
            self.queue.finish(
                task_id,
                self.worker_id,
                success=False,
                error_code=type(exc).__name__,
            )
        finally:
            stop_heartbeat.set()
            hb.join(timeout=max(1.0, self.heartbeat_seconds))

    def wait_for_workers(self, timeout: float | None = None) -> bool:
        """Wait for every claimed task to finish before the queue is closed.

        Returns False only when a finite timeout expires. The production
        shutdown path uses an unbounded wait so an in-flight handler cannot
        race a closed SQLite connection or lose its final audit event.
        """
        deadline = None if timeout is None else time.monotonic() + max(0.0, timeout)
        while True:
            alive = [thread for thread in self._threads if thread.is_alive()]
            self._threads = set(alive)
            if not alive:
                return True
            for thread in alive:
                remaining = None if deadline is None else max(0.0, deadline - time.monotonic())
                if remaining == 0.0:
                    return False
                thread.join(timeout=remaining)

    def run_forever(self, poll_seconds: float = 1.0) -> None:
        try:
            while not self._stop.is_set():
                did_work = self.run_once()
                if not did_work:
                    self._stop.wait(poll_seconds)
        finally:
            # SIGTERM/SIGINT stops new claims, but lets already leased work
            # finish and persist its terminal state before main() closes SQLite.
            self.wait_for_workers()


def default_handlers() -> dict[str, Callable[[BuildTask, Callable[[Mapping[str, object]], None]], Mapping[str, object]]]:
    """Return fail-closed placeholders until real, audited task handlers are wired.

    A placeholder must never report success: doing so would turn an accepted
    queue item into fabricated evidence that a build or diagnostic ran.
    """
    def _unimplemented(task: BuildTask, checkpoint: Callable[[Mapping[str, object]], None]) -> Mapping[str, object]:
        del task, checkpoint
        raise RuntimeError("BUILD_HANDLER_NOT_IMPLEMENTED")

    return {kind: _unimplemented for kind in ALLOWED_KINDS}


def main(*, authorization_verifier: AuthorizationVerifier | None = None) -> None:
    # A matching environment digest is not proof of device possession, operator
    # identity, request integrity, expiry, or nonce freshness. The real API/device
    # authority integration must inject a verifier backed by DeviceAuthority.
    if authorization_verifier is None:
        raise RuntimeError("BLOCKED_DEVICE_AUTHORITY_VERIFIER_NOT_CONFIGURED")
    state_dir = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao"))

    queue = PersistentBuildQueue(
        state_dir / "build-supervisor.sqlite3",
        authorization_verifier=authorization_verifier,
    )
    supervisor = BuildSupervisor(
        queue,
        default_handlers(),
        max_concurrency=int(os.environ.get("IAO_BUILD_MAX_CONCURRENCY", "1")),
        lease_seconds=int(os.environ.get("IAO_BUILD_LEASE_SECONDS", str(DEFAULT_LEASE_SECONDS))),
        heartbeat_seconds=int(os.environ.get("IAO_BUILD_HEARTBEAT_SECONDS", str(DEFAULT_HEARTBEAT_SECONDS))),
    )

    def stop(*_: object) -> None:
        supervisor.stop()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    supervisor.run_forever()
    queue.close()


if __name__ == "__main__":
    main()
