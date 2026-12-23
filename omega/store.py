"""SQLite persistence for dev/pilot-in-sandbox (PostgreSQL remains the target: ADR-002).
All reads of user data take the owner as a mandatory parameter (tenant isolation)."""
import json
import hashlib
import os
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from omega.audit import GENESIS_HASH, make_event, verify_chain

SCHEMA = """
CREATE TABLE IF NOT EXISTS conversation(
  id TEXT PRIMARY KEY, owner TEXT NOT NULL, title TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_conv_owner ON conversation(owner, created_at);
CREATE TABLE IF NOT EXISTS message(
  id TEXT PRIMARY KEY, conversation_id TEXT NOT NULL REFERENCES conversation(id),
  role TEXT NOT NULL CHECK(role IN('USER','ASSISTANT','SYSTEM','TOOL')), content TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS task(
  id TEXT PRIMARY KEY, owner TEXT NOT NULL, state TEXT NOT NULL, intent_json TEXT NOT NULL,
  result_json TEXT, idem_key TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  lease_owner TEXT, lease_until TEXT, attempt_count INTEGER NOT NULL DEFAULT 0,
  UNIQUE(owner, idem_key));
CREATE INDEX IF NOT EXISTS idx_task_owner ON task(owner, created_at);
CREATE TABLE IF NOT EXISTS tool_execution(
  id TEXT PRIMARY KEY, task_id TEXT NOT NULL REFERENCES task(id), tool_name TEXT NOT NULL, tool_version TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN('PENDING','RUNNING','SUCCEEDED','FAILED','DENIED','TIMED_OUT','CANCELLED')),
  input_digest TEXT NOT NULL, output_digest TEXT, error_code TEXT, started_at TEXT, finished_at TEXT);
CREATE TABLE IF NOT EXISTS memory(
  id TEXT PRIMARY KEY, owner TEXT NOT NULL, mtype TEXT NOT NULL CHECK(mtype IN('PREFERENCE','FACT')),
  value TEXT NOT NULL, provenance TEXT NOT NULL, consent_at TEXT NOT NULL, created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL, expires_at TEXT);
CREATE INDEX IF NOT EXISTS idx_memory_owner ON memory(owner, created_at);
CREATE TABLE IF NOT EXISTS task_plan(
  id TEXT PRIMARY KEY, owner TEXT NOT NULL, parent_task_id TEXT,
  plan_json TEXT NOT NULL, plan_digest TEXT NOT NULL,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
  UNIQUE(owner, id));
CREATE INDEX IF NOT EXISTS idx_task_plan_owner ON task_plan(owner, created_at);
CREATE TABLE IF NOT EXISTS task_plan_step(
  plan_id TEXT NOT NULL REFERENCES task_plan(id) ON DELETE CASCADE,
  step_id TEXT NOT NULL, task_id TEXT NOT NULL UNIQUE REFERENCES task(id),
  owner TEXT NOT NULL, PRIMARY KEY(plan_id, step_id));
CREATE INDEX IF NOT EXISTS idx_plan_step_task ON task_plan_step(task_id, owner);
CREATE TABLE IF NOT EXISTS audit_event(
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, event_type TEXT NOT NULL, subject TEXT NOT NULL,
  details TEXT NOT NULL, previous_hash TEXT NOT NULL, event_hash TEXT NOT NULL UNIQUE);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Store:
    def __init__(self, path: str | Path, audit_key: bytes | None = None) -> None:
        self.audit_key = audit_key
        self.lock = threading.RLock()
        if str(path) == ":memory:":
            self.path = ":memory:"
        else:
            db_path = Path(path)
            db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if db_path.parent.is_symlink() or db_path.is_symlink():
                raise RuntimeError("DATABASE_SYMLINK_REFUSED")
            if db_path.exists() and not db_path.is_file():
                raise RuntimeError("DATABASE_PATH_NOT_REGULAR_FILE")
            # Chat content, task payloads and audit records are sensitive.
            # Keep the state directory private and refuse symlinked DB files.
            os.chmod(db_path.parent, 0o700)
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(db_path), flags, 0o600)
            try:
                os.fchmod(fd, 0o600)
            finally:
                os.close(fd)
            self.path = str(db_path)
        self.db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        if self.path != ":memory:":
            os.chmod(self.path, 0o600)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA secure_delete=ON")  # overwrite freed pages: operational deletion must be physical
        self.db.executescript(SCHEMA)
        self._ensure_task_queue_columns()
        self._initialize_audit_v2()

    def _ensure_task_queue_columns(self) -> None:
        """Additive migration for leases; safe for existing SQLite state files."""
        with self.lock:
            columns = {
                row["name"]
                for row in self.db.execute("PRAGMA table_info(task)").fetchall()
            }
            additions = {
                "lease_owner": "TEXT",
                "lease_until": "TEXT",
                "attempt_count": "INTEGER NOT NULL DEFAULT 0",
            }
            for name, declaration in additions.items():
                if name not in columns:
                    self.db.execute(
                        f"ALTER TABLE task ADD COLUMN {name} {declaration}"
                    )
            self.db.execute(
                "CREATE INDEX IF NOT EXISTS idx_task_queue "
                "ON task(state, created_at, id)"
            )

    def close(self) -> None:
        self.db.close()

    def ping(self) -> bool:
        with self.lock:
            return self.db.execute("SELECT 1").fetchone()[0] == 1


    def _legacy_audit_snapshot(self) -> list[dict[str, Any]]:
        """Fingerprint de las tablas históricas; nunca modifica sus registros."""
        names = self.db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND (name='audit_event' OR name GLOB 'audit_event_legacy_*') "
            "ORDER BY name"
        ).fetchall()
        result = []
        for item in names:
            name = item["name"]
            safe = name.replace('"', '""')
            rows = self.db.execute(
                f'SELECT id,ts,event_type,subject,details,previous_hash,event_hash '
                f'FROM "{safe}" ORDER BY id'
            ).fetchall()
            records = [list(row) for row in rows]
            raw = json.dumps(
                records, sort_keys=True, separators=(",", ":"),
                ensure_ascii=False
            ).encode()
            result.append({
                "table": name,
                "event_count": len(records),
                "sha256": hashlib.sha256(raw).hexdigest(),
            })
        return result

    def _initialize_audit_v2(self) -> None:
        """Crea la cadena vigente una sola vez y firma el acta de transición."""
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute("""
                    CREATE TABLE IF NOT EXISTS audit_event_v2(
                      id INTEGER PRIMARY KEY AUTOINCREMENT,
                      ts TEXT NOT NULL,
                      event_type TEXT NOT NULL,
                      subject TEXT NOT NULL,
                      details TEXT NOT NULL,
                      previous_hash TEXT NOT NULL,
                      event_hash TEXT NOT NULL UNIQUE
                    )
                """)
                self.db.execute("""
                    CREATE TABLE IF NOT EXISTS audit_control(
                      id INTEGER PRIMARY KEY CHECK(id=1),
                      created_at TEXT NOT NULL,
                      legacy_status TEXT NOT NULL,
                      legacy_snapshot_json TEXT NOT NULL,
                      key_fingerprint TEXT NOT NULL
                    )
                """)
                control = self.db.execute(
                    "SELECT id FROM audit_control WHERE id=1"
                ).fetchone()

                if control is None:
                    snapshot = self._legacy_audit_snapshot()
                    total = sum(x["event_count"] for x in snapshot)
                    status = "legacy_unverified" if total else "no_legacy_history"
                    key_fp = hashlib.sha256(self.audit_key or b"").hexdigest()

                    if total:
                        details = {
                            "legacy_status": "legacy_unverified",
                            "reason": "HISTORICAL_CHAIN_INTEGRITY_NOT_ESTABLISHED",
                            "tables": snapshot,
                            "total_historical_events": total,
                            "key_fingerprint_sha256": key_fp,
                        }
                        ev = make_event(
                            "AUDIT_CHAIN_TRANSITION",
                            "iao_audit",
                            details,
                            GENESIS_HASH,
                            self.audit_key,
                        )
                        self.db.execute(
                            "INSERT INTO audit_event_v2"
                            "(ts,event_type,subject,details,previous_hash,event_hash) "
                            "VALUES(?,?,?,?,?,?)",
                            (
                                ev["timestamp"], ev["event_type"], ev["subject"],
                                json.dumps(details, sort_keys=True, ensure_ascii=False),
                                ev["previous_hash"], ev["event_hash"],
                            ),
                        )

                    self.db.execute(
                        "INSERT INTO audit_control"
                        "(id,created_at,legacy_status,legacy_snapshot_json,key_fingerprint) "
                        "VALUES(1,?,?,?,?)",
                        (
                            datetime.now(timezone.utc).isoformat(),
                            status,
                            json.dumps(snapshot, sort_keys=True),
                            key_fp,
                        ),
                    )
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def legacy_audit_status(self) -> dict[str, Any]:
        """Compara el historial conservado con la huella tomada en la transición."""
        with self.lock:
            row = self.db.execute(
                "SELECT legacy_status,legacy_snapshot_json "
                "FROM audit_control WHERE id=1"
            ).fetchone()
            current = self._legacy_audit_snapshot()

        if row is None:
            return {"status": "missing_transition_record", "unchanged": False}

        original = json.loads(row["legacy_snapshot_json"])
        unchanged = current == original
        historical_event_count = sum(
            int(item.get("event_count", 0)) for item in original
        )
        return {
            "status": (
                row["legacy_status"] if unchanged
                else "legacy_changed_after_transition"
            ),
            "unchanged": unchanged,
            "event_count": historical_event_count,
            "tables": current,
        }

    # ---- audit (hash chained) ----
    def audit(self, actor: str, event_type: str, subject: str, **details: Any) -> dict[str, Any]:
        details = {"actor": actor, **details}
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute("SELECT event_hash FROM audit_event_v2 ORDER BY id DESC LIMIT 1").fetchone()
                ev = make_event(event_type, subject, details, row[0] if row else GENESIS_HASH, self.audit_key)
                self.db.execute(
                    "INSERT INTO audit_event_v2(ts,event_type,subject,details,previous_hash,event_hash) VALUES(?,?,?,?,?,?)",
                    (ev["timestamp"], event_type, subject, json.dumps(details, sort_keys=True, ensure_ascii=False),
                     ev["previous_hash"], ev["event_hash"]))
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
        return ev

    def _all_events(self) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.db.execute("SELECT * FROM audit_event_v2 ORDER BY id").fetchall()
        return [{"id": r["id"], "event_type": r["event_type"], "subject": r["subject"],
                 "details": json.loads(r["details"]), "timestamp": r["ts"],
                 "previous_hash": r["previous_hash"], "event_hash": r["event_hash"]} for r in rows]

    def audit_status(self) -> dict[str, Any]:
        """Verify active chain and detect changes to the preserved legacy history."""
        events = self._all_events()
        payload = [{k: v for k, v in event.items() if k != "id"} for event in events]
        chain_valid, bad_index = verify_chain(payload, self.audit_key)

        bad_event_id = (
            events[bad_index]["id"]
            if bad_index is not None and 0 <= bad_index < len(events)
            else None
        )

        legacy = self.legacy_audit_status()
        legacy_valid = bool(legacy.get("unchanged", False))

        # The legacy transition stores a table-level digest, not per-row hashes.
        # On mismatch we can prove tampering, but cannot identify the exact row.
        if chain_valid and not legacy_valid:
            legacy_count = int(legacy.get("event_count", 0))
            bad_index = max(0, legacy_count - 1)
            bad_event_id = None

        return {
            "valid": bool(chain_valid and legacy_valid),
            "event_count": len(events),
            "first_invalid_index": bad_index,
            "first_invalid_event_id": bad_event_id,
        }

    def verify_audit(self) -> tuple[bool, int | None]:
        status = self.audit_status()
        return status["valid"], status["first_invalid_index"]

    def audit_events(self, actor: str | None, limit: int, after_id: int = 0) -> list[dict[str, Any]]:
        out = []
        for e in self._all_events():
            if e["id"] > after_id and (actor is None or e["details"].get("actor") == actor):
                out.append(e)
                if len(out) >= limit:
                    break
        return out

    # ---- conversations / messages ----
    def create_conversation(self, owner: str, title: str) -> str:
        cid = str(uuid.uuid4())
        with self.lock:
            self.db.execute("INSERT INTO conversation VALUES(?,?,?,?)", (cid, owner, title, now_iso()))
        return cid

    def get_conversation(self, cid: str, owner: str) -> dict[str, Any] | None:
        with self.lock:
            r = self.db.execute("SELECT * FROM conversation WHERE id=? AND owner=?", (cid, owner)).fetchone()
        return dict(r) if r else None

    def add_message(self, cid: str, role: str, content: str) -> str:
        mid = str(uuid.uuid4())
        with self.lock:
            self.db.execute("INSERT INTO message VALUES(?,?,?,?,?)", (mid, cid, role, content, now_iso()))
        return mid

    def list_messages(self, cid: str, owner: str) -> list[dict[str, Any]] | None:
        if self.get_conversation(cid, owner) is None:
            return None
        with self.lock:
            rows = self.db.execute("SELECT id,role,content,created_at FROM message WHERE conversation_id=? ORDER BY created_at, rowid", (cid,)).fetchall()
        return [dict(r) for r in rows]

    # ---- tasks ----
    def create_task(self, task_id: str, owner: str, intent: dict[str, Any], idem: str | None) -> tuple[dict[str, Any], bool]:
        ts = now_iso()
        with self.lock:
            try:
                self.db.execute("INSERT INTO task(id,owner,state,intent_json,idem_key,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                                (task_id, owner, "CREATED", json.dumps(intent, sort_keys=True), idem, ts, ts))
                created = True
            except sqlite3.IntegrityError:
                created = False
            if created:
                row = self.db.execute("SELECT * FROM task WHERE id=?", (task_id,)).fetchone()
            else:
                row = self.db.execute("SELECT * FROM task WHERE owner=? AND idem_key=?", (owner, idem)).fetchone()
        return dict(row), created

    def get_task_by_idempotency(self, owner: str, idem: str) -> dict[str, Any] | None:
        with self.lock:
            row = self.db.execute(
                "SELECT * FROM task WHERE owner=? AND idem_key=?",
                (owner, idem),
            ).fetchone()
        return dict(row) if row else None

    def queue_task(self, task_id: str) -> bool:
        """Move an authorized task into the durable queue exactly once."""
        with self.lock:
            changed = self.db.execute(
                "UPDATE task SET state='QUEUED', updated_at=? "
                "WHERE id=? AND state='AUTHORIZED'",
                (now_iso(), task_id),
            ).rowcount
        return changed == 1

    def queued_task_count(self) -> int:
        """Return the current durable queue depth for bounded worker scaling."""
        with self.lock:
            row = self.db.execute(
                "SELECT COUNT(*) FROM task WHERE state='QUEUED'"
            ).fetchone()
        return int(row[0])

    def claim_next_task(
        self, worker_id: str, lease_seconds: int = 30, *, now: str | None = None
    ) -> dict[str, Any] | None:
        """Atomically claim the oldest queued task; expired RUNNING tasks are never replayed."""
        if not isinstance(worker_id, str) or not 1 <= len(worker_id) <= 128:
            raise ValueError("INVALID_WORKER_ID")
        if isinstance(lease_seconds, bool) or not 1 <= lease_seconds <= 3600:
            raise ValueError("INVALID_LEASE_SECONDS")
        claimed_at = datetime.fromisoformat(now) if now else datetime.now(timezone.utc)
        if claimed_at.tzinfo is None:
            raise ValueError("CLAIM_TIME_MUST_BE_TIMEZONE_AWARE")
        lease_until = (claimed_at.timestamp() + lease_seconds)
        lease_until_iso = datetime.fromtimestamp(lease_until, timezone.utc).isoformat()
        claimed_at_iso = claimed_at.astimezone(timezone.utc).isoformat()
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    "SELECT id FROM task WHERE state='QUEUED' "
                    "ORDER BY created_at, id LIMIT 1"
                ).fetchone()
                if row is None:
                    self.db.execute("COMMIT")
                    return None
                changed = self.db.execute(
                    "UPDATE task SET state='RUNNING', lease_owner=?, lease_until=?, "
                    "attempt_count=attempt_count+1, updated_at=? "
                    "WHERE id=? AND state='QUEUED'",
                    (worker_id, lease_until_iso, claimed_at_iso, row["id"]),
                ).rowcount
                if changed != 1:
                    self.db.execute("ROLLBACK")
                    return None
                claimed = self.db.execute(
                    "SELECT * FROM task WHERE id=?", (row["id"],)
                ).fetchone()
                self.db.execute("COMMIT")
                return dict(claimed)
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def renew_task_lease(
        self,
        task_id: str,
        worker_id: str,
        lease_seconds: int = 30,
    ) -> bool:
        """Extend the current lease without changing task state or result."""
        if not isinstance(worker_id, str) or not 1 <= len(worker_id) <= 128:
            raise ValueError("INVALID_WORKER_ID")
        if isinstance(lease_seconds, bool) or not 1 <= lease_seconds <= 3600:
            raise ValueError("INVALID_LEASE_SECONDS")
        now = datetime.now(timezone.utc)
        lease_until = datetime.fromtimestamp(
            now.timestamp() + lease_seconds, timezone.utc
        ).isoformat()
        now_iso_value = now.isoformat()
        with self.lock:
            changed = self.db.execute(
                "UPDATE task SET lease_until=?, updated_at=? "
                "WHERE id=? AND state IN ('RUNNING','VERIFYING') "
                "AND lease_owner=? AND lease_until>?",
                (lease_until, now_iso_value, task_id, worker_id, now_iso_value),
            ).rowcount
        return changed == 1

    def update_claimed_task(
        self,
        task_id: str,
        worker_id: str,
        state: str,
        result: dict[str, Any] | None = None,
        *,
        release: bool = False,
    ) -> bool:
        """Fenced task update: only the current lease holder may change its task."""
        if state not in {"VERIFYING", "SUCCEEDED", "FAILED", "CANCELLED", "EXPIRED"}:
            raise ValueError("INVALID_CLAIMED_TASK_STATE")
        if release and state == "VERIFYING":
            raise ValueError("VERIFYING_CANNOT_RELEASE_LEASE")
        with self.lock:
            now = now_iso()
            if result is None:
                changed = self.db.execute(
                    "UPDATE task SET state=?, updated_at=?, "
                    "lease_owner=CASE WHEN ? THEN NULL ELSE lease_owner END, "
                    "lease_until=CASE WHEN ? THEN NULL ELSE lease_until END "
                    "WHERE id=? AND state IN ('RUNNING','VERIFYING') "
                    "AND lease_owner=? AND lease_until>?",
                    (state, now, int(release), int(release), task_id, worker_id, now),
                ).rowcount
            else:
                changed = self.db.execute(
                    "UPDATE task SET state=?, result_json=?, updated_at=?, "
                    "lease_owner=CASE WHEN ? THEN NULL ELSE lease_owner END, "
                    "lease_until=CASE WHEN ? THEN NULL ELSE lease_until END "
                    "WHERE id=? AND state IN ('RUNNING','VERIFYING') "
                    "AND lease_owner=? AND lease_until>?",
                    (state, json.dumps(result, sort_keys=True), now,
                     int(release), int(release), task_id, worker_id, now),
                ).rowcount
        return changed == 1

    def complete_chat_task(
        self,
        task_id: str,
        owner: str,
        worker_id: str,
        conversation_id: str,
        user_message: str,
        assistant_message: str,
        result: dict[str, Any],
        input_digest: str,
        output_digest: str,
        model_identity: dict[str, Any],
        started_at: str,
    ) -> bool:
        """Atomically persist chat messages, task success, tool evidence and audit events."""
        now = now_iso()
        details_state = {
            "actor": owner,
            "to": "SUCCEEDED",
            "worker": worker_id,
            "verification": "PASS",
        }
        details_chat = {
            "actor": owner,
            "task_id": task_id,
            "input_digest": input_digest,
            "output_digest": output_digest,
            "model_identity": model_identity,
        }
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                task = self.db.execute(
                    "SELECT state FROM task WHERE id=? AND owner=? "
                    "AND state IN ('RUNNING','VERIFYING') "
                    "AND lease_owner=? AND lease_until>?",
                    (task_id, owner, worker_id, now),
                ).fetchone()
                if task is None:
                    self.db.execute("ROLLBACK")
                    return False
                self.db.execute(
                    "INSERT INTO message VALUES(?,?,?,?,?)",
                    (str(uuid.uuid4()), conversation_id, "USER", user_message, now),
                )
                self.db.execute(
                    "INSERT INTO message VALUES(?,?,?,?,?)",
                    (str(uuid.uuid4()), conversation_id, "ASSISTANT", assistant_message, now),
                )
                self.db.execute(
                    "INSERT INTO tool_execution VALUES(?,?,?,?,?,?,?,?,?,?)",
                    (
                        str(uuid.uuid4()), task_id, "chat.generate", "1.0.0",
                        "SUCCEEDED", input_digest, output_digest, None,
                        started_at, now,
                    ),
                )
                self.db.execute(
                    "UPDATE task SET state='SUCCEEDED', result_json=?, updated_at=?, "
                    "lease_owner=NULL, lease_until=NULL WHERE id=? AND owner=?",
                    (json.dumps(result, sort_keys=True), now, task_id, owner),
                )
                previous = self.db.execute(
                    "SELECT event_hash FROM audit_event_v2 ORDER BY id DESC LIMIT 1"
                ).fetchone()
                previous_hash = previous[0] if previous else GENESIS_HASH
                for event_type, subject, details in (
                    ("TASK_STATE", task_id, details_state),
                    ("CHAT_COMPLETED", conversation_id, details_chat),
                ):
                    event = make_event(
                        event_type, subject, details, previous_hash, self.audit_key,
                    )
                    self.db.execute(
                        "INSERT INTO audit_event_v2"
                        "(ts,event_type,subject,details,previous_hash,event_hash) "
                        "VALUES(?,?,?,?,?,?)",
                        (
                            event["timestamp"], event_type, subject,
                            json.dumps(details, sort_keys=True, ensure_ascii=False),
                            event["previous_hash"], event["event_hash"],
                        ),
                    )
                    previous_hash = event["event_hash"]
                self.db.execute("COMMIT")
                return True
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def recover_interrupted_tasks(
        self, *, now: str | None = None
    ) -> list[dict[str, str]]:
        """Fail closed interrupted RUNNING/VERIFYING tasks; preserve live leases and never replay."""
        current = datetime.fromisoformat(now) if now else datetime.now(timezone.utc)
        if current.tzinfo is None:
            raise ValueError("RECOVERY_TIME_MUST_BE_TIMEZONE_AWARE")
        current_iso = current.astimezone(timezone.utc).isoformat()
        recovered: list[dict[str, str]] = []
        result = json.dumps(
            {"decision": "INTERRUPTED", "error": "PROCESS_INTERRUPTED"},
            sort_keys=True,
        )
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                rows = self.db.execute(
                    "SELECT id, owner FROM task "
                    "WHERE state IN ('RUNNING','VERIFYING') "
                    "AND (lease_until IS NULL OR lease_until<=?)",
                    (current_iso,),
                ).fetchall()
                for row in rows:
                    changed = self.db.execute(
                        "UPDATE task SET state='FAILED', result_json=?, updated_at=?, "
                        "lease_owner=NULL, lease_until=NULL "
                        "WHERE id=? AND state IN ('RUNNING','VERIFYING') "
                        "AND (lease_until IS NULL OR lease_until<=?)",
                        (result, current_iso, row["id"], current_iso),
                    ).rowcount
                    if changed == 1:
                        recovered.append({"id": row["id"], "owner": row["owner"]})
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
        # A recovered child is terminally failed, never replayed. Propagate
        # that outcome to its DAG so dependent work becomes BLOCKED.
        for item in recovered:
            try:
                self.complete_plan_child(item["id"], item["owner"], False)
            except Exception:
                self.audit(
                    item["owner"], "TASK_PLAN_RECOVERY_RECONCILIATION_FAILED",
                    item["id"], decision="FAIL_CLOSED",
                )
        return recovered

    def get_task(self, task_id: str, owner: str) -> dict[str, Any] | None:
        with self.lock:
            r = self.db.execute("SELECT * FROM task WHERE id=? AND owner=?", (task_id, owner)).fetchone()
        return dict(r) if r else None

    def set_task_state(self, task_id: str, state: str, result: dict[str, Any] | None = None) -> None:
        with self.lock:
            if state == "RUNNING":
                if result is None:
                    self.db.execute(
                        "UPDATE task SET state=?, updated_at=? WHERE id=?",
                        (state, now_iso(), task_id),
                    )
                else:
                    self.db.execute(
                        "UPDATE task SET state=?, result_json=?, updated_at=? WHERE id=?",
                        (state, json.dumps(result, sort_keys=True), now_iso(), task_id),
                    )
            elif result is None:
                self.db.execute(
                    "UPDATE task SET state=?, updated_at=?, lease_owner=NULL, lease_until=NULL "
                    "WHERE id=?",
                    (state, now_iso(), task_id),
                )
            else:
                self.db.execute(
                    "UPDATE task SET state=?, result_json=?, updated_at=?, "
                    "lease_owner=NULL, lease_until=NULL WHERE id=?",
                    (state, json.dumps(result, sort_keys=True), now_iso(), task_id),
                )

    def count_tasks_since(self, owner: str, since_iso: str) -> int:
        with self.lock:
            return int(self.db.execute("SELECT COUNT(*) FROM task WHERE owner=? AND created_at>=?", (owner, since_iso)).fetchone()[0])

    def add_tool_execution(self, task_id: str, name: str, version: str, status: str, input_digest: str,
                           output_digest: str | None, error_code: str | None, started: str | None, finished: str | None) -> None:
        with self.lock:
            self.db.execute("INSERT INTO tool_execution VALUES(?,?,?,?,?,?,?,?,?,?)",
                            (str(uuid.uuid4()), task_id, name, version, status, input_digest, output_digest, error_code, started, finished))

    def tool_executions(self, task_id: str) -> list[dict[str, Any]]:
        with self.lock:
            return [dict(r) for r in self.db.execute("SELECT * FROM tool_execution WHERE task_id=?", (task_id,)).fetchall()]

    # ---- durable task plans ----
    def create_plan(self, plan_id: str, owner: str, plan: dict[str, Any],
                    parent_task_id: str | None = None) -> bool:
        """Persist a canonical, immutable plan once for its owner."""
        if not isinstance(plan_id, str) or not 1 <= len(plan_id) <= 128:
            raise ValueError("INVALID_PLAN_ID")
        if not isinstance(owner, str) or not owner:
            raise ValueError("INVALID_PLAN_OWNER")
        from omega.task_planner import plan_digest
        digest = plan_digest(plan)
        if plan.get("digest") != digest:
            raise ValueError("PLAN_DIGEST_MISMATCH")
        raw = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        ts = now_iso()
        with self.lock:
            try:
                self.db.execute(
                    "INSERT INTO task_plan(id,owner,parent_task_id,plan_json,plan_digest,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (plan_id, owner, parent_task_id, raw, digest, ts, ts),
                )
                return True
            except sqlite3.IntegrityError:
                return False

    def get_plan(self, plan_id: str, owner: str) -> dict[str, Any] | None:
        """Read only the authenticated owner's plan and verify its stored digest."""
        from omega.task_planner import plan_digest
        with self.lock:
            row = self.db.execute(
                "SELECT plan_json,plan_digest FROM task_plan WHERE id=? AND owner=?",
                (plan_id, owner),
            ).fetchone()
        if row is None:
            return None
        raw = row["plan_json"]
        plan = json.loads(raw)
        if plan_digest(plan) != row["plan_digest"] or plan.get("digest") != row["plan_digest"]:
            raise RuntimeError("PERSISTED_PLAN_INTEGRITY_FAILURE")
        return plan

    def update_plan_step(self, plan_id: str, owner: str, step_id: str,
                         new_state: str, expected_digest: str) -> dict[str, Any]:
        """CAS-update one step; dependency and state rules are enforced centrally."""
        from omega.task_planner import transition_step
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    "SELECT plan_json,plan_digest FROM task_plan WHERE id=? AND owner=?",
                    (plan_id, owner),
                ).fetchone()
                if row is None:
                    raise KeyError("PLAN_NOT_FOUND")
                if row["plan_digest"] != expected_digest:
                    raise RuntimeError("PLAN_CONCURRENT_UPDATE")
                current = json.loads(row["plan_json"])
                updated = transition_step(current, step_id, new_state)
                from omega.task_planner import plan_digest
                digest = plan_digest(updated)
                updated["digest"] = digest
                raw = json.dumps(updated, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                self.db.execute(
                    "UPDATE task_plan SET plan_json=?,plan_digest=?,updated_at=? WHERE id=? AND owner=?",
                    (raw, digest, now_iso(), plan_id, owner),
                )
                self.db.execute("COMMIT")
                return updated
            except BaseException:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise

    def attach_plan_to_authorized_task(self, plan_id: str, owner: str,
                                       parent_task_id: str, plan: dict[str, Any]) -> bool:
        """Bind a plan to a live, authorized task and schedule its first ready steps."""
        from omega.task_planner import (
            ALLOWED_CAPABILITIES, compile_plan, plan_digest,
        )
        if not isinstance(plan, dict) or not isinstance(plan.get("steps"), list):
            raise ValueError("INVALID_PLAN_DOCUMENT")
        budget = plan.get("budget")
        if not isinstance(budget, dict):
            raise ValueError("INVALID_PLAN_BUDGET")
        canonical = compile_plan(
            plan.get("goal"),
            [
                {
                    "id": item.get("id"),
                    "capability": item.get("capability"),
                    "input": item.get("input"),
                    "depends_on": item.get("depends_on"),
                }
                for item in plan["steps"] if isinstance(item, dict)
            ],
            allowed_capabilities=ALLOWED_CAPABILITIES,
            max_model_calls=budget.get("max_model_calls"),
            timeout_seconds=budget.get("timeout_seconds"),
        )
        if canonical != plan or plan.get("digest") != plan_digest(plan):
            raise ValueError("PLAN_DOCUMENT_NOT_CANONICAL")
        digest = plan_digest(plan)
        raw_plan = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                parent = self.db.execute(
                    "SELECT state,intent_json FROM task WHERE id=? AND owner=?",
                    (parent_task_id, owner),
                ).fetchone()
                if parent is None or parent["state"] not in {"AUTHORIZED", "QUEUED", "RUNNING"}:
                    raise ValueError("PLAN_PARENT_TASK_NOT_AUTHORIZED")
                auth = json.loads(parent["intent_json"])
                scopes = auth.get("authorized_scopes")
                if not isinstance(scopes, list) or not all(
                    isinstance(scope, str) for scope in scopes
                ):
                    raise ValueError("PLAN_PARENT_SCOPES_INVALID")
                caps = set(scopes)
                parent_caps = auth.get("allowed_capabilities", [])
                if not isinstance(parent_caps, list) or not all(
                    isinstance(cap, str) for cap in parent_caps
                ):
                    raise ValueError("PLAN_PARENT_CAPABILITIES_INVALID")
                if (
                    not isinstance(auth.get("operator_session_digest"), str)
                    or not isinstance(auth.get("operator_device_id"), str)
                    or not isinstance(auth.get("policy_version"), str)
                    or not isinstance(auth.get("expires_at"), str)
                ):
                    raise ValueError("PLAN_PARENT_AUTHORITY_SNAPSHOT_MISSING")
                if not self.db.execute(
                    "SELECT 1 FROM task_plan WHERE id=? AND owner=?", (plan_id, owner)
                ).fetchone():
                    ts = now_iso()
                    self.db.execute(
                        "INSERT INTO task_plan(id,owner,parent_task_id,plan_json,plan_digest,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                        (plan_id, owner, parent_task_id, raw_plan, digest, ts, ts),
                    )
                else:
                    raise ValueError("PLAN_ALREADY_EXISTS")
                for step in plan.get("steps", []):
                    cap = step.get("capability")
                    if cap == "chat.generate" and cap not in parent_caps:
                        raise ValueError("PLAN_CHAT_NOT_AUTHORIZED_BY_PARENT")
                    if cap != "chat.generate" and cap not in caps:
                        raise ValueError("PLAN_CAPABILITY_NOT_IN_PARENT_AUTHORITY")
                    if cap == "chat.generate":
                        payload = step.get("input", {})
                        if not isinstance(payload.get("conversation_id"), str) or not isinstance(payload.get("message"), str):
                            raise ValueError("PLAN_CHAT_STEP_REQUIRES_CONVERSATION_AND_MESSAGE")
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
        self.schedule_plan_ready_steps(plan_id, owner)
        return True

    def schedule_plan_ready_steps(self, plan_id: str, owner: str) -> list[str]:
        """Atomically materialize newly-ready steps as ordinary fenced worker tasks."""
        from omega.task_planner import ready_steps, transition_step, plan_digest
        queued: list[str] = []
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row = self.db.execute(
                    "SELECT plan_json,plan_digest,parent_task_id FROM task_plan WHERE id=? AND owner=?",
                    (plan_id, owner),
                ).fetchone()
                if row is None:
                    raise KeyError("PLAN_NOT_FOUND")
                plan = json.loads(row["plan_json"])
                if plan_digest(plan) != row["plan_digest"]:
                    raise RuntimeError("PERSISTED_PLAN_INTEGRITY_FAILURE")
                parent = self.db.execute(
                    "SELECT intent_json FROM task WHERE id=? AND owner=?",
                    (row["parent_task_id"], owner),
                ).fetchone()
                if parent is None:
                    raise RuntimeError("PLAN_PARENT_TASK_MISSING")
                auth = json.loads(parent["intent_json"])
                expires_at = datetime.fromisoformat(auth["expires_at"])
                if expires_at.tzinfo is None or expires_at <= datetime.now(timezone.utc):
                    for pending in list(plan["steps"]):
                        if pending["state"] == "PENDING":
                            plan = transition_step(plan, pending["id"], "BLOCKED")
                    digest = plan_digest(plan)
                    plan["digest"] = digest
                    raw = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                    self.db.execute(
                        "UPDATE task_plan SET plan_json=?,plan_digest=?,updated_at=? WHERE id=? AND owner=?",
                        (raw, digest, now_iso(), plan_id, owner),
                    )
                    self.db.execute("COMMIT")
                    self.audit(
                        owner, "TASK_PLAN_AUTHORITY_EXPIRED", plan_id,
                        decision="BLOCK_PENDING_STEPS",
                    )
                    return []
                for step_id in ready_steps(plan):
                    step = next(item for item in plan["steps"] if item["id"] == step_id)
                    capability = step["capability"]
                    intent = {
                        "contract_version": "1.0",
                        "goal": plan["goal"],
                        "allowed_capabilities": [capability],
                        "authorized_scopes": auth.get("authorized_scopes", []),
                        "input": step["input"],
                        "operator_session_digest": auth["operator_session_digest"],
                        "operator_device_id": auth["operator_device_id"],
                        "risk_class": "R0",
                        "budget": {
                            "max_model_calls": min(1, plan["budget"]["max_model_calls"]),
                            "timeout_seconds": min(
                                60,
                                max(1, plan["budget"]["timeout_seconds"] // len(plan["steps"])),
                            ),
                        },
                        "termination_condition": "verified child task result",
                        "policy_version": auth["policy_version"],
                        "expires_at": auth["expires_at"],
                        "plan_id": plan_id,
                        "plan_step_id": step_id,
                    }
                    if capability == "chat.generate":
                        intent["conversation_id"] = step["input"]["conversation_id"]
                        intent["message"] = step["input"]["message"]
                    task_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"iao-plan:{owner}:{plan_id}:{step_id}"))
                    existing = self.db.execute(
                        "SELECT id FROM task WHERE id=?", (task_id,)
                    ).fetchone()
                    if existing is None:
                        ts = now_iso()
                        self.db.execute(
                            "INSERT INTO task(id,owner,state,intent_json,idem_key,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                            (task_id, owner, "QUEUED", json.dumps(intent, sort_keys=True), f"plan:{plan_id}:{step_id}", ts, ts),
                        )
                        self.db.execute(
                            "INSERT INTO task_plan_step(plan_id,step_id,task_id,owner) VALUES(?,?,?,?)",
                            (plan_id, step_id, task_id, owner),
                        )
                        self.db.execute(
                            "UPDATE task_plan SET updated_at=? WHERE id=? AND owner=?",
                            (ts, plan_id, owner),
                        )
                        plan = transition_step(plan, step_id, "READY")
                        plan = transition_step(plan, step_id, "RUNNING")
                        queued.append(task_id)
                    else:
                        self.db.execute(
                            "INSERT OR IGNORE INTO task_plan_step(plan_id,step_id,task_id,owner) VALUES(?,?,?,?)",
                            (plan_id, step_id, task_id, owner),
                        )
                if queued:
                    digest = plan_digest(plan)
                    plan["digest"] = digest
                    raw = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                    self.db.execute(
                        "UPDATE task_plan SET plan_json=?,plan_digest=?,updated_at=? WHERE id=? AND owner=?",
                        (raw, digest, now_iso(), plan_id, owner),
                    )
                self.db.execute("COMMIT")
            except BaseException:
                if self.db.in_transaction:
                    self.db.execute("ROLLBACK")
                raise
        for task_id in queued:
            mapping = self.db.execute(
                "SELECT step_id FROM task_plan_step WHERE task_id=? AND owner=?",
                (task_id, owner),
            ).fetchone()
            self.audit(
                owner, "TASK_PLAN_CHILD_QUEUED", task_id,
                plan_id=plan_id, step_id=mapping["step_id"] if mapping else None,
            )
        return queued

    def reconcile_ready_plans(self) -> dict[str, int]:
        """Retry idempotent dispatch for plans with newly-ready durable steps."""
        with self.lock:
            rows = self.db.execute(
                "SELECT id,owner FROM task_plan ORDER BY created_at,id"
            ).fetchall()
        scheduled = 0
        checked = 0
        for row in rows:
            checked += 1
            scheduled += len(self.schedule_plan_ready_steps(row["id"], row["owner"]))
        return {"plans_checked": checked, "tasks_scheduled": scheduled}

    def complete_plan_child(self, task_id: str, owner: str, success: bool) -> list[str]:
        """Record child outcome and queue only newly-unblocked dependent steps."""
        from omega.task_planner import plan_digest, transition_step
        with self.lock:
            mapping = self.db.execute(
                "SELECT m.plan_id,m.step_id,t.state FROM task_plan_step m "
                "JOIN task t ON t.id=m.task_id AND t.owner=m.owner "
                "WHERE m.task_id=? AND m.owner=?",
                (task_id, owner),
            ).fetchone()
            if mapping is None:
                return []
            accepted_task_states = {"SUCCEEDED"} if success else {
                "FAILED", "EXPIRED", "CANCELLED"
            }
            if mapping["state"] not in accepted_task_states:
                raise RuntimeError("PLAN_CHILD_NOT_TERMINAL_OR_OUTCOME_MISMATCH")
            row = self.db.execute(
                "SELECT plan_json,plan_digest FROM task_plan WHERE id=? AND owner=?",
                (mapping["plan_id"], owner),
            ).fetchone()
            if row is None:
                raise RuntimeError("PLAN_MAPPING_WITHOUT_PLAN")
            plan = json.loads(row["plan_json"])
            if plan_digest(plan) != row["plan_digest"]:
                raise RuntimeError("PERSISTED_PLAN_INTEGRITY_FAILURE")
            step = next(item for item in plan["steps"] if item["id"] == mapping["step_id"])
            if step["state"] in {"SUCCEEDED", "FAILED", "BLOCKED"}:
                return []
            if step["state"] != "RUNNING":
                raise RuntimeError("PLAN_CHILD_STATE_MISMATCH")
            plan = transition_step(plan, mapping["step_id"], "SUCCEEDED" if success else "FAILED")
            if not success:
                for pending in list(plan["steps"]):
                    if pending["state"] == "PENDING":
                        plan = transition_step(plan, pending["id"], "BLOCKED")
            digest = plan_digest(plan)
            plan["digest"] = digest
            raw = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            self.db.execute(
                "UPDATE task_plan SET plan_json=?,plan_digest=?,updated_at=? WHERE id=? AND owner=?",
                (raw, digest, now_iso(), mapping["plan_id"], owner),
            )
            self.audit(owner, "TASK_PLAN_STEP_TERMINAL", mapping["plan_id"],
                       step_id=mapping["step_id"], child_task_id=task_id,
                       outcome="SUCCEEDED" if success else "FAILED")
        if success:
            return self.schedule_plan_ready_steps(mapping["plan_id"], owner)
        return []

    # ---- memory (explicit consent, owner-scoped, hard delete) ----
    def memory_add(self, owner: str, mtype: str, value: str, provenance: str, now: str, expires: str | None) -> str:
        mid = str(uuid.uuid4())
        with self.lock:
            self.db.execute("INSERT INTO memory VALUES(?,?,?,?,?,?,?,?,?)", (mid, owner, mtype, value, provenance, now, now, now, expires))
        return mid

    def memory_list(self, owner: str, now: str) -> list[dict[str, Any]]:
        with self.lock:
            rows = self.db.execute("SELECT id,mtype,value,provenance,created_at,updated_at,expires_at FROM memory "
                                   "WHERE owner=? AND (expires_at IS NULL OR expires_at>?) ORDER BY created_at", (owner, now)).fetchall()
        return [dict(r) for r in rows]

    def memory_update(self, owner: str, mid: str, value: str, now: str) -> bool:
        with self.lock:
            return self.db.execute("UPDATE memory SET value=?, updated_at=? WHERE id=? AND owner=?", (value, now, mid, owner)).rowcount == 1

    def memory_delete(self, owner: str, mid: str | None) -> int:
        with self.lock:
            if mid is None:
                return self.db.execute("DELETE FROM memory WHERE owner=?", (owner,)).rowcount
            return self.db.execute("DELETE FROM memory WHERE id=? AND owner=?", (mid, owner)).rowcount

    def memory_purge_expired(self, now: str) -> int:
        with self.lock:
            return self.db.execute("DELETE FROM memory WHERE expires_at IS NOT NULL AND expires_at<=?", (now,)).rowcount

    # ---- backup / restore ----
    def backup(self, dest: str | Path) -> None:
        with self.lock:
            out = sqlite3.connect(str(dest))
            try:
                self.db.backup(out)
            finally:
                out.close()
