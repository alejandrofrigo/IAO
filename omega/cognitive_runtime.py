"""Durable, proposal-only cognitive work queue for IAO.

This queue is deliberately separate from executable tool tasks. Model output is
stored as an untrusted proposal and never dispatched to the tool executor.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from omega.cognitive_protocol import (
    PROTOCOL_VERSION, ProtocolError, canonical_bytes, validate_proposal,
    validate_task_packet,
)

MAX_OBJECTIVE_CHARS = 12000
MAX_CONTEXT_CHARS = 24000
MAX_REPLY_CHARS = 32000


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class CognitiveQueue:
    """SQLite-backed durable queue sharing the runtime Store connection."""

    def __init__(self, store: Any) -> None:
        self.store = store
        with store.lock:
            store.db.execute("""
                CREATE TABLE IF NOT EXISTS cognitive_task (
                    id TEXT PRIMARY KEY,
                    correlation_id TEXT,
                    owner TEXT NOT NULL,
                    objective TEXT NOT NULL,
                    context_json TEXT NOT NULL,
                    state TEXT NOT NULL CHECK(state IN
                        ('QUEUED','RUNNING','PROPOSED','FAILED')),
                    proposal_json TEXT,
                    error_code TEXT,
                    lease_owner TEXT,
                    lease_until TEXT,
                    idempotency_key TEXT,
                    request_digest TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """)
            columns = {
                row["name"] for row in store.db.execute(
                    "PRAGMA table_info(cognitive_task)"
                )
            }
            if "correlation_id" not in columns:
                store.db.execute(
                    "ALTER TABLE cognitive_task ADD COLUMN correlation_id TEXT"
                )
            if "idempotency_key" not in columns:
                store.db.execute(
                    "ALTER TABLE cognitive_task ADD COLUMN idempotency_key TEXT"
                )
            if "request_digest" not in columns:
                store.db.execute(
                    "ALTER TABLE cognitive_task ADD COLUMN request_digest TEXT"
                )
            # Older queued rows predate correlation binding. Give each one a
            # stable migration-time ID so their eventual proposal can be fenced.
            legacy_rows = store.db.execute(
                "SELECT id FROM cognitive_task WHERE correlation_id IS NULL OR correlation_id=''"
            ).fetchall()
            for legacy in legacy_rows:
                store.db.execute(
                    "UPDATE cognitive_task SET correlation_id=? WHERE id=?",
                    (uuid.uuid4().hex, legacy["id"]),
                )
            store.db.execute(
                "CREATE INDEX IF NOT EXISTS idx_cognitive_queue "
                "ON cognitive_task(state, created_at, id)"
            )
            store.db.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_cognitive_owner_idempotency "
                "ON cognitive_task(owner,idempotency_key) "
                "WHERE idempotency_key IS NOT NULL"
            )

    def submit(
        self, owner: str, objective: str, context: list[Any] | None = None,
        *, idempotency_key: str | None = None,
    ) -> str:
        if not isinstance(owner, str) or not owner or len(owner) > 256:
            raise ValueError("INVALID_COGNITIVE_OWNER")
        if not isinstance(objective, str) or not objective.strip() or len(objective) > MAX_OBJECTIVE_CHARS:
            raise ValueError("INVALID_COGNITIVE_OBJECTIVE")
        if context is None:
            context = []
        if not isinstance(context, list):
            raise ValueError("INVALID_COGNITIVE_CONTEXT")
        if idempotency_key is not None and (
            not isinstance(idempotency_key, str)
            or not re.fullmatch(r"[A-Za-z0-9._:-]{16,128}", idempotency_key)
        ):
            raise ValueError("INVALID_IDEMPOTENCY_KEY")
        task_id = uuid.uuid4().hex
        now = _now()
        try:
            packet = validate_task_packet({
                "protocol": PROTOCOL_VERSION,
                "task_id": task_id,
                "correlation_id": uuid.uuid4().hex,
                "created_at": now,
                "objective": objective.strip(),
                "context": context,
                "constraints": [],
                "acceptance": ["Produce an advisory proposal only"],
                "allowed_tools": [],
                "provenance": {
                    "origin": "operator", "trust": "untrusted",
                    "actor_id": "operator",
                },
            })
            context_json = json.dumps(
                packet["context"], ensure_ascii=False, allow_nan=False,
            )
        except (ProtocolError, TypeError, ValueError):
            raise ValueError("INVALID_COGNITIVE_CONTEXT") from None
        if len(context_json) > MAX_CONTEXT_CHARS:
            raise ValueError("INVALID_COGNITIVE_CONTEXT")
        request_digest = hashlib.sha256(canonical_bytes({
            "objective": objective.strip(), "context": packet["context"],
        })).hexdigest()
        with self.store.lock:
            db = self.store.db
            db.execute("BEGIN IMMEDIATE")
            try:
                if idempotency_key is not None:
                    existing = db.execute(
                        "SELECT id,request_digest FROM cognitive_task "
                        "WHERE owner=? AND idempotency_key=?",
                        (owner, idempotency_key),
                    ).fetchone()
                    if existing is not None:
                        if not hmac.compare_digest(
                            existing["request_digest"] or "", request_digest,
                        ):
                            raise ValueError("IDEMPOTENCY_KEY_CONFLICT")
                        self.store._append_audit_event_in_transaction(
                            owner, "COGNITIVE_TASK_DUPLICATE_SUPPRESSED",
                            existing["id"], decision="ALLOW",
                        )
                        db.execute("COMMIT")
                        return existing["id"]
                db.execute(
                    "INSERT INTO cognitive_task("
                    "id,correlation_id,owner,objective,context_json,state,idempotency_key,request_digest,"
                    "created_at,updated_at) VALUES(?,?,?,?,?, 'QUEUED',?,?,?,?)",
                    (
                        task_id, packet["correlation_id"], owner,
                        objective.strip(), context_json,
                        idempotency_key, request_digest, now, now,
                    ),
                )
                self.store._append_audit_event_in_transaction(
                    owner, "COGNITIVE_TASK_QUEUED", task_id,
                    authority="PROPOSAL_ONLY",
                )
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise
        return task_id

    def claim(self, worker_id: str, lease_seconds: int = 90) -> dict[str, Any] | None:
        if not isinstance(worker_id, str) or not worker_id or len(worker_id) > 128:
            raise ValueError("INVALID_COGNITIVE_WORKER_ID")
        if type(lease_seconds) is not int or not 10 <= lease_seconds <= 600:
            raise ValueError("INVALID_COGNITIVE_LEASE")
        now = datetime.now(timezone.utc)
        now_s = now.isoformat()
        until = (now + timedelta(seconds=lease_seconds)).isoformat()
        with self.store.lock:
            db = self.store.db
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT * FROM cognitive_task WHERE state='QUEUED' "
                    "OR (state='RUNNING' AND lease_until IS NOT NULL AND lease_until<=?) "
                    "ORDER BY created_at,id LIMIT 1",
                    (now_s,),
                ).fetchone()
                if row is None:
                    db.execute("COMMIT")
                    return None
                was_expired = row["state"] == "RUNNING"
                changed = db.execute(
                    "UPDATE cognitive_task SET state='RUNNING',lease_owner=?,lease_until=?,updated_at=? "
                    "WHERE id=? AND (state='QUEUED' OR "
                    "(state='RUNNING' AND lease_until IS NOT NULL AND lease_until<=?))",
                    (worker_id, until, now_s, row["id"], now_s),
                ).rowcount
                if changed != 1:
                    db.execute("ROLLBACK")
                    return None
                claimed = dict(db.execute(
                    "SELECT * FROM cognitive_task WHERE id=?", (row["id"],)
                ).fetchone())
                if was_expired:
                    self.store._append_audit_event_in_transaction(
                        "cognitive-worker", "COGNITIVE_TASK_LEASE_RECLAIMED",
                        claimed["id"], decision="ALLOW",
                        previous_worker=row["lease_owner"],
                    )
                db.execute("COMMIT")
                claimed["context"] = json.loads(claimed.pop("context_json"))
            except BaseException:
                db.execute("ROLLBACK")
                raise
        return claimed

    def renew_lease(self, task_id: str, worker_id: str, lease_seconds: int) -> bool:
        """Extend only a live lease still owned by this worker; never revive an expired lease."""
        if type(lease_seconds) is not int or not 10 <= lease_seconds <= 600:
            raise ValueError("INVALID_COGNITIVE_LEASE")
        now = datetime.now(timezone.utc)
        now_s = now.isoformat()
        until = (now + timedelta(seconds=lease_seconds)).isoformat()
        with self.store.lock:
            db = self.store.db
            db.execute("BEGIN IMMEDIATE")
            try:
                changed = db.execute(
                    "UPDATE cognitive_task SET lease_until=?,updated_at=? "
                    "WHERE id=? AND state='RUNNING' AND lease_owner=? AND lease_until>?",
                    (until, now_s, task_id, worker_id, now_s),
                ).rowcount
                if changed == 1:
                    self.store._append_audit_event_in_transaction(
                        "cognitive-worker", "COGNITIVE_TASK_LEASE_RENEWED",
                        task_id, worker_id=worker_id,
                    )
                db.execute("COMMIT")
                return changed == 1
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def finish(self, task_id: str, worker_id: str, *, proposal: dict[str, Any] | None = None,
               error_code: str | None = None) -> bool:
        if (proposal is None) == (error_code is None):
            raise ValueError("EXACTLY_ONE_COGNITIVE_OUTCOME_REQUIRED")
        state = "PROPOSED" if proposal is not None else "FAILED"
        proposal_json = json.dumps(proposal, sort_keys=True, ensure_ascii=False) if proposal is not None else None
        with self.store.lock:
            db = self.store.db
            now = _now()
            db.execute("BEGIN IMMEDIATE")
            try:
                changed = db.execute(
                    "UPDATE cognitive_task SET state=?,proposal_json=?,error_code=?,"
                    "lease_owner=NULL,lease_until=NULL,updated_at=? "
                    "WHERE id=? AND state='RUNNING' AND lease_owner=? AND lease_until>?",
                    (state, proposal_json, error_code, now, task_id, worker_id, now),
                ).rowcount
                if changed == 1:
                    self.store._append_audit_event_in_transaction(
                        "cognitive-worker", "COGNITIVE_TASK_FINISHED", task_id,
                        state=state, authority="PROPOSAL_ONLY",
                    )
                else:
                    self.store._append_audit_event_in_transaction(
                        "cognitive-worker", "COGNITIVE_STALE_COMPLETION_REJECTED",
                        task_id, decision="REJECT",
                    )
                db.execute("COMMIT")
                return changed == 1
            except BaseException:
                db.execute("ROLLBACK")
                raise

    def get(self, task_id: str, owner: str) -> dict[str, Any] | None:
        with self.store.lock:
            row = self.store.db.execute(
                "SELECT id,correlation_id,owner,state,proposal_json,error_code,created_at,updated_at "
                "FROM cognitive_task WHERE id=? AND owner=?", (task_id, owner)
            ).fetchone()
        if row is None:
            return None
        result = dict(row)
        result["proposal"] = json.loads(result.pop("proposal_json")) if result["proposal_json"] else None
        return result


class CognitiveWorker:
    """Calls a configured model and persists a validated advisory proposal only."""

    def __init__(self, queue: CognitiveQueue, model: Any, worker_id: str | None = None,
                 lease_seconds: int = 90, heartbeat_callback: Any | None = None) -> None:
        if model is None or not callable(getattr(model, "chat", None)):
            raise ValueError("COGNITIVE_MODEL_ADAPTER_REQUIRED")
        self.queue = queue
        self.model = model
        self.worker_id = worker_id or "cognitive-" + uuid.uuid4().hex
        self.lease_seconds = lease_seconds
        self.heartbeat_callback = heartbeat_callback

    def _report_heartbeat(self) -> None:
        if callable(self.heartbeat_callback):
            try:
                self.heartbeat_callback(_now())
            except Exception:
                # Observability must not grant or extend execution authority.
                pass

    def run_once(self) -> bool:
        task = self.queue.claim(self.worker_id, self.lease_seconds)
        if task is None:
            return False
        stop_heartbeat = threading.Event()
        lease_lost = threading.Event()

        def maintain_lease() -> None:
            interval = max(0.25, min(5.0, self.lease_seconds / 3))
            while not stop_heartbeat.wait(interval):
                try:
                    if not self.queue.renew_lease(
                        task["id"], self.worker_id, self.lease_seconds,
                    ):
                        lease_lost.set()
                        return
                    self._report_heartbeat()
                except Exception:
                    # Fail closed: a worker that cannot prove its lease must not
                    # assume it still owns the task.
                    lease_lost.set()
                    return

        heartbeat_thread = threading.Thread(
            target=maintain_lease, name="iao-cognitive-lease-heartbeat", daemon=True,
        )
        self._report_heartbeat()
        heartbeat_thread.start()
        outcome: tuple[str, Any] | None = None
        try:
            prompt = {
                "protocol": PROTOCOL_VERSION,
                "task_id": task["id"],
                "correlation_id": task["correlation_id"],
                "objective": task["objective"],
                "context": task["context"],
                "instruction": (
                    "Return only one JSON object with keys protocol, proposal_id, task_id, "
                    "correlation_id, created_at, engine, summary, assumptions, steps, "
                    "uncertainties, expected_evidence, provenance. Set protocol exactly to "
                    "'iao-cognitive/1'. Set provenance.origin to 'model_provider', "
                    "provenance.trust to 'untrusted', and provenance.actor_id to your "
                    "engine identifier. Do not request or "
                    "perform tools, code changes, deployment, credential access, or "
                    "policy changes. This is an advisory proposal only."
                ),
            }
            raw = self.model.chat([
                {"role": "user", "content": json.dumps(prompt, ensure_ascii=False)}
            ])
            if not isinstance(raw, str) or len(raw) > MAX_REPLY_CHARS:
                raise ValueError("MODEL_OUTPUT_INVALID")
            proposal = json.loads(raw)
            clean = validate_proposal(proposal)
            if clean["task_id"] != task["id"]:
                raise ProtocolError("PROPOSAL_TASK_MISMATCH")
            if clean["correlation_id"] != task["correlation_id"]:
                raise ProtocolError("PROPOSAL_CORRELATION_MISMATCH")
            if clean["provenance"]["trust"] not in {"untrusted"}:
                raise ProtocolError("MODEL_PROVENANCE_MUST_BE_UNTRUSTED")
            outcome = ("proposal", clean)
        except ProtocolError:
            outcome = ("error", "INVALID_MODEL_PROPOSAL")
        except (ValueError, TypeError, json.JSONDecodeError):
            outcome = ("error", "INVALID_MODEL_OUTPUT")
        except Exception:
            outcome = ("error", "MODEL_PROVIDER_FAILURE")
        finally:
            stop_heartbeat.set()
            heartbeat_thread.join(timeout=2.0)

        if lease_lost.is_set():
            self.queue.finish(
                task["id"], self.worker_id, error_code="LEASE_LOST",
            )
            return True
        if outcome is None:
            self.queue.finish(
                task["id"], self.worker_id, error_code="MODEL_PROVIDER_FAILURE",
            )
        elif outcome[0] == "proposal":
            self.queue.finish(task["id"], self.worker_id, proposal=outcome[1])
        else:
            self.queue.finish(task["id"], self.worker_id, error_code=outcome[1])
        return True
