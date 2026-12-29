"""Voluntary, auditable P2P cooperation primitives for IAOGPT.

This module stores local state only. Participants are identified by a PeerID-
bound multiaddress; HTTP(S) service endpoints and hosted registries are not
accepted. A peer transport adapter delivers invitations and tasks.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

PARTICIPANT_STATES = {
    "DISCOVERED", "PRESENTED", "EVALUATING", "ENROLLED",
    "AVAILABLE", "SUSPENDED", "REVOKED",
}
TASK_STATES = {
    "QUEUED", "DISPATCHED", "RECEIVED", "VALIDATED", "REJECTED", "EXPIRED",
}
SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS participant (
  participant_id TEXT PRIMARY KEY,
  endpoint TEXT NOT NULL,
  capabilities_json TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN
    ('DISCOVERED','PRESENTED','EVALUATING','ENROLLED','AVAILABLE','SUSPENDED','REVOKED')),
  invite_hash TEXT,
  credential_hash TEXT,
  created_at TEXT NOT NULL,
  accepted_at TEXT,
  last_seen_at TEXT
);
CREATE TABLE IF NOT EXISTS cooperation_task (
  task_id TEXT PRIMARY KEY,
  capability TEXT NOT NULL,
  requester_id TEXT NOT NULL,
  input_digest TEXT NOT NULL,
  authorization_scope TEXT NOT NULL,
  idempotency_key TEXT NOT NULL UNIQUE,
  state TEXT NOT NULL CHECK(state IN
    ('QUEUED','DISPATCHED','RECEIVED','VALIDATED','REJECTED','EXPIRED')),
  participant_id TEXT REFERENCES participant(participant_id),
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  dispatched_at TEXT,
  received_at TEXT,
  result_digest TEXT,
  provenance_json TEXT,
  limitations TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_cooperation_task_dispatch
  ON cooperation_task(state, capability, expires_at);
CREATE TABLE IF NOT EXISTS cooperation_event (
  sequence INTEGER PRIMARY KEY AUTOINCREMENT,
  event_type TEXT NOT NULL,
  subject_id TEXT NOT NULL,
  details_json TEXT NOT NULL,
  previous_hash TEXT NOT NULL,
  event_hash TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL
);
"""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _event(db: sqlite3.Connection, kind: str, subject: str,
           details: dict[str, Any]) -> None:
    row = db.execute(
        "SELECT event_hash FROM cooperation_event ORDER BY sequence DESC LIMIT 1"
    ).fetchone()
    previous = row[0] if row else "0" * 64
    body = json.dumps(
        {"type": kind, "subject": subject, "details": details,
         "previous_hash": previous},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )
    digest = _hash("IAOGPT-COOPERATION-EVENT-V1\0" + body)
    db.execute(
        """INSERT INTO cooperation_event
           (event_type,subject_id,details_json,previous_hash,event_hash,created_at)
           VALUES(?,?,?,?,?,?)""",
        (kind, subject, json.dumps(details, sort_keys=True), previous,
         digest, _stamp(_now())),
    )


class DecentralizedCooperation:
    """Voluntary participant admission and an auditable task/response queue."""

    def __init__(self, database: str | Path) -> None:
        self.database = str(database)
        if self.database != ":memory:":
            Path(self.database).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.executescript(SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        return db

    def discover(self, participant_id: str, endpoint: str,
                 capabilities: Iterable[str]) -> dict[str, str]:
        if not participant_id or len(participant_id) > 200:
            raise ValueError("INVALID_PARTICIPANT_ID")
        if (
            not endpoint.startswith("/")
            or "/p2p/" not in endpoint
            or endpoint.rsplit("/p2p/", 1)[-1] != participant_id
            or len(endpoint) > 2048
            or any(ord(char) <= 32 or ord(char) >= 127 for char in endpoint)
        ):
            raise ValueError("INVALID_P2P_PEER_MULTIADDR")
        caps = sorted(set(capabilities))
        if not caps or any(not c or len(c) > 100 for c in caps):
            raise ValueError("INVALID_CAPABILITIES")
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT state FROM participant WHERE participant_id=?",
                (participant_id,),
            ).fetchone()
            if row:
                db.commit()
                return {"participant_id": participant_id, "state": row["state"]}
            db.execute(
                """INSERT INTO participant
                   (participant_id,endpoint,capabilities_json,state,created_at)
                   VALUES(?,?,?,'DISCOVERED',?)""",
                (participant_id, endpoint, json.dumps(caps), _stamp(_now())),
            )
            _event(db, "PARTICIPANT_DISCOVERED", participant_id,
                   {"endpoint": endpoint, "capabilities": caps})
            db.commit()
        return {"participant_id": participant_id, "state": "DISCOVERED"}

    def present(self, participant_id: str) -> dict[str, str]:
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT state FROM participant WHERE participant_id=?",
                (participant_id,),
            ).fetchone()
            if row is None:
                raise KeyError("PARTICIPANT_NOT_FOUND")
            if row["state"] not in {"DISCOVERED", "PRESENTED"}:
                raise ValueError("INVALID_PRESENTATION_TRANSITION")
            db.execute(
                "UPDATE participant SET state='PRESENTED' WHERE participant_id=?",
                (participant_id,),
            )
            _event(db, "PARTICIPANT_PRESENTED", participant_id, {})
            db.commit()
        return {"participant_id": participant_id, "state": "PRESENTED"}

    def begin_evaluation(self, participant_id: str) -> dict[str, str]:
        return self._transition_participant(
            participant_id, {"PRESENTED"}, "EVALUATING",
            "PARTICIPANT_EVALUATION_STARTED",
        )

    def invite(self, participant_id: str) -> str:
        """Create a one-time invitation secret; deliver it out-of-band."""
        token = secrets.token_urlsafe(32)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT state FROM participant WHERE participant_id=?",
                (participant_id,),
            ).fetchone()
            if row is None:
                raise KeyError("PARTICIPANT_NOT_FOUND")
            if row["state"] not in {"PRESENTED", "EVALUATING"}:
                raise ValueError("PARTICIPANT_NOT_ELIGIBLE_FOR_INVITATION")
            db.execute(
                "UPDATE participant SET invite_hash=?,state='EVALUATING' WHERE participant_id=?",
                (_hash(token), participant_id),
            )
            _event(db, "PARTICIPANT_INVITED", participant_id, {})
            db.commit()
        return token

    def accept_invitation(self, participant_id: str, token: str) -> str:
        """Explicit participant acceptance returns a client credential once."""
        credential = secrets.token_urlsafe(32)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT state,invite_hash FROM participant WHERE participant_id=?",
                (participant_id,),
            ).fetchone()
            if row is None:
                raise KeyError("PARTICIPANT_NOT_FOUND")
            if row["state"] != "EVALUATING" or not row["invite_hash"]:
                raise PermissionError("NO_PENDING_INVITATION")
            if not secrets.compare_digest(row["invite_hash"], _hash(token)):
                raise PermissionError("INVITATION_TOKEN_INVALID")
            db.execute(
                """UPDATE participant SET state='ENROLLED',invite_hash=NULL,
                   credential_hash=?,accepted_at=? WHERE participant_id=?""",
                (_hash(credential), _stamp(_now()), participant_id),
            )
            _event(db, "PARTICIPANT_ENROLLED", participant_id, {})
            db.commit()
        return credential

    def mark_available(self, participant_id: str, credential: str) -> dict[str, str]:
        """A credential-authenticated client reports its own availability."""
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT state,credential_hash FROM participant WHERE participant_id=?",
                (participant_id,),
            ).fetchone()
            if row is None:
                raise KeyError("PARTICIPANT_NOT_FOUND")
            if row["state"] not in {"ENROLLED", "AVAILABLE"}:
                raise PermissionError("PARTICIPANT_NOT_ENROLLED")
            if not row["credential_hash"] or not secrets.compare_digest(
                row["credential_hash"], _hash(credential)
            ):
                raise PermissionError("PARTICIPANT_CREDENTIAL_INVALID")
            stamp = _stamp(_now())
            db.execute(
                "UPDATE participant SET state='AVAILABLE',last_seen_at=? WHERE participant_id=?",
                (stamp, participant_id),
            )
            _event(db, "PARTICIPANT_AVAILABLE", participant_id, {"checked_at": stamp})
            db.commit()
        return {"participant_id": participant_id, "state": "AVAILABLE"}

    def _transition_participant(self, participant_id: str, allowed: set[str],
                                target: str, event: str) -> dict[str, str]:
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT state FROM participant WHERE participant_id=?",
                (participant_id,),
            ).fetchone()
            if row is None:
                raise KeyError("PARTICIPANT_NOT_FOUND")
            if row["state"] not in allowed:
                raise ValueError("INVALID_PARTICIPANT_TRANSITION")
            db.execute("UPDATE participant SET state=? WHERE participant_id=?",
                       (target, participant_id))
            _event(db, event, participant_id, {})
            db.commit()
        return {"participant_id": participant_id, "state": target}

    def set_participant_state(self, participant_id: str, state: str) -> None:
        if state not in {"SUSPENDED", "REVOKED"}:
            raise ValueError("INVALID_PARTICIPANT_STATE")
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            cur = db.execute(
                "UPDATE participant SET state=?,credential_hash=NULL,invite_hash=NULL WHERE participant_id=?",
                (state, participant_id),
            )
            if cur.rowcount != 1:
                raise KeyError("PARTICIPANT_NOT_FOUND")
            _event(db, "PARTICIPANT_" + state, participant_id, {})
            db.commit()

    def create_task(self, *, capability: str, requester_id: str,
                    input_digest: str, authorization_scope: str,
                    idempotency_key: str, ttl_seconds: int = 900) -> dict[str, Any]:
        if not capability or not requester_id or not authorization_scope:
            raise ValueError("TASK_AUTHORIZATION_FIELDS_REQUIRED")
        if len(input_digest) != 64 or any(c not in "0123456789abcdef" for c in input_digest):
            raise ValueError("INPUT_DIGEST_MUST_BE_SHA256")
        if not idempotency_key or not 1 <= ttl_seconds <= 86400:
            raise ValueError("INVALID_TASK_IDEMPOTENCY_OR_TTL")
        task_id = _hash("IAOGPT-TASK-V1:" + idempotency_key)
        now = _now()
        expiry = now + timedelta(seconds=ttl_seconds)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute(
                "SELECT task_id,state FROM cooperation_task WHERE idempotency_key=?",
                (idempotency_key,),
            ).fetchone()
            if existing:
                db.commit()
                return {"task_id": existing["task_id"], "state": existing["state"], "inserted": False}
            db.execute(
                """INSERT INTO cooperation_task
                   (task_id,capability,requester_id,input_digest,authorization_scope,
                    idempotency_key,state,created_at,expires_at)
                   VALUES(?,?,?,?,?,?,'QUEUED',?,?)""",
                (task_id, capability, requester_id, input_digest,
                 authorization_scope, idempotency_key, _stamp(now), _stamp(expiry)),
            )
            _event(db, "TASK_QUEUED", task_id, {"capability": capability,
                   "input_digest": input_digest, "expires_at": _stamp(expiry)})
            db.commit()
        return {"task_id": task_id, "state": "QUEUED", "inserted": True}

    def claim_task(self, participant_id: str, credential: str) -> dict[str, Any] | None:
        """Atomically lease one eligible task to an AVAILABLE participant."""
        now = _now()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            participant = db.execute(
                "SELECT * FROM participant WHERE participant_id=?",
                (participant_id,),
            ).fetchone()
            if participant is None or participant["state"] != "AVAILABLE":
                raise PermissionError("PARTICIPANT_NOT_AVAILABLE")
            if not secrets.compare_digest(participant["credential_hash"] or "", _hash(credential)):
                raise PermissionError("PARTICIPANT_CREDENTIAL_INVALID")
            last_seen = participant["last_seen_at"]
            if not last_seen or _now() - datetime.fromisoformat(last_seen) > timedelta(minutes=5):
                db.execute(
                    "UPDATE participant SET state='ENROLLED' WHERE participant_id=?",
                    (participant_id,),
                )
                _event(db, "PARTICIPANT_AVAILABILITY_STALE", participant_id, {})
                db.commit()
                raise PermissionError("PARTICIPANT_AVAILABILITY_STALE")
            caps = set(json.loads(participant["capabilities_json"]))
            rows = db.execute(
                """SELECT * FROM cooperation_task WHERE state='QUEUED'
                   AND expires_at>? ORDER BY created_at,task_id""",
                (_stamp(now),),
            ).fetchall()
            task = next((r for r in rows if r["capability"] in caps), None)
            if task is None:
                db.execute(
                    "UPDATE cooperation_task SET state='EXPIRED' WHERE state='QUEUED' AND expires_at<=?",
                    (_stamp(now),),
                )
                db.commit()
                return None
            db.execute(
                """UPDATE cooperation_task SET state='DISPATCHED',participant_id=?,
                   dispatched_at=? WHERE task_id=? AND state='QUEUED'""",
                (participant_id, _stamp(now), task["task_id"]),
            )
            _event(db, "TASK_DISPATCHED", task["task_id"], {"participant_id": participant_id})
            db.commit()
        return {
            "task_id": task["task_id"], "capability": task["capability"],
            "input_digest": task["input_digest"],
            "authorization_scope": task["authorization_scope"],
            "expires_at": task["expires_at"],
            "note": "Input payload must be delivered separately by an authorized transport.",
        }

    def submit_response(self, task_id: str, participant_id: str, credential: str,
                        result: str | bytes, *, provenance: dict[str, Any],
                        limitations: str = "") -> dict[str, Any]:
        if isinstance(result, str):
            raw = result.encode("utf-8")
        elif isinstance(result, bytes):
            raw = result
            raw.decode("utf-8")
        else:
            raise TypeError("RESULT_MUST_BE_UTF8_TEXT")
        if not raw or len(raw) > 2_000_000:
            raise ValueError("EMPTY_OR_OVERSIZED_RESULT")
        if not isinstance(provenance, dict) or not provenance:
            raise ValueError("RESPONSE_PROVENANCE_REQUIRED")
        digest = hashlib.sha256(raw).hexdigest()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            participant = db.execute(
                "SELECT state,credential_hash FROM participant WHERE participant_id=?",
                (participant_id,),
            ).fetchone()
            task = db.execute(
                "SELECT * FROM cooperation_task WHERE task_id=?", (task_id,)
            ).fetchone()
            if participant is None or participant["state"] not in {"AVAILABLE", "ENROLLED"}:
                raise PermissionError("PARTICIPANT_NOT_ACTIVE")
            if not secrets.compare_digest(participant["credential_hash"] or "", _hash(credential)):
                raise PermissionError("PARTICIPANT_CREDENTIAL_INVALID")
            if task is None:
                raise KeyError("TASK_NOT_FOUND")
            if task["state"] != "DISPATCHED" or task["participant_id"] != participant_id:
                raise PermissionError("TASK_NOT_ASSIGNED_TO_PARTICIPANT")
            if _now() >= datetime.fromisoformat(task["expires_at"]):
                db.execute("UPDATE cooperation_task SET state='EXPIRED' WHERE task_id=?", (task_id,))
                _event(db, "TASK_EXPIRED", task_id, {})
                db.commit()
                raise PermissionError("TASK_EXPIRED")
            db.execute(
                """UPDATE cooperation_task SET state='RECEIVED',received_at=?,
                   result_digest=?,provenance_json=?,limitations=? WHERE task_id=?""",
                (_stamp(_now()), digest,
                 json.dumps(provenance, sort_keys=True, ensure_ascii=False),
                 limitations[:2000], task_id),
            )
            _event(db, "TASK_RESPONSE_RECEIVED", task_id,
                   {"participant_id": participant_id, "result_digest": digest})
            db.commit()
        return {"task_id": task_id, "state": "RECEIVED", "result_digest": digest,
                "validation": "PENDING_INDEPENDENT_REVIEW"}

    def review_response(self, task_id: str, *, accepted: bool,
                        reviewer: str, evidence: str) -> dict[str, str]:
        if not reviewer.strip() or not evidence.strip():
            raise ValueError("REVIEWER_AND_EVIDENCE_REQUIRED")
        target = "VALIDATED" if accepted is True else "REJECTED"
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT state FROM cooperation_task WHERE task_id=?", (task_id,)
            ).fetchone()
            if row is None:
                raise KeyError("TASK_NOT_FOUND")
            if row["state"] != "RECEIVED":
                raise ValueError("TASK_RESPONSE_NOT_AWAITING_REVIEW")
            db.execute("UPDATE cooperation_task SET state=? WHERE task_id=?",
                       (target, task_id))
            _event(db, "TASK_" + target, task_id,
                   {"reviewer": reviewer[:200], "evidence": evidence[:1000]})
            db.commit()
        return {"task_id": task_id, "state": target}

    def task_status(self, task_id: str) -> dict[str, Any]:
        with closing(self._connect()) as db:
            row = db.execute(
                """SELECT task_id,capability,state,participant_id,created_at,
                          expires_at,dispatched_at,received_at,result_digest,
                          provenance_json,limitations
                   FROM cooperation_task WHERE task_id=?""",
                (task_id,),
            ).fetchone()
        if row is None:
            raise KeyError("TASK_NOT_FOUND")
        result = dict(row)
        if result["provenance_json"]:
            result["provenance"] = json.loads(result.pop("provenance_json"))
        else:
            result.pop("provenance_json")
        return result

    def status(self) -> dict[str, int]:
        with closing(self._connect()) as db:
            return {
                "participants_discovered": db.execute(
                    "SELECT COUNT(*) FROM participant WHERE state='DISCOVERED'").fetchone()[0],
                "participants_presented": db.execute(
                    "SELECT COUNT(*) FROM participant WHERE state='PRESENTED'").fetchone()[0],
                "participants_evaluating": db.execute(
                    "SELECT COUNT(*) FROM participant WHERE state='EVALUATING'").fetchone()[0],
                "participants_enrolled": db.execute(
                    "SELECT COUNT(*) FROM participant WHERE state IN ('ENROLLED','AVAILABLE')").fetchone()[0],
                "participants_available": db.execute(
                    "SELECT COUNT(*) FROM participant WHERE state='AVAILABLE'").fetchone()[0],
                "tasks_queued": db.execute(
                    "SELECT COUNT(*) FROM cooperation_task WHERE state='QUEUED'").fetchone()[0],
                "tasks_dispatched": db.execute(
                    "SELECT COUNT(*) FROM cooperation_task WHERE state='DISPATCHED'").fetchone()[0],
                "tasks_received": db.execute(
                    "SELECT COUNT(*) FROM cooperation_task WHERE state='RECEIVED'").fetchone()[0],
                "tasks_validated": db.execute(
                    "SELECT COUNT(*) FROM cooperation_task WHERE state='VALIDATED'").fetchone()[0],
            }
