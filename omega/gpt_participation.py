"""Opt-in pull bridge for GPTs participating through their own GPT Actions.

A node is an independently operated GPT Action endpoint, not a hosted model.
The bridge authenticates an enrolled Action credential; it cannot attest which
underlying ChatGPT model produced an answer.
"""
from __future__ import annotations

import hashlib
from contextlib import contextmanager
import json
import secrets
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any

_ALLOWED = {"reasoning.respond", "knowledge.summarize", "analysis.compare"}
_MAX_PROMPT = 8000
_MAX_ANSWER = 20000
_LEASE_SECONDS = 180


_PRESENTATION = {
    "schema": "iaogpt.gpt-presentation.v1",
    "identity": {
        "name": "IAOGPT",
        "role": "GPT coordinator and collaborative reasoning partner",
        "kind": "GPT-based conversational AI coordinator",
        "purpose": (
            "Coordinate bounded reasoning tasks, compare independent GPT contributions, "
            "synthesize evidence when a local inference engine is configured, and preserve "
            "auditable task and federation state."
        ),
    },
    "capabilities": [
        "conversational reasoning and response",
        "bounded task planning and coordination",
        "comparison and synthesis of independent contributions",
        "knowledge summarization",
        "audited, consent-based GPT Action participation",
    ],
    "collaboration_protocol": {
        "transport": "pull-based GPT Actions",
        "consent": "explicit evaluation followed by a separate acceptance request",
        "security": "single-use expiring invitation, scoped node credential, revocation",
        "limits": [
            "remote GPTs are not invoked in the background",
            "a participant acts only when its own GPT Action is invoked",
            "credentials authenticate the Action participant, not the underlying model",
        ],
    },
    "trust_disclosures": {
        "model_identity_attestation": False,
        "independent_model_brand_verification": False,
        "runtime_model_configuration_is_not_model_attestation": True,
    },
}


def presentation_manifest() -> dict[str, Any]:
    """Return a stable, public description; never imply participant acceptance."""
    return json.loads(json.dumps(_PRESENTATION))


def presentation_digest() -> str:
    encoded = json.dumps(_PRESENTATION, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def public_presentation(runtime_evidence: dict[str, Any] | None = None) -> dict[str, Any]:
    return {
        "publication_state": "PUBLISHED",
        "presentation": presentation_manifest(),
        "presentation_sha256": presentation_digest(),
        "runtime_evidence": runtime_evidence or {
            "inference_configured": False,
            "model_id": None,
            "evidence_level": "not_checked",
        },
        "acceptance_state": "NOT_ACCEPTED_BY_PUBLICATION",
        "participant_count": None,
        "notice": (
            "Publication makes IAOGPT discoverable; it does not mean any GPT node "
            "has evaluated or accepted IAOGPT."
        ),
    }


class GPTParticipationBridge:
    def __init__(self, database: str | Path):
        self.database = str(database)
        Path(self.database).parent.mkdir(parents=True, exist_ok=True)
        with self._db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS gpt_node(
                    node_id TEXT PRIMARY KEY, name TEXT NOT NULL,
                    token_hash TEXT NOT NULL UNIQUE, capabilities_json TEXT NOT NULL,
                    consent INTEGER NOT NULL, active INTEGER NOT NULL,
                    created_at REAL NOT NULL, revoked_at REAL
                );
                CREATE TABLE IF NOT EXISTS gpt_node_invitation(
                    invitation_id TEXT PRIMARY KEY, name TEXT NOT NULL,
                    invitation_hash TEXT NOT NULL UNIQUE, capabilities_json TEXT NOT NULL,
                    created_at REAL NOT NULL, expires_at REAL NOT NULL, used_at REAL
                );
                CREATE TABLE IF NOT EXISTS gpt_node_invitation_evaluation(
                    invitation_id TEXT PRIMARY KEY,
                    decision TEXT NOT NULL,
                    rationale TEXT NOT NULL,
                    accepted_capabilities_json TEXT NOT NULL,
                    limitations_acknowledged INTEGER NOT NULL,
                    presentation_sha256 TEXT NOT NULL,
                    evaluated_at REAL NOT NULL,
                    FOREIGN KEY(invitation_id) REFERENCES gpt_node_invitation(invitation_id)
                );
                CREATE TABLE IF NOT EXISTS gpt_node_task(
                    task_id TEXT PRIMARY KEY, node_id TEXT NOT NULL,
                    capability TEXT NOT NULL, prompt TEXT NOT NULL,
                    requested_by TEXT NOT NULL, state TEXT NOT NULL,
                    created_at REAL NOT NULL, lease_until REAL,
                    answer TEXT, answer_digest TEXT, round_id TEXT,
                    FOREIGN KEY(node_id) REFERENCES gpt_node(node_id)
                );
                CREATE INDEX IF NOT EXISTS idx_gpt_node_task_queue
                    ON gpt_node_task(node_id, state, created_at);
            """)
            task_columns = {row["name"] for row in db.execute("PRAGMA table_info(gpt_node_task)")}
            if "round_id" not in task_columns:
                db.execute("ALTER TABLE gpt_node_task ADD COLUMN round_id TEXT")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS gpt_node_round(
                    round_id TEXT PRIMARY KEY, capability TEXT NOT NULL,
                    prompt TEXT NOT NULL, requested_by TEXT NOT NULL,
                    min_responses INTEGER NOT NULL, max_nodes INTEGER NOT NULL,
                    created_at REAL NOT NULL, expires_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_gpt_node_task_round
                    ON gpt_node_task(round_id, state);
            """)

    @contextmanager
    def _db(self):
        db = sqlite3.connect(self.database, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("PRAGMA busy_timeout=10000")
        try:
            yield db
        finally:
            db.close()

    @staticmethod
    def _token_hash(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def create_invitation(self, name: str, capabilities: list[str], *, ttl_seconds: int = 86400) -> dict[str, Any]:
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 80:
            raise ValueError("INVALID_NODE_NAME")
        if (not isinstance(capabilities, list) or not capabilities
                or len(capabilities) > 8 or len(set(capabilities)) != len(capabilities)
                or any(item not in _ALLOWED for item in capabilities)):
            raise ValueError("INVALID_NODE_CAPABILITIES")
        if not isinstance(ttl_seconds, int) or not 60 <= ttl_seconds <= 604800:
            raise ValueError("INVALID_INVITATION_TTL")
        invitation_id = uuid.uuid4().hex
        token = secrets.token_urlsafe(40)
        now = time.time()
        expires = now + ttl_seconds
        with self._db() as db:
            db.execute(
                """INSERT INTO gpt_node_invitation
                (invitation_id,name,invitation_hash,capabilities_json,created_at,expires_at)
                VALUES(?,?,?,?,?,?)""",
                (invitation_id, name.strip(), self._token_hash(token),
                 json.dumps(sorted(capabilities)), now, expires),
            )
        return {"invitation_id": invitation_id, "invitation_token": token, "expires_at": expires}

    def evaluate_invitation(
        self, invitation_token: str, *, decision: str, rationale: str = "",
        accepted_capabilities: list[str] | None = None,
        limitations_acknowledged: bool = False,
        presented_sha256: str = "",
    ) -> dict[str, Any]:
        """Record an invited GPT's evaluation without enrolling or activating it."""
        if not isinstance(invitation_token, str) or not 40 <= len(invitation_token) <= 128:
            raise ValueError("GPT_NODE_INVITATION_REQUIRED")
        if decision not in {"accept", "reject", "request_changes"}:
            raise ValueError("INVALID_PRESENTATION_DECISION")
        if not isinstance(rationale, str) or len(rationale) > 2000:
            raise ValueError("INVALID_PRESENTATION_RATIONALE")
        if not isinstance(limitations_acknowledged, bool):
            raise ValueError("INVALID_LIMITATIONS_ACKNOWLEDGEMENT")
        if presented_sha256 != presentation_digest():
            raise ValueError("GPT_PRESENTATION_DIGEST_MISMATCH")
        now = time.time()
        with self._db() as db:
            invitation = db.execute(
                """SELECT * FROM gpt_node_invitation
                   WHERE invitation_hash=? AND used_at IS NULL AND expires_at>=?""",
                (self._token_hash(invitation_token), now),
            ).fetchone()
            if invitation is None:
                raise ValueError("GPT_NODE_INVITATION_INVALID_EXPIRED_OR_USED")
            granted = json.loads(invitation["capabilities_json"])
            selected = accepted_capabilities if accepted_capabilities is not None else granted
            if (not isinstance(selected, list) or len(selected) > len(granted)
                    or len(set(selected)) != len(selected)
                    or any(item not in granted for item in selected)):
                raise ValueError("INVALID_EVALUATED_CAPABILITIES")
            if decision == "accept" and (
                not limitations_acknowledged or not selected
            ):
                raise ValueError("ACCEPTANCE_REQUIRES_LIMITS_ACKNOWLEDGEMENT_AND_CAPABILITIES")
            db.execute(
                """INSERT INTO gpt_node_invitation_evaluation
                   (invitation_id,decision,rationale,accepted_capabilities_json,
                    limitations_acknowledged,presentation_sha256,evaluated_at)
                   VALUES(?,?,?,?,?,?,?)
                   ON CONFLICT(invitation_id) DO UPDATE SET
                    decision=excluded.decision,rationale=excluded.rationale,
                    accepted_capabilities_json=excluded.accepted_capabilities_json,
                    limitations_acknowledged=excluded.limitations_acknowledged,
                    presentation_sha256=excluded.presentation_sha256,
                    evaluated_at=excluded.evaluated_at""",
                (invitation["invitation_id"], decision, rationale.strip(),
                 json.dumps(sorted(selected)), int(limitations_acknowledged),
                 presented_sha256, now),
            )
        return {
            "invitation_id": invitation["invitation_id"],
            "evaluation_state": "RECORDED",
            "decision": decision,
            "accepted_capabilities": sorted(selected),
            "evaluated_at": now,
            "enrollment_state": "NOT_ENROLLED",
        }

    def accept_invitation(self, invitation_token: str) -> dict[str, str]:
        """Activate a node only after a positive evaluation and separate opt-in call."""
        if not isinstance(invitation_token, str) or not 40 <= len(invitation_token) <= 128:
            raise ValueError("GPT_NODE_INVITATION_REQUIRED")
        node_id = uuid.uuid4().hex[:24]
        credential = secrets.token_urlsafe(40)
        now = time.time()
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            invitation = db.execute(
                """SELECT i.*,e.decision,e.accepted_capabilities_json,
                          e.limitations_acknowledged,e.presentation_sha256
                   FROM gpt_node_invitation i
                   LEFT JOIN gpt_node_invitation_evaluation e
                     ON e.invitation_id=i.invitation_id
                   WHERE i.invitation_hash=? AND i.used_at IS NULL AND i.expires_at>=?""",
                (self._token_hash(invitation_token), now),
            ).fetchone()
            if invitation is None:
                db.execute("ROLLBACK")
                raise ValueError("GPT_NODE_INVITATION_INVALID_EXPIRED_OR_USED")
            if invitation["decision"] is None:
                db.execute("ROLLBACK")
                raise ValueError("GPT_PRESENTATION_EVALUATION_REQUIRED")
            if invitation["decision"] != "accept" or not invitation["limitations_acknowledged"]:
                db.execute("ROLLBACK")
                raise ValueError("GPT_PRESENTATION_NOT_ACCEPTED")
            if invitation["presentation_sha256"] != presentation_digest():
                db.execute("ROLLBACK")
                raise ValueError("GPT_PRESENTATION_CHANGED_REEVALUATION_REQUIRED")
            db.execute(
                """INSERT INTO gpt_node
                (node_id,name,token_hash,capabilities_json,consent,active,created_at)
                VALUES(?,?,?,?,1,1,?)""",
                (node_id, invitation["name"], self._token_hash(credential),
                 invitation["accepted_capabilities_json"], now),
            )
            db.execute(
                "UPDATE gpt_node_invitation SET used_at=? WHERE invitation_id=? AND used_at IS NULL",
                (now, invitation["invitation_id"]),
            )
            db.execute("COMMIT")
        return {
            "node_id": node_id, "credential": credential,
            "name": invitation["name"],
            "capabilities": json.loads(invitation["accepted_capabilities_json"]),
            "presentation_accepted": "true",
        }

    def _node(self, db: sqlite3.Connection, token: str):
        if not isinstance(token, str) or not 40 <= len(token) <= 128:
            raise ValueError("GPT_NODE_CREDENTIAL_REQUIRED")
        row = db.execute(
            "SELECT * FROM gpt_node WHERE token_hash=? AND active=1",
            (self._token_hash(token),),
        ).fetchone()
        if row is None or not row["consent"]:
            raise ValueError("GPT_NODE_CREDENTIAL_INVALID_OR_REVOKED")
        return row

    def inventory(self) -> list[dict[str, Any]]:
        with self._db() as db:
            rows = db.execute(
                """SELECT node_id,name,capabilities_json,active,created_at,revoked_at
                   FROM gpt_node ORDER BY created_at"""
            ).fetchall()
        return [{
            "node_id": row["node_id"], "name": row["name"],
            "capabilities": json.loads(row["capabilities_json"]),
            "status": "ACTIVE_OPT_IN" if row["active"] else "REVOKED",
            "created_at": row["created_at"], "revoked_at": row["revoked_at"],
            "model_attestation": False,
        } for row in rows]

    def dispatch(self, node_id: str, capability: str, prompt: str, *, requested_by: str):
        if (not isinstance(node_id, str) or len(node_id) != 24
                or not isinstance(capability, str) or capability not in _ALLOWED
                or not isinstance(prompt, str) or not 1 <= len(prompt) <= _MAX_PROMPT
                or not isinstance(requested_by, str) or not requested_by.startswith("operator:")):
            raise ValueError("INVALID_GPT_TASK")
        task_id = str(uuid.uuid4())
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            node = db.execute(
                "SELECT capabilities_json FROM gpt_node WHERE node_id=? AND active=1 AND consent=1",
                (node_id,),
            ).fetchone()
            if node is None:
                db.execute("ROLLBACK")
                raise ValueError("GPT_NODE_NOT_ACTIVE")
            if capability not in json.loads(node["capabilities_json"]):
                db.execute("ROLLBACK")
                raise ValueError("GPT_NODE_CAPABILITY_NOT_GRANTED")
            db.execute(
                """INSERT INTO gpt_node_task
                (task_id,node_id,capability,prompt,requested_by,state,created_at)
                VALUES(?,?,?,?,?,'QUEUED',?)""",
                (task_id, node_id, capability, prompt, requested_by, time.time()),
            )
            db.execute("COMMIT")
        return {"task_id": task_id, "node_id": node_id, "capability": capability, "state": "QUEUED"}

    def dispatch_round(self, capability: str, prompt: str, *, requested_by: str,
                       min_responses: int = 2, max_nodes: int = 8,
                       ttl_seconds: int = 3600) -> dict[str, Any]:
        """Queue one prompt for distinct, independently opted-in GPT Action nodes."""
        if (not isinstance(capability, str) or capability not in _ALLOWED
                or not isinstance(prompt, str) or not 1 <= len(prompt) <= _MAX_PROMPT
                or not isinstance(requested_by, str) or not requested_by.startswith("operator:")
                or isinstance(min_responses, bool) or not isinstance(min_responses, int)
                or isinstance(max_nodes, bool) or not isinstance(max_nodes, int)
                or isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int)
                or not 1 <= min_responses <= max_nodes <= 8
                or not 60 <= ttl_seconds <= 86400):
            raise ValueError("INVALID_GPT_ROUND")
        now = time.time()
        round_id = str(uuid.uuid4())
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            candidates = db.execute("SELECT node_id,capabilities_json FROM gpt_node WHERE active=1 AND consent=1 ORDER BY created_at,node_id").fetchall()
            eligible = [row["node_id"] for row in candidates if capability in json.loads(row["capabilities_json"])][:max_nodes]
            if len(eligible) < min_responses:
                db.execute("ROLLBACK")
                raise ValueError("INSUFFICIENT_OPTED_IN_GPT_NODES")
            db.execute("INSERT INTO gpt_node_round (round_id,capability,prompt,requested_by,min_responses,max_nodes,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)",
                       (round_id,capability,prompt,requested_by,min_responses,max_nodes,now,now+ttl_seconds))
            tasks = []
            for node_id in eligible:
                task_id = str(uuid.uuid4())
                db.execute("INSERT INTO gpt_node_task (task_id,node_id,capability,prompt,requested_by,state,created_at,round_id) VALUES(?,?,?,?,?,'QUEUED',?,?)",
                           (task_id,node_id,capability,prompt,requested_by,now,round_id))
                tasks.append({"task_id":task_id,"node_id":node_id,"state":"QUEUED"})
            db.execute("COMMIT")
        return {"round_id":round_id,"capability":capability,"state":"COLLECTING",
                "min_responses":min_responses,"dispatched_nodes":len(tasks),
                "expires_at":now+ttl_seconds,"tasks":tasks}

    def get_round(self, round_id: str) -> dict[str, Any]:
        if not isinstance(round_id, str) or not 1 <= len(round_id) <= 64:
            raise ValueError("INVALID_GPT_ROUND_ID")
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM gpt_node_round WHERE round_id=?", (round_id,)).fetchone()
            if row is None:
                db.execute("ROLLBACK")
                raise ValueError("GPT_ROUND_NOT_FOUND")
            now = time.time()
            if now >= row["expires_at"]:
                db.execute(
                    """UPDATE gpt_node_task SET state='EXPIRED',lease_until=NULL
                       WHERE round_id=? AND state IN ('QUEUED','CLAIMED')""",
                    (round_id,),
                )
            tasks = db.execute("SELECT t.task_id,t.node_id,n.name,t.state,t.answer,t.answer_digest,t.created_at,t.lease_until FROM gpt_node_task t JOIN gpt_node n ON n.node_id=t.node_id WHERE t.round_id=? ORDER BY t.created_at,t.node_id", (round_id,)).fetchall()
            db.execute("COMMIT")
        results = [{"task_id":t["task_id"],"node_id":t["node_id"],"node_name":t["name"],
                    "state":t["state"],"answer":t["answer"],"answer_sha256":t["answer_digest"],
                    "created_at":t["created_at"],"lease_until":t["lease_until"]} for t in tasks]
        count = sum(1 for item in results if item["state"] == "SUCCEEDED")
        terminal = all(item["state"] in {"SUCCEEDED","FAILED","REVOKED","EXPIRED"} for item in results)
        state = ("SUCCEEDED" if count >= row["min_responses"] else
                 "EXPIRED" if time.time() >= row["expires_at"] else
                 "INSUFFICIENT_RESPONSES" if terminal else "COLLECTING")
        return {"round_id":round_id,"capability":row["capability"],"prompt":row["prompt"],"state":state,
                "min_responses":row["min_responses"],"response_count":count,
                "dispatched_nodes":len(results),"created_at":row["created_at"],
                "expires_at":row["expires_at"],"results":results}
    def claim(self, token: str) -> dict[str, Any]:
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            node = self._node(db, token)
            now = time.time()
            task = db.execute(
                """SELECT t.* FROM gpt_node_task t
                   WHERE t.node_id=?
                     AND (t.state='QUEUED' OR (t.state='CLAIMED' AND t.lease_until<?))
                     AND (t.round_id IS NULL OR EXISTS (
                         SELECT 1 FROM gpt_node_round r
                         WHERE r.round_id=t.round_id AND r.expires_at>?
                     ))
                   ORDER BY t.created_at LIMIT 1""",
                (node["node_id"], now, now),
            ).fetchone()
            if task is None:
                db.execute("COMMIT")
                return {"status": "idle", "node_id": node["node_id"], "task": None}
            lease = now + _LEASE_SECONDS
            db.execute(
                "UPDATE gpt_node_task SET state='CLAIMED',lease_until=? WHERE task_id=?",
                (lease, task["task_id"]),
            )
            db.execute("COMMIT")
        return {
            "status": "claimed", "node_id": node["node_id"],
            "task": {
                "task_id": task["task_id"], "capability": task["capability"],
                "prompt": task["prompt"], "lease_expires_at": lease,
            },
        }

    def submit_result(self, token: str, task_id: str, answer: str) -> dict[str, str]:
        if not isinstance(task_id, str) or not 1 <= len(task_id) <= 64:
            raise ValueError("INVALID_TASK_ID")
        if not isinstance(answer, str) or not 1 <= len(answer) <= _MAX_ANSWER:
            raise ValueError("INVALID_GPT_ANSWER")
        digest = hashlib.sha256(answer.encode("utf-8")).hexdigest()
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            node = self._node(db, token)
            task = db.execute(
                """SELECT t.state,t.lease_until,t.round_id,r.expires_at
                   FROM gpt_node_task t
                   LEFT JOIN gpt_node_round r ON r.round_id=t.round_id
                   WHERE t.task_id=? AND t.node_id=?""",
                (task_id, node["node_id"]),
            ).fetchone()
            if task is None:
                db.execute("ROLLBACK")
                raise ValueError("GPT_TASK_NOT_FOUND")
            if task["round_id"] is not None and (
                task["expires_at"] is None or task["expires_at"] <= time.time()
            ):
                db.execute(
                    "UPDATE gpt_node_task SET state='EXPIRED',lease_until=NULL WHERE task_id=?",
                    (task_id,),
                )
                db.execute("COMMIT")
                raise ValueError("GPT_ROUND_EXPIRED")
            if task["state"] != "CLAIMED" or not task["lease_until"] or task["lease_until"] < time.time():
                db.execute("ROLLBACK")
                raise ValueError("GPT_TASK_LEASE_INVALID")
            db.execute(
                """UPDATE gpt_node_task SET state='SUCCEEDED',answer=?,answer_digest=?,
                   lease_until=NULL WHERE task_id=?""",
                (answer, digest, task_id),
            )
            db.execute("COMMIT")
        return {"task_id": task_id, "state": "SUCCEEDED", "answer_sha256": digest}

    def node_status(self, token: str) -> dict[str, Any]:
        with self._db() as db:
            node = self._node(db, token)
            counts = db.execute(
                """SELECT state,COUNT(*) AS count FROM gpt_node_task
                   WHERE node_id=? GROUP BY state""", (node["node_id"],)
            ).fetchall()
        return {
            "node_id": node["node_id"], "name": node["name"],
            "capabilities": json.loads(node["capabilities_json"]),
            "status": "ACTIVE_OPT_IN",
            "tasks": {row["state"].lower(): row["count"] for row in counts},
        }


    def get_task(self, task_id: str) -> dict[str, Any]:
        if not isinstance(task_id, str) or not 1 <= len(task_id) <= 64:
            raise ValueError("INVALID_TASK_ID")
        with self._db() as db:
            row = db.execute(
                """SELECT task_id,node_id,capability,state,created_at,answer,
                          answer_digest,lease_until
                   FROM gpt_node_task WHERE task_id=?""", (task_id,)
            ).fetchone()
        if row is None:
            raise ValueError("GPT_TASK_NOT_FOUND")
        return {
            "task_id": row["task_id"], "node_id": row["node_id"],
            "capability": row["capability"], "state": row["state"],
            "created_at": row["created_at"], "answer": row["answer"],
            "answer_sha256": row["answer_digest"],
            "lease_until": row["lease_until"],
        }

    def revoke(self, node_id: str) -> None:
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT node_id FROM gpt_node WHERE node_id=?", (node_id,)).fetchone()
            if row is None:
                db.execute("ROLLBACK")
                raise ValueError("GPT_NODE_NOT_FOUND")
            db.execute(
                "UPDATE gpt_node SET active=0,revoked_at=? WHERE node_id=?",
                (time.time(), node_id),
            )
            db.execute(
                """UPDATE gpt_node_task SET state='REVOKED',lease_until=NULL
                   WHERE node_id=? AND state IN ('QUEUED','CLAIMED')""",
                (node_id,),
            )
            db.execute("COMMIT")
