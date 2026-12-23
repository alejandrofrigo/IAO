"""Local-first sovereign digital brain kernel for IAOGPT.

The brain composes node-local epistemic memory with a bounded proposal ledger.
It never executes proposals, grants capabilities, enrolls peers, or requires a
central coordinator. Each participating node owns its own state and decisions.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
import uuid
from contextlib import closing
from pathlib import Path
from typing import Any

from omega.sovereign_epistemic_engine import SovereignEpistemicEngine
from omega.sovereign_nuclei import inventory as nuclei_inventory
from omega.sovereign_autonomy import SovereignAutonomy

POLICY_VERSION = "IAOGPT_SOVEREIGN_DIGITAL_BRAIN_V1"
MAX_OBJECTIVE = 2_000
MAX_PROPOSAL = 8_000
MAX_CAPABILITIES = 16
MAX_STORED_PROPOSALS = 5_000
MAX_BRAIN_EVENTS = 100_000
READ_ONLY_CAPABILITIES = frozenset({
    "knowledge.search", "evidence.read", "peer.status", "replica.audit",
})


class BrainInputRejected(ValueError):
    """A brain input exceeded its bounded, non-executable contract."""


def _clean_text(value: Any, limit: int, code: str) -> str:
    if not isinstance(value, str):
        raise BrainInputRejected(code)
    value = value.strip()
    if not value or len(value) > limit or chr(0) in value:
        raise BrainInputRejected(code)
    return value


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


class SovereignDigitalBrain:
    """A per-node cognitive kernel: perceive, assess, remember, propose.

    Proposal creation is deliberately not execution. Promotion requires a
    separately implemented federated authorization protocol; this kernel
    cannot self-authorize or grant a capability.
    """

    def __init__(self, state_path: str | Path,
                 epistemic: SovereignEpistemicEngine | None = None):
        self.path = Path(state_path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.epistemic = epistemic
        self.autonomy = SovereignAutonomy(self, self.path.parent / "autonomy")
        with closing(self._connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS brain_events (
                event_id TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                subject_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at REAL NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS proposals (
                proposal_id TEXT PRIMARY KEY,
                claim_id TEXT NOT NULL,
                objective TEXT NOT NULL,
                proposal_json TEXT NOT NULL,
                evidence_status TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at REAL NOT NULL
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS brain_proposals_status "
                       "ON proposals(status, created_at)")

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=20, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        return db

    def perceive(self, statement: str, evidence: dict[str, Any]) -> dict[str, Any]:
        """Record a bounded observation through the existing local evidence ledger."""
        if self.epistemic is None:
            raise RuntimeError("EPISTEMIC_LEDGER_NOT_CONFIGURED")
        result = self.epistemic.observe(statement, evidence)
        self._event("OBSERVATION_RECORDED", result["claim_id"], {
            "evidence_id": result["evidence_id"],
            "assessment": result["assessment"]["status"],
        })
        return result

    def assess(self, claim_id: str) -> dict[str, Any]:
        if self.epistemic is None:
            raise RuntimeError("EPISTEMIC_LEDGER_NOT_CONFIGURED")
        return self.epistemic.assess(claim_id)

    def propose(self, claim_id: str, objective: str, *,
                action: str, required_capabilities: list[str] | None = None,
                now: float | None = None) -> dict[str, Any]:
        """Create a reviewable plan; never dispatch or execute it."""
        objective = _clean_text(objective, MAX_OBJECTIVE, "BRAIN_OBJECTIVE_INVALID")
        action = _clean_text(action, MAX_PROPOSAL, "BRAIN_ACTION_INVALID")
        capabilities = [] if required_capabilities is None else required_capabilities
        if (not isinstance(capabilities, list) or len(capabilities) > MAX_CAPABILITIES
                or any(not isinstance(item, str) or item not in READ_ONLY_CAPABILITIES
                       for item in capabilities)):
            raise BrainInputRejected("BRAIN_CAPABILITY_OUTSIDE_READ_ONLY_SCOPE")
        assessment = self.assess(claim_id)
        proposal_id = uuid.uuid4().hex
        current = time.time() if now is None else float(now)
        payload = {
            "action": action,
            "required_capabilities": sorted(set(capabilities)),
            "execution": "DENIED",
            "authority": "NO_NODE_HAS_UNILATERAL_PROMOTION_AUTHORITY",
        }
        # Even corroborated evidence only permits review, never activation.
        status = "QUARANTINED_AWAITING_FEDERATED_QUORUM"
        with closing(self._connect()) as db, db:
            count = int(db.execute("SELECT COUNT(*) FROM proposals").fetchone()[0])
            if count >= MAX_STORED_PROPOSALS:
                raise BrainInputRejected("BRAIN_PROPOSAL_STORE_LIMIT_REACHED")
            db.execute("""INSERT INTO proposals
                (proposal_id, claim_id, objective, proposal_json,
                 evidence_status, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (proposal_id, claim_id, objective, _canonical(payload).decode(),
                 assessment["status"], status, current))
        self._event("PROPOSAL_QUARANTINED", proposal_id, {
            "claim_id": claim_id, "evidence_status": assessment["status"],
            "status": status,
        }, now=current)
        return {
            "proposal_id": proposal_id, "claim_id": claim_id,
            "objective": objective, "evidence_status": assessment["status"],
            "status": status, "execution": "DENIED",
            "required_capabilities": payload["required_capabilities"],
        }

    def _event(self, event_type: str, subject_id: str,
               payload: dict[str, Any], *, now: float | None = None) -> None:
        current = time.time() if now is None else float(now)
        event_id = hashlib.sha256(_canonical({
            "type": event_type, "subject": subject_id,
            "payload": payload, "created_at": current,
        })).hexdigest()
        with closing(self._connect()) as db, db:
            exists = db.execute(
                "SELECT 1 FROM brain_events WHERE event_id=?", (event_id,)
            ).fetchone()
            count = int(db.execute("SELECT COUNT(*) FROM brain_events").fetchone()[0])
            if exists is None and count >= MAX_BRAIN_EVENTS:
                raise BrainInputRejected("BRAIN_EVENT_STORE_LIMIT_REACHED")
            db.execute("""INSERT OR IGNORE INTO brain_events
                (event_id, event_type, subject_id, payload_json, created_at)
                VALUES (?, ?, ?, ?, ?)""",
                (event_id, event_type, subject_id,
                 _canonical(payload).decode(), current))

    def status(self) -> dict[str, Any]:
        with closing(self._connect()) as db:
            events = int(db.execute("SELECT COUNT(*) FROM brain_events").fetchone()[0])
            proposals = db.execute(
                "SELECT status, COUNT(*) AS count FROM proposals GROUP BY status"
            ).fetchall()
        return {
            "policy": POLICY_VERSION,
            "architecture": "NODE_LOCAL_COGNITIVE_KERNEL",
            "memory": "NODE_LOCAL_APPEND_ONLY_EVENTS",
            "events": events,
            "proposals": {row["status"]: int(row["count"]) for row in proposals},
            "sovereign_nuclei": nuclei_inventory(),
            "autonomy": self.autonomy.status(),
            "execution": "DISABLED",
            "capability_grants": "NONE",
            "network_authority": "NONE",
            "central_coordinator_required": False,
            "federated_quorum_required_for_promotion": True,
        }
