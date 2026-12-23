"""Sovereign, local-first epistemic improvement ledger.

This module records claims and evidence without treating discovery, popularity,
or a signature alone as proof. Each node owns its own SQLite ledger. Assessment
is deterministic and deliberately avoids declaring claims objectively true.
No network access, remote execution, model invocation, or runtime activation.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

POLICY_VERSION = "IAOGPT_SOVEREIGN_EPISTEMIC_ENGINE_V1"
MAX_STATEMENT = 4_000
MAX_EVIDENCE = 64_000
MAX_SOURCE_ID = 200
MAX_BATCH = 128
RELATIONS = frozenset({"supports", "refutes", "context"})
KINDS = frozenset({"observation", "experiment", "document", "inference", "replica"})


class EpistemicInputRejected(ValueError):
    """Input failed the bounded epistemic ledger contract."""


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _text(value: Any, limit: int, code: str) -> str:
    if not isinstance(value, str):
        raise EpistemicInputRejected(code)
    value = value.strip()
    if not value or len(value) > limit or "\\x00" in value:
        raise EpistemicInputRejected(code)
    return value


class SovereignEpistemicEngine:
    """Append-only, bounded, per-node claim/evidence ledger.

    signature_valid must only be set by a caller that has actually verified
    the source signature against an independently obtained public key. This
    ledger stores that assertion; it does not perform cryptographic verification.
    independence_group is a caller-supplied provenance domain, not a reputation
    score. Multiple URLs or replicas from one origin count as one group.
    """

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with closing(self._connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("""CREATE TABLE IF NOT EXISTS claims (
                claim_id TEXT PRIMARY KEY,
                statement TEXT NOT NULL,
                created_at REAL NOT NULL,
                updated_at REAL NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS evidence (
                evidence_id TEXT PRIMARY KEY,
                claim_id TEXT NOT NULL REFERENCES claims(claim_id),
                relation TEXT NOT NULL,
                kind TEXT NOT NULL,
                source_id TEXT NOT NULL,
                independence_group TEXT NOT NULL,
                content_digest TEXT NOT NULL,
                observed_at REAL NOT NULL,
                signature_valid INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS evidence_claim ON evidence(claim_id, relation)")
            db.execute("""CREATE TABLE IF NOT EXISTS epistemic_events (
                event_id TEXT PRIMARY KEY,
                claim_id TEXT NOT NULL REFERENCES claims(claim_id),
                event_type TEXT NOT NULL,
                detail_json TEXT NOT NULL,
                created_at REAL NOT NULL
            )""")

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=20, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys=ON")
        return db

    @staticmethod
    def _claim_id(statement: str) -> str:
        return _digest({"statement": " ".join(statement.split()).casefold()})

    def observe(self, statement: str, evidence: dict[str, Any], *,
                now: float | None = None) -> dict[str, Any]:
        """Record one immutable evidence item; duplicate evidence is idempotent."""
        statement = _text(statement, MAX_STATEMENT, "CLAIM_STATEMENT_INVALID")
        if not isinstance(evidence, dict):
            raise EpistemicInputRejected("EVIDENCE_MUST_BE_OBJECT")
        relation = evidence.get("relation", "supports")
        kind = evidence.get("kind", "observation")
        if relation not in RELATIONS or kind not in KINDS:
            raise EpistemicInputRejected("EVIDENCE_CLASSIFICATION_INVALID")
        source_id = _text(evidence.get("source_id"), MAX_SOURCE_ID, "SOURCE_ID_INVALID")
        group = _text(evidence.get("independence_group"), MAX_SOURCE_ID,
                      "INDEPENDENCE_GROUP_INVALID")
        payload = evidence.get("payload", {})
        if not isinstance(payload, (dict, list, str, int, float, bool, type(None))):
            raise EpistemicInputRejected("EVIDENCE_PAYLOAD_INVALID")
        payload_bytes = _canonical(payload)
        if len(payload_bytes) > MAX_EVIDENCE:
            raise EpistemicInputRejected("EVIDENCE_SIZE_LIMIT_EXCEEDED")
        signature_valid = evidence.get("signature_valid", False)
        if not isinstance(signature_valid, bool):
            raise EpistemicInputRejected("SIGNATURE_STATUS_INVALID")
        observed_at = float(evidence.get("observed_at", now if now is not None else time.time()))
        if observed_at <= 0:
            raise EpistemicInputRejected("EVIDENCE_TIMESTAMP_INVALID")
        claim_id = self._claim_id(statement)
        content_digest = _digest(payload)
        material = {
            "claim_id": claim_id, "relation": relation, "kind": kind,
            "source_id": source_id, "independence_group": group,
            "content_digest": content_digest, "observed_at": observed_at,
            "signature_valid": signature_valid,
        }
        evidence_id = _digest(material)
        current = time.time() if now is None else float(now)
        with closing(self._connect()) as db, db:
            db.execute("""INSERT OR IGNORE INTO claims
                (claim_id, statement, created_at, updated_at) VALUES (?, ?, ?, ?)""",
                (claim_id, statement, current, current))
            inserted = db.execute("""INSERT OR IGNORE INTO evidence
                (evidence_id, claim_id, relation, kind, source_id,
                 independence_group, content_digest, observed_at,
                 signature_valid, payload_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (evidence_id, claim_id, relation, kind, source_id, group,
                 content_digest, observed_at, int(signature_valid),
                 payload_bytes.decode("utf-8"))).rowcount
            if inserted:
                db.execute("UPDATE claims SET updated_at=? WHERE claim_id=?",
                           (current, claim_id))
        return {"claim_id": claim_id, "evidence_id": evidence_id,
                "inserted": bool(inserted), "assessment": self.assess(claim_id)}

    def assess(self, claim_id: str) -> dict[str, Any]:
        """Assess corroboration, not truth; signatures are only one input."""
        if not isinstance(claim_id, str) or not re.fullmatch(r"[0-9a-f]{64}", claim_id):
            raise EpistemicInputRejected("CLAIM_ID_INVALID")
        with closing(self._connect()) as db:
            claim = db.execute("SELECT statement FROM claims WHERE claim_id=?",
                               (claim_id,)).fetchone()
            if claim is None:
                raise KeyError("EPISTEMIC_CLAIM_NOT_FOUND")
            rows = db.execute("""SELECT relation, independence_group, signature_valid
                FROM evidence WHERE claim_id=?""", (claim_id,)).fetchall()
        signed_support = {r["independence_group"] for r in rows
                          if r["relation"] == "supports" and r["signature_valid"]}
        signed_refute = {r["independence_group"] for r in rows
                         if r["relation"] == "refutes" and r["signature_valid"]}
        unsigned = sum(1 for r in rows if not r["signature_valid"])
        support_count, refute_count = len(signed_support), len(signed_refute)
        if support_count and refute_count:
            status = "CONTESTED"
        elif support_count >= 3:
            status = "MULTI_SOURCE_SUPPORTED"
        elif support_count >= 2:
            status = "CORROBORATED"
        elif support_count == 1:
            status = "SINGLE_SIGNED_SOURCE"
        elif rows:
            status = "UNVERIFIED_OBSERVATIONS"
        else:
            status = "UNKNOWN"
        denominator = support_count + refute_count
        agreement = (support_count / denominator) if denominator else None
        return {
            "policy": POLICY_VERSION, "claim_id": claim_id,
            "statement": claim["statement"], "status": status,
            "signed_support_groups": support_count,
            "signed_refutation_groups": refute_count,
            "unsigned_observations": unsigned,
            "agreement_ratio": round(agreement, 4) if agreement is not None else None,
            "agreement_ratio_is_probability": False,
            "independent_groups": sorted(signed_support | signed_refute),
            "evidence_count": len(rows),
            "truth_claim": "NOT_ESTABLISHED_BY_CORROBORATION_ALONE",
        }

    def record_correction(self, claim_id: str, *, reason: str,
                          replacement_statement: str | None = None,
                          now: float | None = None) -> dict[str, Any]:
        """Append a correction event; never erase the previous claim/evidence."""
        reason = _text(reason, 2_000, "CORRECTION_REASON_INVALID")
        with closing(self._connect()) as db, db:
            if db.execute("SELECT 1 FROM claims WHERE claim_id=?", (claim_id,)).fetchone() is None:
                raise KeyError("EPISTEMIC_CLAIM_NOT_FOUND")
            replacement = None
            if replacement_statement is not None:
                replacement = _text(replacement_statement, MAX_STATEMENT,
                                     "REPLACEMENT_STATEMENT_INVALID")
            detail = {"reason": reason, "replacement_statement": replacement}
            created = time.time() if now is None else float(now)
            event_id = _digest({"claim_id": claim_id, "type": "correction",
                                "detail": detail, "created_at": created})
            db.execute("""INSERT OR IGNORE INTO epistemic_events
                (event_id, claim_id, event_type, detail_json, created_at)
                VALUES (?, ?, 'correction', ?, ?)""",
                (event_id, claim_id, _canonical(detail).decode("utf-8"), created))
        return {"event_id": event_id, "claim_id": claim_id,
                "status": "CORRECTION_APPENDED_NOT_ERASED"}

    def identify_unknowns(self, statements: list[str]) -> list[dict[str, str]]:
        """Return candidate knowledge gaps without inventing evidence."""
        if not isinstance(statements, list) or len(statements) > MAX_BATCH:
            raise EpistemicInputRejected("UNKNOWN_SCAN_BATCH_INVALID")
        gaps = []
        with closing(self._connect()) as db:
            for raw in statements:
                statement = _text(raw, MAX_STATEMENT, "CLAIM_STATEMENT_INVALID")
                claim_id = self._claim_id(statement)
                exists = db.execute("SELECT 1 FROM claims WHERE claim_id=?",
                                    (claim_id,)).fetchone()
                if exists is None:
                    gaps.append({"claim_id": claim_id, "statement": statement,
                                 "status": "UNKNOWN"})
                else:
                    assessment = self.assess(claim_id)
                    if assessment["status"] in {"UNKNOWN", "UNVERIFIED_OBSERVATIONS",
                                                "SINGLE_SIGNED_SOURCE", "CONTESTED"}:
                        gaps.append({"claim_id": claim_id, "statement": statement,
                                     "status": assessment["status"]})
        return gaps

    def status(self) -> dict[str, int | str]:
        with closing(self._connect()) as db:
            claims = db.execute("SELECT COUNT(*) FROM claims").fetchone()[0]
            evidence = db.execute("SELECT COUNT(*) FROM evidence").fetchone()[0]
            corrections = db.execute("SELECT COUNT(*) FROM epistemic_events").fetchone()[0]
        return {"policy": POLICY_VERSION, "claims": int(claims),
                "evidence": int(evidence), "corrections": int(corrections),
                "storage": "NODE_LOCAL_SQLITE", "network_authority": "NONE"}
