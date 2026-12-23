"""Durable per-replica anti-rollback ledger for federated fencing decisions.

This is a local replica primitive, NOT a distributed consensus protocol. A
quorum transport/consensus driver must replicate and certify the same ordered
decision before a worker may execute or commit it.
"""
from __future__ import annotations

import base64
import hashlib
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from omega.federated_execution import ContractError, canonical_json


class FencingLedgerError(ContractError):
    """A durable fencing decision is invalid, stale, or conflicting."""


class SQLiteFencingLedger:
    """Crash-durable monotonic decision register for one independently operated replica.

    The SQLite transaction is atomic and FULL-synchronous on this replica.
    It does not make multiple instances a consensus group: callers must obtain
    a real quorum certificate from a separately implemented consensus driver.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.is_symlink():
            raise RuntimeError("FENCING_LEDGER_SYMLINK_REFUSED")
        with closing(self._connect()) as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS fencing_current (
                    task_id TEXT PRIMARY KEY,
                    epoch INTEGER NOT NULL,
                    fencing_token INTEGER NOT NULL,
                    revocation_epoch INTEGER NOT NULL,
                    decision_digest TEXT NOT NULL,
                    signed_decision TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS fencing_decisions (
                    decision_id TEXT PRIMARY KEY,
                    task_id TEXT NOT NULL,
                    decision_digest TEXT NOT NULL,
                    epoch INTEGER NOT NULL,
                    fencing_token INTEGER NOT NULL,
                    accepted_at INTEGER NOT NULL DEFAULT (unixepoch())
                );
                """
            )

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=20, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    @staticmethod
    def _verify_decision(envelope: Any, trusted_public_keys: set[str]) -> dict[str, Any]:
        if not isinstance(envelope, dict) or set(envelope) != {"body", "publicKey", "signature"}:
            raise FencingLedgerError("FENCING_DECISION_ENVELOPE_INVALID")
        body, public_key = envelope["body"], envelope["publicKey"]
        if not isinstance(body, dict) or public_key not in trusted_public_keys:
            raise FencingLedgerError("FENCING_DECISION_SIGNER_UNTRUSTED")
        try:
            key = base64.b64decode(public_key, validate=True)
            signature = base64.b64decode(envelope["signature"], validate=True)
            if len(key) != 32:
                raise ValueError("invalid key length")
            Ed25519PublicKey.from_public_bytes(key).verify(signature, canonical_json(body))
        except (ValueError, TypeError, InvalidSignature) as exc:
            raise FencingLedgerError("FENCING_DECISION_SIGNATURE_INVALID") from exc
        required = ("decisionId", "taskId", "epoch", "fencingToken", "revocationEpoch")
        if body.get("kind") != "fencing-decision" or any(k not in body for k in required):
            raise FencingLedgerError("FENCING_DECISION_FIELDS_INVALID")
        for field in ("epoch", "fencingToken", "revocationEpoch"):
            value = body[field]
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise FencingLedgerError("FENCING_DECISION_FIELDS_INVALID")
        if not isinstance(body["decisionId"], str) or not body["decisionId"]:
            raise FencingLedgerError("FENCING_DECISION_FIELDS_INVALID")
        if not isinstance(body["taskId"], str) or not body["taskId"]:
            raise FencingLedgerError("FENCING_DECISION_FIELDS_INVALID")
        return body

    def accept(
        self, envelope: dict[str, Any], *, trusted_public_keys: set[str]
    ) -> dict[str, Any]:
        """Persist a signed decision once; exact replay is idempotent, mutation is denied."""
        body = self._verify_decision(envelope, trusted_public_keys)
        serialized = canonical_json(envelope).decode("utf-8")
        digest = hashlib.sha256(canonical_json(body)).hexdigest()
        task_id = body["taskId"]
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            seen = db.execute(
                "SELECT decision_digest FROM fencing_decisions WHERE decision_id=?",
                (body["decisionId"],),
            ).fetchone()
            if seen is not None:
                if seen["decision_digest"] != digest:
                    db.rollback()
                    raise FencingLedgerError("FENCING_DECISION_ID_CONFLICT")
                db.commit()
                return {"accepted": True, "duplicate": True, "digest": digest}

            current = db.execute(
                "SELECT epoch,fencing_token,revocation_epoch FROM fencing_current WHERE task_id=?",
                (task_id,),
            ).fetchone()
            candidate = (body["epoch"], body["fencingToken"])
            if current is not None:
                previous = (current["epoch"], current["fencing_token"])
                if candidate <= previous:
                    db.rollback()
                    raise FencingLedgerError("STALE_FENCING_DECISION")
                if body["revocationEpoch"] < current["revocation_epoch"]:
                    db.rollback()
                    raise FencingLedgerError("STALE_REVOCATION_EPOCH")

            db.execute(
                """
                INSERT INTO fencing_decisions(decision_id,task_id,decision_digest,epoch,fencing_token)
                VALUES(?,?,?,?,?)
                """,
                (body["decisionId"], task_id, digest, body["epoch"], body["fencingToken"]),
            )
            db.execute(
                """
                INSERT INTO fencing_current(task_id,epoch,fencing_token,revocation_epoch,decision_digest,signed_decision)
                VALUES(?,?,?,?,?,?)
                ON CONFLICT(task_id) DO UPDATE SET
                    epoch=excluded.epoch,
                    fencing_token=excluded.fencing_token,
                    revocation_epoch=excluded.revocation_epoch,
                    decision_digest=excluded.decision_digest,
                    signed_decision=excluded.signed_decision
                """,
                (task_id, body["epoch"], body["fencingToken"], body["revocationEpoch"], digest, serialized),
            )
            db.commit()
        return {"accepted": True, "duplicate": False, "digest": digest}

    def current(self, task_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT signed_decision,decision_digest FROM fencing_current WHERE task_id=?",
                (task_id,),
            ).fetchone()
        if row is None:
            return None
        import json
        return {"envelope": json.loads(row["signed_decision"]), "digest": row["decision_digest"]}
