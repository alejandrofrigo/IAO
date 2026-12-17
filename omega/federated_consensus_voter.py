"""Crash-durable per-voter locks for epoch/round-scoped consensus proposals.

This is a strict safety primitive, not a complete BFT protocol: proposal
selection, view changes, quorum communication, membership transitions and
commit certification remain the responsibility of a consensus driver.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from omega.federated_execution import ContractError, canonical_json, public_key_b64


class DurableVoteLockError(ContractError):
    """A proposal conflicts with a durable vote lock or violates monotonic state."""


def _digest(value: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


class SQLiteConsensusVoter:
    """Persist a task lock and signed votes before returning them.

    A task remains locked to one (holder, fencing token, revocation epoch)
    across rounds and membership epochs. Unlock/view-change proofs are
    deliberately not guessed: conflicting proposals fail closed until a
    complete consensus driver supplies a separately verified transition.
    """

    def __init__(self, path: str | Path, *, peer_id: str, private_key: Ed25519PrivateKey):
        if not isinstance(peer_id, str) or not peer_id:
            raise ValueError("CONSENSUS_VOTER_PEER_ID_INVALID")
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.is_symlink():
            raise RuntimeError("CONSENSUS_VOTER_DB_SYMLINK_REFUSED")
        self.peer_id = peer_id
        self.private_key = private_key
        self.public_key = public_key_b64(private_key)
        with closing(self._connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS voter_state (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    highest_epoch INTEGER NOT NULL,
                    revocation_epoch INTEGER NOT NULL
                );
                INSERT OR IGNORE INTO voter_state VALUES (1, 1, 0);
                CREATE TABLE IF NOT EXISTS task_locks (
                    task_id TEXT PRIMARY KEY,
                    proposal_digest TEXT NOT NULL,
                    holder_peer_id TEXT NOT NULL,
                    fencing_token INTEGER NOT NULL,
                    revocation_epoch INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS signed_votes (
                    epoch INTEGER NOT NULL,
                    round INTEGER NOT NULL,
                    task_id TEXT NOT NULL,
                    signed_vote TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    PRIMARY KEY(epoch, round, task_id)
                );
                CREATE TABLE IF NOT EXISTS phase_votes (
                    epoch INTEGER NOT NULL,
                    height INTEGER NOT NULL,
                    view INTEGER NOT NULL,
                    phase TEXT NOT NULL CHECK(phase IN ('PREVOTE','PRECOMMIT')),
                    task_id TEXT NOT NULL,
                    proposal_digest TEXT NOT NULL,
                    signed_vote TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    PRIMARY KEY(epoch,height,view,phase,task_id)
                );
                CREATE TABLE IF NOT EXISTS phase_task_locks (
                    task_id TEXT NOT NULL,
                    height INTEGER NOT NULL,
                    locked_view INTEGER NOT NULL,
                    proposal_digest TEXT NOT NULL,
                    PRIMARY KEY(task_id,height)
                );
            """)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        # Multiple independent processes may open a brand-new voter DB at
        # the same time. journal_mode changes take a schema lock, so retry
        # SQLITE_BUSY here instead of failing the first process during startup.
        for attempt in range(40):
            try:
                db.execute("PRAGMA journal_mode=WAL")
                break
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc).lower() or attempt == 39:
                    db.close()
                    raise
                time.sleep(0.025 * (attempt + 1))
        db.execute("PRAGMA busy_timeout=30000")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def cast_vote(
        self, *, epoch: int, round_number: int, task_id: str,
        holder_peer_id: str, fencing_token: int, revocation_epoch: int,
    ) -> dict[str, Any]:
        counters = (epoch, round_number, fencing_token, revocation_epoch)
        if any(isinstance(v, bool) or not isinstance(v, int) or v < 1 for v in counters):
            raise DurableVoteLockError("CONSENSUS_VOTE_COUNTER_INVALID")
        if not task_id or not holder_peer_id:
            raise DurableVoteLockError("CONSENSUS_VOTE_SUBJECT_INVALID")
        lock_value = {
            "taskId": task_id,
            "holderPeerId": holder_peer_id,
            "fencingToken": fencing_token,
            "revocationEpoch": revocation_epoch,
        }
        lock_digest = _digest(lock_value)
        vote_body = {
            "protocol": "iaogpt-federated-consensus-v1",
            "kind": "fencing-vote",
            **lock_value,
            "epoch": epoch,
            "round": round_number,
            "membershipPeerId": self.peer_id,
        }
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            state = db.execute(
                "SELECT highest_epoch,revocation_epoch FROM voter_state WHERE singleton=1"
            ).fetchone()
            if epoch < state["highest_epoch"]:
                db.rollback()
                raise DurableVoteLockError("CONSENSUS_EPOCH_ROLLBACK")
            if revocation_epoch < state["revocation_epoch"]:
                db.rollback()
                raise DurableVoteLockError("CONSENSUS_REVOCATION_ROLLBACK")
            locked = db.execute(
                "SELECT proposal_digest FROM task_locks WHERE task_id=?", (task_id,)
            ).fetchone()
            if locked is not None and locked["proposal_digest"] != lock_digest:
                db.rollback()
                raise DurableVoteLockError("CONSENSUS_DOUBLE_VOTE_REFUSED")
            previous_vote = db.execute(
                "SELECT signed_vote FROM signed_votes WHERE epoch=? AND round=? AND task_id=?",
                (epoch, round_number, task_id),
            ).fetchone()
            if previous_vote is not None:
                db.commit()
                return json.loads(previous_vote["signed_vote"])
            if locked is None:
                db.execute(
                    "INSERT INTO task_locks VALUES (?,?,?,?,?)",
                    (task_id, lock_digest, holder_peer_id, fencing_token, revocation_epoch),
                )
            db.execute(
                "UPDATE voter_state SET highest_epoch=?,revocation_epoch=? WHERE singleton=1",
                (max(epoch, state["highest_epoch"]), max(revocation_epoch, state["revocation_epoch"])),
            )
            envelope = {
                "body": vote_body,
                "publicKey": self.public_key,
            }
            envelope["signature"] = base64.b64encode(
                self.private_key.sign(canonical_json(vote_body))
            ).decode("ascii")
            db.execute(
                "INSERT INTO signed_votes VALUES (?,?,?,?,?)",
                (epoch, round_number, task_id,
                 json.dumps(envelope, sort_keys=True, separators=(",", ":")),
                 int(time.time() * 1000)),
            )
            db.commit()
            return envelope

    def verify_own_vote(self, envelope: dict[str, Any]) -> bool:
        if not isinstance(envelope, dict) or envelope.get("publicKey") != self.public_key:
            raise DurableVoteLockError("CONSENSUS_VOTE_IDENTITY_MISMATCH")
        body = envelope.get("body")
        try:
            Ed25519PublicKey.from_public_bytes(base64.b64decode(self.public_key, validate=True)).verify(
                base64.b64decode(envelope["signature"], validate=True), canonical_json(body)
            )
        except (KeyError, TypeError, ValueError, InvalidSignature) as exc:
            raise DurableVoteLockError("CONSENSUS_VOTE_SIGNATURE_INVALID") from exc
        return True

    def state(self) -> dict[str, int]:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT highest_epoch,revocation_epoch FROM voter_state WHERE singleton=1"
            ).fetchone()
        return {"highest_epoch": row["highest_epoch"], "revocation_epoch": row["revocation_epoch"]}


    def cast_phase_vote(
        self, *, epoch: int, height: int, view: int, phase: str,
        task_id: str, proposal_digest: str, membership_peer_id: str,
    ) -> dict[str, Any]:
        """Durably sign one phase vote; retries are idempotent and equivocation fails closed.

        This method deliberately does not unlock an existing task/height lock.
        A verified view-change/lock certificate transition is required before
        a different digest can be accepted by a future consensus driver.
        """
        counters = (epoch, height, view)
        if any(isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in counters):
            raise DurableVoteLockError("CONSENSUS_PHASE_COUNTER_INVALID")
        if epoch < 1 or height < 1 or phase not in {"PREVOTE", "PRECOMMIT"}:
            raise DurableVoteLockError("CONSENSUS_PHASE_FIELDS_INVALID")
        if not task_id or membership_peer_id != self.peer_id:
            raise DurableVoteLockError("CONSENSUS_PHASE_SUBJECT_INVALID")
        if not isinstance(proposal_digest, str) or len(proposal_digest) != 64:
            raise DurableVoteLockError("CONSENSUS_PHASE_DIGEST_INVALID")
        try:
            int(proposal_digest, 16)
        except ValueError as exc:
            raise DurableVoteLockError("CONSENSUS_PHASE_DIGEST_INVALID") from exc
        body = {
            "kind": "consensus-vote", "epoch": epoch, "peerId": self.peer_id,
            "height": height, "view": view, "phase": phase,
            "proposalDigest": proposal_digest,
        }
        envelope = {
            "body": body, "publicKey": self.public_key,
            "signature": base64.b64encode(self.private_key.sign(canonical_json(body))).decode("ascii"),
        }
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            state = db.execute(
                "SELECT highest_epoch,revocation_epoch FROM voter_state WHERE singleton=1"
            ).fetchone()
            if epoch < state["highest_epoch"]:
                db.rollback()
                raise DurableVoteLockError("CONSENSUS_EPOCH_ROLLBACK")
            lock = db.execute(
                "SELECT locked_view,proposal_digest FROM phase_task_locks WHERE task_id=? AND height=?",
                (task_id, height),
            ).fetchone()
            if lock is not None and lock["proposal_digest"] != proposal_digest:
                db.rollback()
                raise DurableVoteLockError("CONSENSUS_PHASE_LOCK_CONFLICT")
            prior = db.execute(
                """SELECT signed_vote FROM phase_votes
                   WHERE epoch=? AND height=? AND view=? AND phase=? AND task_id=?""",
                (epoch, height, view, phase, task_id),
            ).fetchone()
            if prior is not None:
                saved = json.loads(prior["signed_vote"])
                if saved["body"]["proposalDigest"] != proposal_digest:
                    db.rollback()
                    raise DurableVoteLockError("CONSENSUS_PHASE_DOUBLE_VOTE_REFUSED")
                db.commit()
                return saved
            if lock is None:
                db.execute(
                    "INSERT INTO phase_task_locks VALUES (?,?,?,?)",
                    (task_id, height, view, proposal_digest),
                )
            elif view < lock["locked_view"]:
                db.rollback()
                raise DurableVoteLockError("CONSENSUS_PHASE_VIEW_ROLLBACK")
            db.execute(
                "INSERT INTO phase_votes VALUES (?,?,?,?,?,?,?,?)",
                (epoch, height, view, phase, task_id, proposal_digest,
                 json.dumps(envelope, sort_keys=True, separators=(",", ":")),
                 int(time.time() * 1000)),
            )
            db.execute(
                "UPDATE voter_state SET highest_epoch=? WHERE singleton=1",
                (max(epoch, state["highest_epoch"]),),
            )
            db.commit()
            return envelope


    def apply_view_change_certificate(
        self, *, membership: Any, height: int, target_view: int,
        certificate: list[dict[str, Any]], task_id: str,
    ) -> dict[str, Any]:
        """Apply a quorum-certified view change before changing a durable task lock.

        The certificate is verified against the supplied epoch-pinned validator
        set. The transition and resulting lock are committed atomically. A
        certificate with no surviving lock clears the prior lock; otherwise
        the highest certified lock is carried into the target view.
        """
        from omega.federated_consensus import verify_view_change_certificate

        if not task_id or isinstance(height, bool) or not isinstance(height, int) or height < 1:
            raise DurableVoteLockError("CONSENSUS_VIEW_CHANGE_SUBJECT_INVALID")
        if membership.epoch < 1:
            raise DurableVoteLockError("CONSENSUS_VIEW_CHANGE_MEMBERSHIP_INVALID")
        proof = verify_view_change_certificate(
            certificate, membership=membership, height=height,
            target_view=target_view,
        )
        transition_digest = hashlib.sha256(canonical_json({
            "taskId": task_id, "height": height, "targetView": target_view,
            "safeProposalDigest": proof["safeProposalDigest"],
            "highestLockedView": proof["highestLockedView"],
            "voters": sorted(proof["voters"]),
        })).hexdigest()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            state = db.execute(
                "SELECT highest_epoch FROM voter_state WHERE singleton=1"
            ).fetchone()
            if membership.epoch < state["highest_epoch"]:
                db.rollback()
                raise DurableVoteLockError("CONSENSUS_EPOCH_ROLLBACK")
            db.execute("""
                CREATE TABLE IF NOT EXISTS certified_view_changes (
                    task_id TEXT NOT NULL,
                    height INTEGER NOT NULL,
                    target_view INTEGER NOT NULL,
                    epoch INTEGER NOT NULL,
                    transition_digest TEXT NOT NULL,
                    certificate_json TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    PRIMARY KEY(task_id,height,target_view)
                )
            """)
            existing = db.execute(
                "SELECT transition_digest FROM certified_view_changes "
                "WHERE task_id=? AND height=? AND target_view=?",
                (task_id, height, target_view),
            ).fetchone()
            if existing is not None:
                if existing["transition_digest"] != transition_digest:
                    db.rollback()
                    raise DurableVoteLockError("CONSENSUS_VIEW_CHANGE_CONFLICT")
                db.commit()
                return proof
            latest_transition = db.execute(
                "SELECT MAX(target_view) AS latest_view FROM certified_view_changes "
                "WHERE task_id=? AND height=?",
                (task_id, height),
            ).fetchone()
            if (
                latest_transition["latest_view"] is not None
                and target_view <= latest_transition["latest_view"]
            ):
                db.rollback()
                raise DurableVoteLockError("CONSENSUS_VIEW_CHANGE_NOT_MONOTONIC")
            latest_transition = db.execute(
                "SELECT MAX(target_view) AS latest_view FROM certified_view_changes "
                "WHERE task_id=? AND height=?", (task_id, height),
            ).fetchone()
            if (latest_transition["latest_view"] is not None
                    and target_view < latest_transition["latest_view"]):
                db.rollback()
                raise DurableVoteLockError("CONSENSUS_VIEW_CHANGE_NOT_MONOTONIC")
            lock = db.execute(
                "SELECT locked_view,proposal_digest FROM phase_task_locks "
                "WHERE task_id=? AND height=?", (task_id, height),
            ).fetchone()
            if lock is not None and target_view <= lock["locked_view"]:
                db.rollback()
                raise DurableVoteLockError("CONSENSUS_VIEW_CHANGE_NOT_MONOTONIC")
            if proof["safeProposalDigest"] is None:
                db.execute(
                    "DELETE FROM phase_task_locks WHERE task_id=? AND height=?",
                    (task_id, height),
                )
            else:
                db.execute("""
                    INSERT INTO phase_task_locks(task_id,height,locked_view,proposal_digest)
                    VALUES(?,?,?,?)
                    ON CONFLICT(task_id,height) DO UPDATE SET
                        locked_view=excluded.locked_view,
                        proposal_digest=excluded.proposal_digest
                """, (task_id, height, target_view, proof["safeProposalDigest"]))
            db.execute(
                "INSERT INTO certified_view_changes VALUES (?,?,?,?,?,?,?)",
                (task_id, height, target_view, membership.epoch,
                 transition_digest,
                 json.dumps(certificate, sort_keys=True, separators=(",", ":")),
                 int(time.time() * 1000)),
            )
            db.execute(
                "UPDATE voter_state SET highest_epoch=? WHERE singleton=1",
                (max(membership.epoch, state["highest_epoch"]),),
            )
            db.commit()
        return proof
