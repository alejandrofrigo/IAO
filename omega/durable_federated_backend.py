"""Durable quorum fencing primitives for independently persisted replicas.

This module implements crash-fault quorum voting, not Byzantine consensus or
leader election. Every replica owns a separate SQLite database and Ed25519 key.
A deployment must expose these methods over an authenticated peer transport;
sharing one process or one database is not evidence of independent replicas.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any, Iterable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DOMAIN = b"IAOGPT_DURABLE_FENCING_V1\x00"


class DurableFencingError(ValueError):
    """A fail-closed fencing or quorum validation error."""


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _public(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()


def _digest(value: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical(value)).hexdigest()


def _verify(signed: dict[str, Any], body: dict[str, Any], expected_public: str) -> bool:
    try:
        if signed.get("publicKey") != expected_public:
            return False
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(expected_public)).verify(
            bytes.fromhex(signed["signature"]), DOMAIN + _canonical(body)
        )
        return True
    except (ValueError, TypeError, KeyError, InvalidSignature):
        return False


class SQLiteFencingReplica:
    """One durable acceptor. Instantiate with a unique DB and peer signing key."""

    def __init__(self, *, peer_id: str, path: str | Path,
                 private_key: Ed25519PrivateKey, epoch: int,
                 revocation_epoch: int, membership: dict[str, str]) -> None:
        if not peer_id or peer_id not in membership or membership[peer_id] != _public(private_key):
            raise DurableFencingError("REPLICA_IDENTITY_NOT_IN_MEMBERSHIP")
        if (isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1
                or isinstance(revocation_epoch, bool)
                or not isinstance(revocation_epoch, int) or revocation_epoch < 0):
            raise DurableFencingError("REPLICA_EPOCH_INVALID")
        self.peer_id, self.path, self.private_key = peer_id, Path(path), private_key
        self.epoch, self.revocation_epoch = epoch, revocation_epoch
        self.membership = dict(membership)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS fencing_state (
                task_id TEXT PRIMARY KEY, epoch INTEGER NOT NULL,
                fencing_token INTEGER NOT NULL, proposal_digest TEXT NOT NULL,
                proposal_json TEXT NOT NULL, vote_json TEXT NOT NULL,
                committed INTEGER NOT NULL DEFAULT 0
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS fencing_commits (
                task_id TEXT NOT NULL, epoch INTEGER NOT NULL,
                fencing_token INTEGER NOT NULL, proposal_digest TEXT NOT NULL,
                certificate_json TEXT NOT NULL,
                PRIMARY KEY(task_id, epoch, fencing_token)
            )""")

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=20, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA foreign_keys=ON")
        return db

    def accept(self, proposal: dict[str, Any]) -> dict[str, Any]:
        required = {"kind", "epoch", "revocationEpoch", "taskId",
                    "holderPeerId", "fencingToken", "leaseDigest"}
        if not isinstance(proposal, dict) or set(proposal) != required:
            raise DurableFencingError("FENCING_PROPOSAL_INVALID")
        epoch, rev, token = proposal["epoch"], proposal["revocationEpoch"], proposal["fencingToken"]
        if (proposal["kind"] != "fencing-proposal"
                or isinstance(epoch, bool) or not isinstance(epoch, int)
                or isinstance(rev, bool) or not isinstance(rev, int)
                or epoch != self.epoch or rev != self.revocation_epoch
                or not isinstance(proposal["taskId"], str)
                or not proposal["taskId"] or not isinstance(proposal["holderPeerId"], str)
                or not proposal["holderPeerId"] or isinstance(token, bool)
                or not isinstance(token, int) or token < 1
                or not isinstance(proposal["leaseDigest"], str)
                or len(proposal["leaseDigest"]) != 64):
            raise DurableFencingError("FENCING_PROPOSAL_BINDING_INVALID")
        digest = _digest(proposal)
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM fencing_state WHERE task_id=?",
                             (proposal["taskId"],)).fetchone()
            if row is not None:
                old_token = int(row["fencing_token"])
                if token < old_token:
                    db.rollback()
                    raise DurableFencingError("STALE_FENCING_TOKEN")
                if token == old_token:
                    if row["proposal_digest"] != digest:
                        db.rollback()
                        raise DurableFencingError("FENCING_TOKEN_EQUIVOCATION")
                    vote = json.loads(row["vote_json"])
                    db.commit()
                    return vote
            vote_body = {"kind": "fencing-vote", "peerId": self.peer_id,
                         "proposalDigest": digest, "epoch": epoch,
                         "taskId": proposal["taskId"], "fencingToken": token}
            vote = {"body": vote_body, "peerId": self.peer_id,
                    "publicKey": _public(self.private_key),
                    "signature": self.private_key.sign(DOMAIN + _canonical(vote_body)).hex()}
            db.execute("""INSERT INTO fencing_state
                (task_id,epoch,fencing_token,proposal_digest,proposal_json,vote_json,committed)
                VALUES(?,?,?,?,?,?,0)
                ON CONFLICT(task_id) DO UPDATE SET epoch=excluded.epoch,
                fencing_token=excluded.fencing_token,proposal_digest=excluded.proposal_digest,
                proposal_json=excluded.proposal_json,vote_json=excluded.vote_json,committed=0""",
                (proposal["taskId"], epoch, token, digest,
                 _canonical(proposal).decode(), json.dumps(vote, sort_keys=True)))
            db.commit()
        return vote

    def commit(self, proposal: dict[str, Any], certificate: dict[str, Any],
               threshold: int) -> bool:
        digest = _digest(proposal)
        votes = certificate.get("votes", []) if isinstance(certificate, dict) else []
        valid: set[str] = set()
        for vote in votes:
            peer = vote.get("peerId") if isinstance(vote, dict) else None
            expected = self.membership.get(peer)
            body = vote.get("body") if isinstance(vote, dict) else None
            if (expected and isinstance(body, dict) and body.get("proposalDigest") == digest
                    and body.get("taskId") == proposal["taskId"]
                    and body.get("fencingToken") == proposal["fencingToken"]
                    and body.get("epoch") == proposal["epoch"]
                    and _verify(vote, body, expected)):
                valid.add(peer)
        if (isinstance(threshold, bool) or not isinstance(threshold, int)
                or threshold < 1 or threshold > len(self.membership)):
            raise DurableFencingError("FENCING_COMMIT_THRESHOLD_INVALID")
        if not isinstance(certificate, dict) or certificate.get("proposal") != proposal:
            raise DurableFencingError("FENCING_CERTIFICATE_PROPOSAL_MISMATCH")
        if len(valid) < threshold:
            raise DurableFencingError("FENCING_COMMIT_QUORUM_INVALID")
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT proposal_digest,fencing_token FROM fencing_state WHERE task_id=?",
                             (proposal["taskId"],)).fetchone()
            if row is None or row["proposal_digest"] != digest or row["fencing_token"] != proposal["fencingToken"]:
                db.rollback()
                raise DurableFencingError("FENCING_COMMIT_NOT_ACCEPTED_LOCALLY")
            existing = db.execute("""SELECT proposal_digest FROM fencing_commits
                WHERE task_id=? AND epoch=? AND fencing_token=?""",
                (proposal["taskId"], proposal["epoch"], proposal["fencingToken"])).fetchone()
            if existing and existing["proposal_digest"] != digest:
                db.rollback()
                raise DurableFencingError("FENCING_COMMIT_CONFLICT")
            db.execute("""INSERT OR IGNORE INTO fencing_commits
                VALUES(?,?,?,?,?)""", (proposal["taskId"], proposal["epoch"],
                proposal["fencingToken"], digest, json.dumps(certificate, sort_keys=True)))
            db.execute("UPDATE fencing_state SET committed=1 WHERE task_id=? AND proposal_digest=?",
                       (proposal["taskId"], digest))
            db.commit()
        return True

    def current(self, task_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as db:
            row = db.execute("SELECT epoch,fencing_token,proposal_digest,committed FROM fencing_state WHERE task_id=?",
                             (task_id,)).fetchone()
        return dict(row) if row else None


class DurableQuorumFencing:
    """Synchronous crash-fault quorum coordinator over independently durable peers.

    This is a quorum replication primitive, not a complete consensus algorithm:
    membership/epoch changes and coordinator election must be supplied by a
    separately specified protocol. Never treat a single local replica as quorum.
    """

    def __init__(self, replicas: Iterable[SQLiteFencingReplica], *,
                 fault_tolerance: int, epoch: int, revocation_epoch: int) -> None:
        self.replicas = tuple(replicas)
        self.fault_tolerance = fault_tolerance
        self.epoch, self.revocation_epoch = epoch, revocation_epoch
        if fault_tolerance < 0 or len(self.replicas) < 3 * fault_tolerance + 1:
            raise DurableFencingError("INSUFFICIENT_REPLICA_MEMBERSHIP")
        if len({r.peer_id for r in self.replicas}) != len(self.replicas):
            raise DurableFencingError("DUPLICATE_REPLICA_IDENTITY")
        memberships = {tuple(sorted(r.membership.items())) for r in self.replicas}
        if len(memberships) != 1 or any(r.epoch != epoch or r.revocation_epoch != revocation_epoch
                                        for r in self.replicas):
            raise DurableFencingError("REPLICA_MEMBERSHIP_EPOCH_MISMATCH")
        self.membership = dict(self.replicas[0].membership)
        if len(self.membership) < 3 * fault_tolerance + 1:
            raise DurableFencingError("INSUFFICIENT_CONFIGURED_MEMBERSHIP")
        self.threshold = 2 * fault_tolerance + 1

    def certify(self, *, task_id: str, holder_peer_id: str, fencing_token: int,
                lease_digest: str) -> dict[str, Any]:
        proposal = {"kind": "fencing-proposal", "epoch": self.epoch,
                    "revocationEpoch": self.revocation_epoch, "taskId": task_id,
                    "holderPeerId": holder_peer_id, "fencingToken": fencing_token,
                    "leaseDigest": lease_digest}
        votes = []
        for replica in self.replicas:
            try:
                votes.append(replica.accept(proposal))
            except DurableFencingError:
                continue
        if len({v["peerId"] for v in votes}) < self.threshold:
            raise DurableFencingError("FENCING_ACCEPT_QUORUM_NOT_REACHED")
        certificate = {"proposal": proposal, "votes": votes}
        committed = 0
        for replica in self.replicas:
            try:
                if replica.commit(proposal, certificate, self.threshold):
                    committed += 1
            except DurableFencingError:
                continue
        if committed < self.threshold:
            raise DurableFencingError("FENCING_COMMIT_QUORUM_NOT_REACHED")
        return certificate

    def is_current(self, *, task_id: str, holder_peer_id: str,
                   fencing_token: int, lease_digest: str) -> bool:
        proposal_digest = _digest({"kind": "fencing-proposal", "epoch": self.epoch,
            "revocationEpoch": self.revocation_epoch, "taskId": task_id,
            "holderPeerId": holder_peer_id, "fencingToken": fencing_token,
            "leaseDigest": lease_digest})
        current = 0
        for replica in self.replicas:
            state = replica.current(task_id)
            if (state and state["committed"] and state["epoch"] == self.epoch
                    and state["fencing_token"] == fencing_token
                    and state["proposal_digest"] == proposal_digest):
                current += 1
        return current >= self.threshold
