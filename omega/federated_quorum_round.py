"""Durable Ed25519 quorum rounds for federation transition certificates.

This module is a per-validator vote journal and certificate assembler. It
provides durable anti-equivocation for a fixed membership epoch and produces
the certificate shape consumed by SQLiteFederationTransitionLedger. It is not
a complete PBFT/view-change protocol and does not claim leader election or
network liveness; peers exchange votes over the authenticated gossip transport.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from omega.federated_execution import canonical_json
from omega.federated_transitions import TransitionError, _decode_key


class QuorumRoundError(TransitionError):
    """A proposal or vote violates the durable quorum-round rules."""


class SQLiteFederationQuorumRound:
    """Persist one validator's votes and assemble 2f+1 transition certificates.

    Each instance belongs to exactly one validator identity and one membership
    epoch. A validator can sign at most one body for a given (epoch, sequence).
    Received votes are checked against the configured membership and persisted
    before they count toward a certificate.
    """

    def __init__(
        self,
        path: str | Path,
        *,
        local_peer_id: str,
        private_key: Ed25519PrivateKey,
        members: dict[str, str],
        epoch: int,
        fault_tolerance: int,
    ):
        if (
            not isinstance(local_peer_id, str) or not local_peer_id
            or not isinstance(members, dict)
            or local_peer_id not in members
            or isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1
            or isinstance(fault_tolerance, bool)
            or not isinstance(fault_tolerance, int) or fault_tolerance < 0
            or len(members) < 3 * fault_tolerance + 1
        ):
            raise QuorumRoundError("QUORUM_ROUND_CONFIGURATION_INVALID")
        for public in members.values():
            _decode_key(public)
        local_public = base64.b64encode(
            private_key.public_key().public_bytes(\n                serialization.Encoding.Raw, serialization.PublicFormat.Raw,\n            )
        ).decode("ascii")
        if members[local_peer_id] != local_public:
            raise QuorumRoundError("QUORUM_ROUND_LOCAL_IDENTITY_MISMATCH")

        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.is_symlink():
            raise QuorumRoundError("QUORUM_ROUND_DB_SYMLINK_REFUSED")
        self.local_peer_id = local_peer_id
        self.private_key = private_key
        self.members = dict(members)
        self.epoch = epoch
        self.fault_tolerance = fault_tolerance
        self.threshold = 2 * fault_tolerance + 1

        with closing(self._connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS quorum_round_votes (
                    epoch INTEGER NOT NULL,
                    sequence INTEGER NOT NULL,
                    peer_id TEXT NOT NULL,
                    body_digest TEXT NOT NULL,
                    body_json TEXT NOT NULL,
                    vote_json TEXT NOT NULL,
                    local_vote INTEGER NOT NULL CHECK(local_vote IN (0,1)),
                    recorded_at INTEGER NOT NULL DEFAULT (unixepoch()),
                    PRIMARY KEY(epoch, sequence, peer_id)
                );
                CREATE INDEX IF NOT EXISTS quorum_round_by_proposal
                    ON quorum_round_votes(epoch, sequence, body_digest);
            """)

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA busy_timeout=30000")
        return db

    def _validate_body(self, body: Any) -> tuple[int, int, str, str]:
        if not isinstance(body, dict):
            raise QuorumRoundError("QUORUM_ROUND_PROPOSAL_INVALID")
        epoch, sequence = body.get("epoch"), body.get("sequence")
        if (
            isinstance(epoch, bool) or not isinstance(epoch, int)
            or epoch != self.epoch
            or isinstance(sequence, bool) or not isinstance(sequence, int)
            or sequence < 1
        ):
            raise QuorumRoundError("QUORUM_ROUND_EPOCH_OR_SEQUENCE_INVALID")
        serialized = canonical_json(body).decode("utf-8")
        digest = hashlib.sha256(serialized.encode("utf-8")).hexdigest()
        return epoch, sequence, serialized, digest

    def _record_vote(
        self, body: dict[str, Any], vote: dict[str, Any], *, local: bool,
    ) -> dict[str, Any]:
        epoch, sequence, body_json, digest = self._validate_body(body)
        peer = vote.get("peerId")
        if not isinstance(peer, str) or peer not in self.members:
            raise QuorumRoundError("QUORUM_ROUND_VOTER_NOT_MEMBER")
        expected_public = self.members[peer]
        if vote.get("publicKey") != expected_public:
            raise QuorumRoundError("QUORUM_ROUND_VOTER_KEY_MISMATCH")
        try:
            signature = base64.b64decode(vote["signature"], validate=True)
            Ed25519PublicKey.from_public_bytes(_decode_key(expected_public)).verify(
                signature, canonical_json(body),
            )
        except (KeyError, ValueError, TypeError, InvalidSignature) as exc:
            raise QuorumRoundError("QUORUM_ROUND_VOTE_SIGNATURE_INVALID") from exc

        vote_json = json.dumps(vote, sort_keys=True, separators=(",", ":"))
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute(
                """SELECT body_digest, vote_json FROM quorum_round_votes
                   WHERE epoch=? AND sequence=? AND peer_id=?""",
                (epoch, sequence, peer),
            ).fetchone()
            if prior is not None:
                if prior["body_digest"] != digest or prior["vote_json"] != vote_json:
                    db.rollback()
                    raise QuorumRoundError("QUORUM_ROUND_EQUIVOCATION_REJECTED")
                db.commit()
                return vote
            db.execute(
                """INSERT INTO quorum_round_votes
                   (epoch, sequence, peer_id, body_digest, body_json, vote_json, local_vote)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (epoch, sequence, peer, digest, body_json, vote_json, int(local)),
            )
            db.commit()
        return vote

    def sign_proposal(self, body: dict[str, Any]) -> dict[str, Any]:
        """Durably record and return this validator's vote for a proposal."""
        self._validate_body(body)
        signature = self.private_key.sign(canonical_json(body))
        vote = {
            "peerId": self.local_peer_id,
            "publicKey": self.members[self.local_peer_id],
            "signature": base64.b64encode(signature).decode("ascii"),
        }
        return self._record_vote(body, vote, local=True)

    def receive_vote(self, body: dict[str, Any], vote: dict[str, Any]) -> dict[str, Any]:
        """Verify and durably retain a vote received from another validator."""
        if vote.get("peerId") == self.local_peer_id:
            raise QuorumRoundError("QUORUM_ROUND_REMOTE_LOCAL_VOTE_REJECTED")
        return self._record_vote(body, vote, local=False)

    def certificate(self, body: dict[str, Any]) -> dict[str, Any]:
        """Return a 2f+1 certificate only after distinct persisted votes exist."""
        epoch, sequence, _, digest = self._validate_body(body)
        with closing(self._connect()) as db:
            rows = db.execute(
                """SELECT peer_id, body_digest, vote_json FROM quorum_round_votes
                   WHERE epoch=? AND sequence=? ORDER BY peer_id""",
                (epoch, sequence),
            ).fetchall()
        votes = [
            json.loads(row["vote_json"]) for row in rows
            if row["body_digest"] == digest
        ]
        if len(votes) < self.threshold:
            raise QuorumRoundError("TRANSITION_BFT_QUORUM_NOT_REACHED")
        return {"body": body, "votes": votes}

    def vote_count(self, body: dict[str, Any]) -> int:
        epoch, sequence, _, digest = self._validate_body(body)
        with closing(self._connect()) as db:
            row = db.execute(
                """SELECT COUNT(*) AS n FROM quorum_round_votes
                   WHERE epoch=? AND sequence=? AND body_digest=?""",
                (epoch, sequence, digest),
            ).fetchone()
        return int(row["n"])
