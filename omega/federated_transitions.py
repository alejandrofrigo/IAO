"""Durable BFT-certified epoch, membership and revocation transitions.

Certificates are verified against the *previous* validator set (2f+1 unique
Ed25519 votes). The resulting state is committed atomically to a local WAL
ledger. This module does not claim network replication or consensus proposal
generation; it validates certificates produced by an external BFT round.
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
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from omega.federated_execution import ContractError, canonical_json


class TransitionError(ContractError):
    """A certified federation transition is invalid or conflicts with state."""


def _decode_key(value: str) -> bytes:
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, TypeError) as exc:
        raise TransitionError("TRANSITION_PUBLIC_KEY_INVALID") from exc
    if len(raw) != 32:
        raise TransitionError("TRANSITION_PUBLIC_KEY_INVALID")
    return raw


def _verify_certificate(certificate: Any, *, members: dict[str, str],
                        fault_tolerance: int) -> dict[str, Any]:
    if not isinstance(certificate, dict) or set(certificate) != {"body", "votes"}:
        raise TransitionError("TRANSITION_CERTIFICATE_INVALID")
    body, votes = certificate["body"], certificate["votes"]
    if not isinstance(body, dict) or not isinstance(votes, list):
        raise TransitionError("TRANSITION_CERTIFICATE_INVALID")
    if len(members) < 3 * fault_tolerance + 1:
        raise TransitionError("TRANSITION_VALIDATOR_SET_TOO_SMALL")
    accepted: set[str] = set()
    for vote in votes:
        if not isinstance(vote, dict):
            continue
        peer, public, signature = vote.get("peerId"), vote.get("publicKey"), vote.get("signature")
        if peer not in members or peer in accepted or members[peer] != public:
            continue
        try:
            Ed25519PublicKey.from_public_bytes(_decode_key(public)).verify(
                base64.b64decode(signature, validate=True), canonical_json(body)
            )
        except (ValueError, TypeError, InvalidSignature):
            continue
        accepted.add(peer)
    if len(accepted) < 2 * fault_tolerance + 1:
        raise TransitionError("TRANSITION_BFT_QUORUM_NOT_REACHED")
    return body


class SQLiteFederationTransitionLedger:
    """Persist monotonic certified federation state and identity tombstones."""

    def __init__(self, path: str | Path, *, initial_epoch: int,
                 initial_revocation_epoch: int, initial_members: dict[str, str],
                 fault_tolerance: int):
        if (isinstance(initial_epoch, bool) or not isinstance(initial_epoch, int)
                or initial_epoch < 1 or isinstance(initial_revocation_epoch, bool)
                or not isinstance(initial_revocation_epoch, int) or initial_revocation_epoch < 0
                or not isinstance(initial_members, dict) or not initial_members
                or isinstance(fault_tolerance, bool) or not isinstance(fault_tolerance, int)
                or fault_tolerance < 0 or len(initial_members) < 3 * fault_tolerance + 1):
            raise TransitionError("TRANSITION_INITIAL_STATE_INVALID")
        for key in initial_members.values():
            _decode_key(key)
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.is_symlink():
            raise TransitionError("TRANSITION_DB_SYMLINK_REFUSED")
        self.fault_tolerance = fault_tolerance
        self.initial = {
            "epoch": initial_epoch,
            "revocationEpoch": initial_revocation_epoch,
            "members": dict(sorted(initial_members.items())),
            "revoked": [],
            "sequence": 0,
            "digest": hashlib.sha256(canonical_json({
                "epoch": initial_epoch, "revocationEpoch": initial_revocation_epoch,
                "members": dict(sorted(initial_members.items())), "revoked": [],
                "sequence": 0,
            })).hexdigest(),
        }
        with closing(self._connect()) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS federation_state (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    state_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS federation_transitions (
                    sequence INTEGER PRIMARY KEY,
                    digest TEXT NOT NULL UNIQUE,
                    certificate_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS identity_tombstones (
                    peer_id TEXT PRIMARY KEY,
                    transition_sequence INTEGER NOT NULL
                );
            """)
            db.execute("INSERT OR IGNORE INTO federation_state VALUES (1, ?)",
                       (json.dumps(self.initial, sort_keys=True, separators=(",", ":")),))

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA busy_timeout=30000")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def state(self) -> dict[str, Any]:
        with closing(self._connect()) as db:
            row = db.execute("SELECT state_json FROM federation_state WHERE singleton=1").fetchone()
        return json.loads(row["state_json"])

    def apply(self, certificate: dict[str, Any]) -> dict[str, Any]:
        current = self.state()
        body = _verify_certificate(certificate, members=current["members"],
                                   fault_tolerance=self.fault_tolerance)
        required = {"protocol", "kind", "transitionType", "sequence",
                    "previousDigest", "epoch", "revocationEpoch", "members", "revoked"}
        if set(body) != required or body.get("protocol") != "iaogpt-federation-transition-v1" or body.get("kind") != "federation-transition":
            raise TransitionError("TRANSITION_BODY_INVALID")
        if (body["sequence"] != current["sequence"] + 1
                or body["previousDigest"] != current["digest"]):
            raise TransitionError("TRANSITION_SEQUENCE_OR_PARENT_MISMATCH")
        new_members, revoked = body["members"], body["revoked"]
        if not isinstance(new_members, dict) or not new_members or not isinstance(revoked, list):
            raise TransitionError("TRANSITION_MEMBERSHIP_INVALID")
        if len(new_members) < 3 * self.fault_tolerance + 1:
            raise TransitionError("TRANSITION_VALIDATOR_SET_TOO_SMALL")
        if len(set(revoked)) != len(revoked) or any(not isinstance(p, str) or not p for p in revoked):
            raise TransitionError("TRANSITION_REVOCATION_SET_INVALID")
        for key in new_members.values():
            _decode_key(key)
        removed = set(current["members"]) - set(new_members)
        if (not set(current["revoked"]).issubset(set(revoked))
                or not removed.issubset(set(revoked))
                or set(new_members).intersection(revoked)):
            raise TransitionError("TRANSITION_REVOKED_IDENTITY_REUSE")
        kind = body["transitionType"]
        epoch, rev_epoch = body["epoch"], body["revocationEpoch"]
        if kind == "epoch":
            valid = (epoch == current["epoch"] + 1
                     and rev_epoch == current["revocationEpoch"]
                     and new_members == current["members"]
                     and set(revoked) == set(current["revoked"]))
        elif kind == "membership":
            valid = (epoch == current["epoch"] + 1
                     and rev_epoch == current["revocationEpoch"]
                     and new_members != current["members"]
                     and set(revoked) == set(current["revoked"]) | removed)
        elif kind == "revocation":
            valid = (epoch == current["epoch"]
                     and rev_epoch == current["revocationEpoch"] + 1
                     and set(new_members).issubset(set(current["members"]))
                     and set(current["members"]) - set(new_members)
                         .issubset(set(revoked) - set(current["revoked"]))
                     and set(revoked) > set(current["revoked"]))
        else:
            raise TransitionError("TRANSITION_TYPE_INVALID")
        if not valid:
            raise TransitionError("TRANSITION_COUNTER_OR_STATE_CONTRADICTION")
        digest = hashlib.sha256(canonical_json(body)).hexdigest()
        next_state = {
            "epoch": epoch, "revocationEpoch": rev_epoch,
            "members": dict(sorted(new_members.items())),
            "revoked": sorted(revoked), "sequence": body["sequence"],
            "digest": digest,
        }
        serialized_cert = json.dumps(certificate, sort_keys=True, separators=(",", ":"))
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT state_json FROM federation_state WHERE singleton=1").fetchone()
            latest = json.loads(row["state_json"])
            if latest["digest"] != current["digest"]:
                db.rollback()
                raise TransitionError("TRANSITION_CONCURRENT_STATE_CHANGED")
            try:
                db.execute("INSERT INTO federation_transitions VALUES (?,?,?)",
                           (body["sequence"], digest, serialized_cert))
                for peer in set(revoked) - set(current["revoked"]):
                    db.execute("INSERT INTO identity_tombstones VALUES (?,?)",
                               (peer, body["sequence"]))
                db.execute("UPDATE federation_state SET state_json=? WHERE singleton=1",
                           (json.dumps(next_state, sort_keys=True, separators=(",", ":")),))
                db.commit()
            except sqlite3.IntegrityError as exc:
                db.rollback()
                raise TransitionError("TRANSITION_REPLAY_OR_CONFLICT") from exc
        return next_state
