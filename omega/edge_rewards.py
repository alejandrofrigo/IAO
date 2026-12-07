"""Reward issuance gated by independently signed P2P retrieval attestations.

A placement is not rewarded from a storage-node self-claim. The coordinator
creates an assignment and requires two distinct enrolled verifier nodes to
attest that they fetched the exact ciphertext hash and byte length over P2P.
These are cryptographic peer attestations, not hardware-backed proof of
continuous storage; audits/retrievals must be repeated for durability claims.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
from collections.abc import Iterator
import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

OFFER_DOMAIN = b"IAOGPT_EDGE_RESOURCE_OFFER_V1\0"
PROOF_DOMAIN = b"IAOGPT_EDGE_PLACEMENT_PROOF_V1\0"
RECEIPT_DOMAIN = b"IAOGPT_REWARD_RECEIPT_V1\0"
MAX_STORAGE_BYTES = 500_000
MIN_VERIFIERS = 2


def canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def _hex(value: Any, length: int) -> bool:
    return isinstance(value, str) and len(value) == length and re.fullmatch(
        r"[0-9a-f]+", value
    ) is not None


def _node_id(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()


class RewardProtocolError(ValueError):
    pass


class EdgeRewardIssuer:
    """Persistent issuer, signed participant registry and two-witness reward ledger."""

    def __init__(
        self,
        database_path: Path,
        issuer_key_path: Path,
        *,
        clock=time.time,
        credits_per_placement: int = 1,
    ) -> None:
        self.database_path = Path(database_path)
        self.issuer_key_path = Path(issuer_key_path)
        self.clock = clock
        if isinstance(credits_per_placement, bool) or not 1 <= credits_per_placement <= 1000:
            raise ValueError("INVALID_REWARD_POLICY")
        self.credits_per_placement = credits_per_placement
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.issuer_key_path.parent.mkdir(parents=True, exist_ok=True)
        if self.database_path.is_symlink() or self.issuer_key_path.is_symlink():
            raise RuntimeError("REWARD_STATE_PATH_UNSAFE")
        self.key = self._load_or_create_issuer_key()
        self._initialize()

    def _load_or_create_issuer_key(self) -> Ed25519PrivateKey:
        path = self.issuer_key_path
        if path.is_symlink():
            raise RuntimeError("REWARD_ISSUER_KEY_PATH_UNSAFE")
        if path.exists():
            key = serialization.load_pem_private_key(path.read_bytes(), password=None)
            if not isinstance(key, Ed25519PrivateKey):
                raise RuntimeError("REWARD_ISSUER_KEY_TYPE_INVALID")
            os.chmod(path, 0o600)
            return key
        key = Ed25519PrivateKey.generate()
        raw = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                directory_fd = os.open(path.parent, os.O_RDONLY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            except OSError:
                pass
        except Exception:
            try:
                path.unlink()
            except OSError:
                pass
            raise
        return key

    @property
    def public_key_hex(self) -> str:
        return self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()

    @contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.database_path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            os.chmod(self.database_path, 0o600)
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA foreign_keys=ON")
            yield db
        finally:
            db.close()

    def _initialize(self) -> None:
        with self._db() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS participants(
                    node_id TEXT PRIMARY KEY,
                    public_key BLOB NOT NULL,
                    storage_limit_bytes INTEGER NOT NULL DEFAULT 0,
                    offer_expires_at REAL NOT NULL,
                    registered_at REAL NOT NULL,
                    active INTEGER NOT NULL CHECK(active IN (0,1))
                );
                CREATE TABLE IF NOT EXISTS assignments(
                    assignment_id TEXT PRIMARY KEY,
                    target_node_id TEXT NOT NULL REFERENCES participants(node_id),
                    shard_sha256 TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    created_at REAL NOT NULL,
                    status TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS assignment_verifiers(
                    assignment_id TEXT NOT NULL REFERENCES assignments(assignment_id),
                    verifier_node_id TEXT NOT NULL REFERENCES participants(node_id),
                    PRIMARY KEY(assignment_id, verifier_node_id)
                );
                CREATE TABLE IF NOT EXISTS challenges(
                    challenge_id TEXT PRIMARY KEY,
                    assignment_id TEXT NOT NULL REFERENCES assignments(assignment_id),
                    verifier_node_id TEXT NOT NULL REFERENCES participants(node_id),
                    nonce TEXT NOT NULL UNIQUE,
                    expires_at REAL NOT NULL,
                    consumed_at REAL
                );
                CREATE TABLE IF NOT EXISTS attestations(
                    assignment_id TEXT NOT NULL REFERENCES assignments(assignment_id),
                    verifier_node_id TEXT NOT NULL REFERENCES participants(node_id),
                    proof_sha256 TEXT NOT NULL,
                    verified_at REAL NOT NULL,
                    PRIMARY KEY(assignment_id, verifier_node_id)
                );
                CREATE TABLE IF NOT EXISTS receipts(
                    event_id TEXT PRIMARY KEY,
                    node_id TEXT NOT NULL REFERENCES participants(node_id),
                    assignment_id TEXT NOT NULL UNIQUE REFERENCES assignments(assignment_id),
                    credits INTEGER NOT NULL,
                    issued_at INTEGER NOT NULL,
                    policy_version TEXT NOT NULL,
                    signature TEXT NOT NULL,
                    receipt_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS revocations(
                    request_id TEXT PRIMARY KEY,
                    node_id TEXT NOT NULL REFERENCES participants(node_id),
                    issued_at INTEGER NOT NULL,
                    recorded_at REAL NOT NULL,
                    signature TEXT NOT NULL
                );
            """)
            columns = {
                row["name"] for row in db.execute("PRAGMA table_info(participants)").fetchall()
            }
            if "storage_limit_bytes" not in columns:
                db.execute(
                    "ALTER TABLE participants ADD COLUMN storage_limit_bytes "
                    "INTEGER NOT NULL DEFAULT 0"
                )

    def register_offer(self, offer: Any) -> dict[str, Any]:
        if not isinstance(offer, dict):
            raise RewardProtocolError("INVALID_STORAGE_OFFER")
        required = {
            "schema", "version", "node_id", "public_key", "role",
            "storage_bytes", "memory_bytes", "cpu_percent", "bandwidth_bps",
            "battery_min_percent", "consent", "compute_opt_in", "issued_at",
            "expires_at", "nonce", "remote_code_execution",
            "private_data_access", "signature",
        }
        if set(offer) != required:
            raise RewardProtocolError("STORAGE_OFFER_SCHEMA_MISMATCH")
        if (
            offer["schema"] != "iaogpt-edge-resource-offer"
            or isinstance(offer["version"], bool) or offer["version"] != 1
        ):
            raise RewardProtocolError("STORAGE_OFFER_VERSION_UNSUPPORTED")
        if not _hex(offer["public_key"], 64) or not _hex(offer["node_id"], 64):
            raise RewardProtocolError("STORAGE_OFFER_IDENTITY_INVALID")
        public_raw = bytes.fromhex(offer["public_key"])
        if _node_id(public_raw) != offer["node_id"]:
            raise RewardProtocolError("STORAGE_OFFER_NODE_ID_MISMATCH")
        if not _hex(offer["nonce"], 64) or not _hex(offer["signature"], 128):
            raise RewardProtocolError("STORAGE_OFFER_SIGNATURE_INVALID")
        body = {key: value for key, value in offer.items() if key != "signature"}
        try:
            Ed25519PublicKey.from_public_bytes(public_raw).verify(
                bytes.fromhex(offer["signature"]), OFFER_DOMAIN + canonical_json(body)
            )
        except (InvalidSignature, ValueError):
            raise RewardProtocolError("STORAGE_OFFER_SIGNATURE_INVALID") from None
        now = float(self.clock())
        if (
            offer["role"] != "storage" or offer["consent"] is not True
            or offer["compute_opt_in"] is not False
            or offer["remote_code_execution"] is not False
            or offer["private_data_access"] is not False
            or any(
                (
                    isinstance(offer[name], bool)
                    or not isinstance(offer[name], int)
                    or offer[name] != 0
                )
                for name in ("cpu_percent", "memory_bytes", "bandwidth_bps")
            )
            or isinstance(offer["battery_min_percent"], bool)
            or not isinstance(offer["battery_min_percent"], int)
            or not 0 <= offer["battery_min_percent"] <= 100
            or isinstance(offer["storage_bytes"], bool)
            or not isinstance(offer["storage_bytes"], int)
            or not 0 <= offer["storage_bytes"] <= MAX_STORAGE_BYTES
            or isinstance(offer["issued_at"], bool)
            or not isinstance(offer["issued_at"], int)
            or isinstance(offer["expires_at"], bool)
            or not isinstance(offer["expires_at"], int)
            or offer["expires_at"] <= now
            or offer["expires_at"] - offer["issued_at"] > 604800
            or abs(now - offer["issued_at"]) > 600
        ):
            raise RewardProtocolError("STORAGE_OFFER_POLICY_REJECTED")
        with self._db() as db:
            reserved = db.execute(
                """SELECT COALESCE(SUM(size_bytes),0) FROM assignments
                   WHERE target_node_id=? AND status!='REVOKED'""",
                (offer["node_id"],),
            ).fetchone()[0]
            if reserved > offer["storage_bytes"]:
                raise RewardProtocolError("STORAGE_LIMIT_BELOW_CURRENT_ALLOCATION")
            db.execute(
                """INSERT INTO participants(
                       node_id,public_key,storage_limit_bytes,offer_expires_at,registered_at,active
                   ) VALUES(?,?,?,?,?,1)
                   ON CONFLICT(node_id) DO UPDATE SET public_key=excluded.public_key,
                   storage_limit_bytes=excluded.storage_limit_bytes,
                   offer_expires_at=excluded.offer_expires_at,
                   registered_at=excluded.registered_at, active=1""",
                (
                    offer["node_id"], public_raw, offer["storage_bytes"],
                    offer["expires_at"], now,
                ),
            )
        return {"ok": True, "node_id": offer["node_id"], "status": "OPTED_IN_UNVERIFIED"}

    def create_assignment(
        self, target_node_id: str, shard_sha256: str, size_bytes: int,
        verifier_node_ids: list[str],
    ) -> dict[str, Any]:
        if not _hex(target_node_id, 64) or not _hex(shard_sha256, 64):
            raise RewardProtocolError("INVALID_ASSIGNMENT_IDENTITY")
        if (
            isinstance(size_bytes, bool) or not isinstance(size_bytes, int)
            or not 33 <= size_bytes <= MAX_STORAGE_BYTES
        ):
            raise RewardProtocolError("ASSIGNMENT_SIZE_OUT_OF_RANGE")
        if (
            not isinstance(verifier_node_ids, list)
            or len(verifier_node_ids) < MIN_VERIFIERS
            or len(verifier_node_ids) > 4
            or len(set(verifier_node_ids)) != len(verifier_node_ids)
            or target_node_id in verifier_node_ids
            or any(not _hex(item, 64) for item in verifier_node_ids)
        ):
            raise RewardProtocolError("TWO_INDEPENDENT_VERIFIERS_REQUIRED")
        now = float(self.clock())
        assignment_id = secrets.token_hex(16)
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            ids = [target_node_id, *verifier_node_ids]
            placeholders = ",".join("?" for _ in ids)
            query = (
                "SELECT node_id,offer_expires_at,active,storage_limit_bytes "
                f"FROM participants WHERE node_id IN ({placeholders})"
            )
            rows = db.execute(query, ids).fetchall()
            active = {
                row["node_id"] for row in rows
                if row["active"] == 1 and row["offer_expires_at"] > now
            }
            if active != set(ids):
                db.rollback()
                raise RewardProtocolError("ASSIGNMENT_PARTICIPANT_NOT_ACTIVE")
            target_row = next(row for row in rows if row["node_id"] == target_node_id)
            reserved = db.execute(
                """SELECT COALESCE(SUM(size_bytes),0) FROM assignments
                   WHERE target_node_id=? AND status!='REVOKED'""",
                (target_node_id,),
            ).fetchone()[0]
            if reserved + size_bytes > target_row["storage_limit_bytes"]:
                db.rollback()
                raise RewardProtocolError("STORAGE_ALLOCATION_QUOTA_EXCEEDED")
            db.execute(
                "INSERT INTO assignments VALUES(?,?,?,?,?,?)",
                (
                    assignment_id, target_node_id, shard_sha256, size_bytes,
                    now, "AWAITING_VERIFICATION",
                ),
            )
            db.executemany(
                "INSERT INTO assignment_verifiers VALUES(?,?)",
                [(assignment_id, node_id) for node_id in verifier_node_ids],
            )
            db.commit()
        return {
            "assignment_id": assignment_id, "target_node_id": target_node_id,
            "shard_sha256": shard_sha256, "size_bytes": size_bytes,
            "verifier_node_ids": verifier_node_ids,
            "required_independent_attestations": MIN_VERIFIERS,
            "status": "AWAITING_VERIFICATION",
        }

    def create_challenge(self, assignment_id: str, verifier_node_id: str) -> dict[str, Any]:
        now = float(self.clock())
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            assignment = db.execute(
                """SELECT a.*, v.verifier_node_id FROM assignments a
                   JOIN assignment_verifiers v ON v.assignment_id=a.assignment_id
                   WHERE a.assignment_id=? AND v.verifier_node_id=?""",
                (assignment_id, verifier_node_id),
            ).fetchone()
            if assignment is None:
                db.rollback()
                raise RewardProtocolError("VERIFIER_NOT_ASSIGNED")
            if assignment["status"] != "AWAITING_VERIFICATION":
                db.rollback()
                raise RewardProtocolError("ASSIGNMENT_NOT_PENDING")
            previous = db.execute(
                """SELECT challenge_id,nonce,expires_at FROM challenges
                   WHERE assignment_id=? AND verifier_node_id=? AND consumed_at IS NULL
                   AND expires_at>?""",
                (assignment_id, verifier_node_id, now),
            ).fetchone()
            if previous:
                db.commit()
                return {
                    "challenge_id": previous["challenge_id"], "nonce": previous["nonce"],
                    "expires_at": previous["expires_at"],
                    "assignment_id": assignment_id, "verifier_node_id": verifier_node_id,
                    "target_node_id": assignment["target_node_id"],
                    "shard_sha256": assignment["shard_sha256"],
                    "size_bytes": assignment["size_bytes"],
                }
            challenge_id, nonce = secrets.token_hex(16), secrets.token_hex(32)
            expires_at = now + 300
            db.execute(
                "INSERT INTO challenges VALUES(?,?,?,?,?,NULL)",
                (challenge_id, assignment_id, verifier_node_id, nonce, expires_at),
            )
            db.commit()
        return {
            "challenge_id": challenge_id, "nonce": nonce, "expires_at": expires_at,
            "assignment_id": assignment_id, "verifier_node_id": verifier_node_id,
            "target_node_id": assignment["target_node_id"],
            "shard_sha256": assignment["shard_sha256"], "size_bytes": assignment["size_bytes"],
        }

    def submit_attestation(self, proof: Any) -> dict[str, Any]:
        if not isinstance(proof, dict):
            raise RewardProtocolError("INVALID_PLACEMENT_ATTESTATION")
        required = {
            "challenge_id", "assignment_id", "verifier_node_id", "target_node_id",
            "shard_sha256", "size_bytes", "verified_at", "signature",
        }
        if set(proof) != required:
            raise RewardProtocolError("PLACEMENT_ATTESTATION_SCHEMA_MISMATCH")
        if not all(_hex(proof[key], 32) for key in ("challenge_id", "assignment_id")):
            raise RewardProtocolError("INVALID_PLACEMENT_ATTESTATION")
        if not all(
            _hex(proof[key], 64)
            for key in ("verifier_node_id", "target_node_id", "shard_sha256")
        ):
            raise RewardProtocolError("INVALID_PLACEMENT_ATTESTATION")
        if not _hex(proof["signature"], 128):
            raise RewardProtocolError("INVALID_PLACEMENT_ATTESTATION")
        if isinstance(proof["size_bytes"], bool) or not isinstance(proof["size_bytes"], int):
            raise RewardProtocolError("INVALID_PLACEMENT_ATTESTATION")
        if isinstance(proof["verified_at"], bool) or not isinstance(proof["verified_at"], int):
            raise RewardProtocolError("INVALID_PLACEMENT_ATTESTATION")
        now = float(self.clock())
        if abs(now - proof["verified_at"]) > 300:
            raise RewardProtocolError("PLACEMENT_ATTESTATION_TIME_INVALID")
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            challenge = db.execute(
                """SELECT c.*, a.target_node_id,a.shard_sha256,a.size_bytes,a.status
                   FROM challenges c JOIN assignments a ON a.assignment_id=c.assignment_id
                   WHERE c.challenge_id=?""",
                (proof["challenge_id"],),
            ).fetchone()
            if (
                challenge is None or challenge["consumed_at"] is not None
                or challenge["expires_at"] <= now
            ):
                db.rollback()
                raise RewardProtocolError("CHALLENGE_EXPIRED_OR_REPLAYED")
            if (
                challenge["assignment_id"] != proof["assignment_id"]
                or challenge["verifier_node_id"] != proof["verifier_node_id"]
                or challenge["target_node_id"] != proof["target_node_id"]
                or challenge["shard_sha256"] != proof["shard_sha256"]
                or challenge["size_bytes"] != proof["size_bytes"]
                or challenge["status"] != "AWAITING_VERIFICATION"
            ):
                db.rollback()
                raise RewardProtocolError("PLACEMENT_ATTESTATION_BINDING_MISMATCH")
            participant = db.execute(
                "SELECT public_key,active,offer_expires_at FROM participants WHERE node_id=?",
                (proof["verifier_node_id"],),
            ).fetchone()
            if (
                participant is None or participant["active"] != 1
                or participant["offer_expires_at"] <= now
            ):
                db.rollback()
                raise RewardProtocolError("VERIFIER_NOT_ACTIVE")
            target = db.execute(
                "SELECT active,offer_expires_at FROM participants WHERE node_id=?",
                (challenge["target_node_id"],),
            ).fetchone()
            if target is None or target["active"] != 1 or target["offer_expires_at"] <= now:
                db.rollback()
                raise RewardProtocolError("STORAGE_PARTICIPANT_NOT_ACTIVE")
            signed_body = {
                "assignment_id": proof["assignment_id"],
                "challenge_id": proof["challenge_id"],
                "nonce": challenge["nonce"],
                "shard_sha256": proof["shard_sha256"],
                "size_bytes": proof["size_bytes"],
                "target_node_id": proof["target_node_id"],
                "verified_at": proof["verified_at"],
                "verifier_node_id": proof["verifier_node_id"],
            }
            try:
                Ed25519PublicKey.from_public_bytes(participant["public_key"]).verify(
                    bytes.fromhex(proof["signature"]),
                    PROOF_DOMAIN + canonical_json(signed_body),
                )
            except (InvalidSignature, ValueError):
                db.rollback()
                raise RewardProtocolError("PLACEMENT_ATTESTATION_SIGNATURE_INVALID") from None
            try:
                db.execute(
                    "INSERT INTO attestations VALUES(?,?,?,?)",
                    (
                        proof["assignment_id"], proof["verifier_node_id"],
                        hashlib.sha256(canonical_json(signed_body)).hexdigest(),
                        proof["verified_at"],
                    ),
                )
            except sqlite3.IntegrityError:
                db.rollback()
                raise RewardProtocolError("VERIFIER_ATTESTATION_DUPLICATE") from None
            db.execute(
                "UPDATE challenges SET consumed_at=? WHERE challenge_id=? AND consumed_at IS NULL",
                (now, proof["challenge_id"]),
            )
            count = db.execute(
                "SELECT COUNT(*) FROM attestations WHERE assignment_id=?",
                (proof["assignment_id"],),
            ).fetchone()[0]
            if count < MIN_VERIFIERS:
                db.commit()
                return {
                    "status": "VERIFICATION_PENDING", "verified_independent_peers": count,
                    "required_independent_peers": MIN_VERIFIERS, "receipt": None,
                }
            receipt = self._issue_receipt(
                db, challenge["target_node_id"], proof["assignment_id"], now
            )
            db.execute(
                "UPDATE assignments SET status='VERIFIED_REWARDED' WHERE assignment_id=?",
                (proof["assignment_id"],),
            )
            db.commit()
        return {
            "status": "VERIFIED_REWARDED", "verified_independent_peers": count,
            "required_independent_peers": MIN_VERIFIERS, "receipt": receipt,
        }

    def _issue_receipt(
        self, db: sqlite3.Connection, node_id: str,
        assignment_id: str, now: float,
    ) -> dict[str, Any]:
        event_id = secrets.token_hex(16)
        body = {
            "credits": self.credits_per_placement,
            "event_id": event_id,
            "issued_at": int(now),
            "node_id": node_id,
            "policy_version": "android-storage-v1",
        }
        signature = self.key.sign(RECEIPT_DOMAIN + canonical_json(body)).hex()
        receipt = {**body, "signature": signature}
        db.execute(
            """INSERT INTO receipts(event_id,node_id,assignment_id,credits,issued_at,
               policy_version,signature,receipt_json) VALUES(?,?,?,?,?,?,?,?)""",
            (
                event_id, node_id, assignment_id, body["credits"], body["issued_at"],
                body["policy_version"], signature, json.dumps(receipt, separators=(",", ":")),
            ),
        )
        return receipt


    def revoke_participant(self, revocation: Any) -> dict[str, Any]:
        """Honor an owner-signed revocation and stop all unvested assignments."""
        if not isinstance(revocation, dict):
            raise RewardProtocolError("INVALID_EDGE_REVOCATION")
        required = {
            "schema", "version", "node_id", "public_key",
            "request_id", "issued_at", "nonce", "signature",
        }
        if set(revocation) != required:
            raise RewardProtocolError("EDGE_REVOCATION_SCHEMA_MISMATCH")
        if (
            revocation["schema"] != "iaogpt-edge-resource-revocation"
            or isinstance(revocation["version"], bool) or revocation["version"] != 1
            or not _hex(revocation["node_id"], 64)
            or not _hex(revocation["public_key"], 64)
            or not _hex(revocation["request_id"], 32)
            or not _hex(revocation["nonce"], 64)
            or not _hex(revocation["signature"], 128)
            or isinstance(revocation["issued_at"], bool)
            or not isinstance(revocation["issued_at"], int)
            or abs(float(self.clock()) - revocation["issued_at"]) > 600
        ):
            raise RewardProtocolError("EDGE_REVOCATION_INVALID")
        public_raw = bytes.fromhex(revocation["public_key"])
        if _node_id(public_raw) != revocation["node_id"]:
            raise RewardProtocolError("EDGE_REVOCATION_IDENTITY_MISMATCH")
        body = {key: value for key, value in revocation.items() if key != "signature"}
        try:
            Ed25519PublicKey.from_public_bytes(public_raw).verify(
                bytes.fromhex(revocation["signature"]),
                b"IAOGPT_EDGE_RESOURCE_REVOCATION_V1\0" + canonical_json(body),
            )
        except (InvalidSignature, ValueError):
            raise RewardProtocolError("EDGE_REVOCATION_SIGNATURE_INVALID") from None
        now = float(self.clock())
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT public_key,active FROM participants WHERE node_id=?",
                (revocation["node_id"],),
            ).fetchone()
            if row is None or bytes(row["public_key"]) != public_raw:
                db.rollback()
                raise RewardProtocolError("EDGE_PARTICIPANT_NOT_REGISTERED")
            if row["active"] != 1:
                db.commit()
                return {"ok": True, "node_id": revocation["node_id"], "status": "ALREADY_REVOKED"}
            try:
                db.execute(
                    "INSERT INTO revocations VALUES(?,?,?,?,?)",
                    (
                        revocation["request_id"], revocation["node_id"],
                        revocation["issued_at"], now, revocation["signature"],
                    ),
                )
            except sqlite3.IntegrityError:
                db.rollback()
                raise RewardProtocolError("EDGE_REVOCATION_REPLAYED") from None
            db.execute(
                "UPDATE participants SET active=0 WHERE node_id=?",
                (revocation["node_id"],),
            )
            db.execute(
                """UPDATE assignments SET status='REVOKED'
                   WHERE status='AWAITING_VERIFICATION'
                   AND (
                       target_node_id=? OR assignment_id IN
                       (SELECT assignment_id FROM assignment_verifiers
                        WHERE verifier_node_id=?)
                   )""",
                (revocation["node_id"], revocation["node_id"]),
            )
            db.execute(
                """UPDATE challenges SET consumed_at=?
                   WHERE consumed_at IS NULL AND assignment_id IN
                   (SELECT assignment_id FROM assignments WHERE status='REVOKED')""",
                (now,),
            )
            db.commit()
        return {"ok": True, "node_id": revocation["node_id"], "status": "REVOKED"}

    def receipts_for(self, node_id: str) -> list[dict[str, Any]]:
        if not _hex(node_id, 64):
            raise RewardProtocolError("INVALID_NODE_ID")
        with self._db() as db:
            rows = db.execute(
                "SELECT receipt_json FROM receipts WHERE node_id=? ORDER BY issued_at,event_id",
                (node_id,),
            ).fetchall()
        return [json.loads(row["receipt_json"]) for row in rows]

    def assignment_status(self, assignment_id: str) -> dict[str, Any]:
        with self._db() as db:
            row = db.execute(
                """SELECT assignment_id,target_node_id,shard_sha256,size_bytes,status
                   FROM assignments WHERE assignment_id=?""",
                (assignment_id,),
            ).fetchone()
            if row is None:
                raise RewardProtocolError("ASSIGNMENT_NOT_FOUND")
            count = db.execute(
                "SELECT COUNT(*) FROM attestations WHERE assignment_id=?", (assignment_id,)
            ).fetchone()[0]
        return {
            **dict(row),
            "verified_independent_peers": count,
            "required_independent_peers": MIN_VERIFIERS,
        }
