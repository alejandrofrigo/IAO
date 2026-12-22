"""Signed, peer-local proof of recovery from an unavailable source peer.

No coordinator or hosted registry is involved. The requester signs a bounded
challenge after its own failed source attempts; an independently admitted peer
returns the requested ciphertext and signs the exact challenge and bytes.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

CHALLENGE_DOMAIN = b"IAOGPT_INDEPENDENT_RECOVERY_CHALLENGE_V1\\x00"
RESPONSE_DOMAIN = b"IAOGPT_INDEPENDENT_RECOVERY_RESPONSE_V1\\x00"
MAX_RECOVERY_BYTES = 8 * 1024 * 1024
MAX_CHALLENGE_TTL = 300
RECOVERY_CAPABILITY = "edge.shard.fetch"


def canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _peer(value: Any) -> bool:
    return isinstance(value, str) and 1 <= len(value) <= 256 and all(c.isalnum() or c in ":_-." for c in value)


def _hash(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def create_recovery_challenge(
    key: Ed25519PrivateKey, *, requester_peer_id: str, source_peer_id: str,
    manifest_id: str, shard_index: int, shard_sha256: str,
    source_unreachable_observed: bool, now: int | None = None,
    ttl_seconds: int = 180,
) -> dict[str, Any]:
    if (not _peer(requester_peer_id) or not _peer(source_peer_id)
            or requester_peer_id == source_peer_id or not _hash(manifest_id)
            or not _hash(shard_sha256) or isinstance(shard_index, bool)
            or not isinstance(shard_index, int) or shard_index < 0
            or source_unreachable_observed is not True
            or isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int)
            or not 30 <= ttl_seconds <= MAX_CHALLENGE_TTL):
        raise ValueError("IAO_RECOVERY_CHALLENGE_INVALID")
    issued = int(time.time()) if now is None else int(now)
    body = {
        "schema": "IAOGPT_INDEPENDENT_RECOVERY_CHALLENGE_V1",
        "version": 1, "challenge_id": secrets.token_hex(16),
        "nonce": secrets.token_hex(32), "requester_peer_id": requester_peer_id,
        "source_peer_id": source_peer_id, "manifest_id": manifest_id,
        "shard_index": shard_index, "shard_sha256": shard_sha256,
        "source_unreachable_observed": True, "issued_at": issued,
        "expires_at": issued + ttl_seconds,
        "requester_public_key": key.public_key().public_bytes_raw().hex(),
    }
    return {**body, "signature": key.sign(CHALLENGE_DOMAIN + canonical(body)).hex()}


def verify_challenge(challenge: Any, *, expected_requester_public_key: bytes,
                     now: int | None = None) -> dict[str, Any]:
    if not isinstance(challenge, dict) or not isinstance(expected_requester_public_key, bytes) or len(expected_requester_public_key) != 32:
        raise ValueError("IAO_RECOVERY_CHALLENGE_UNTRUSTED")
    body = {k: v for k, v in challenge.items() if k != "signature"}
    try:
        if (body.get("schema") != "IAOGPT_INDEPENDENT_RECOVERY_CHALLENGE_V1"
                or body.get("version") != 1
                or body.get("requester_public_key") != expected_requester_public_key.hex()
                or not _peer(body.get("requester_peer_id"))
                or not _peer(body.get("source_peer_id"))
                or body["requester_peer_id"] == body["source_peer_id"]
                or not _hash(body.get("manifest_id")) or not _hash(body.get("shard_sha256"))
                or not isinstance(body.get("shard_index"), int) or isinstance(body.get("shard_index"), bool)
                or body["shard_index"] < 0 or body.get("source_unreachable_observed") is not True
                or not isinstance(body.get("issued_at"), int) or not isinstance(body.get("expires_at"), int)
                or body["expires_at"] - body["issued_at"] > MAX_CHALLENGE_TTL
                or not isinstance(body.get("nonce"), str) or len(body["nonce"]) != 64):
            raise ValueError("IAO_RECOVERY_CHALLENGE_INVALID")
        current = int(time.time()) if now is None else int(now)
        if body["issued_at"] > current + 30 or body["expires_at"] < current:
            raise ValueError("IAO_RECOVERY_CHALLENGE_EXPIRED")
        Ed25519PublicKey.from_public_bytes(expected_requester_public_key).verify(
            bytes.fromhex(challenge["signature"]), CHALLENGE_DOMAIN + canonical(body))
    except (KeyError, TypeError, ValueError, InvalidSignature) as exc:
        raise ValueError("IAO_RECOVERY_CHALLENGE_UNTRUSTED") from exc
    return body


def create_recovery_response(
    key: Ed25519PrivateKey, challenge: dict[str, Any], *,
    requester_public_key: bytes, responder_peer_id: str, ciphertext: bytes,
    now: int | None = None,
) -> dict[str, Any]:
    body = verify_challenge(challenge, expected_requester_public_key=requester_public_key, now=now)
    if (not _peer(responder_peer_id) or responder_peer_id in {
            body["requester_peer_id"], body["source_peer_id"]}
            or not isinstance(ciphertext, bytes) or not ciphertext
            or len(ciphertext) > MAX_RECOVERY_BYTES
            or hashlib.sha256(ciphertext).hexdigest() != body["shard_sha256"]):
        raise ValueError("IAO_RECOVERY_REPLICA_INVALID")
    public = key.public_key().public_bytes_raw()
    response_body = {
        "schema": "IAOGPT_INDEPENDENT_RECOVERY_RESPONSE_V1", "version": 1,
        "challenge_id": body["challenge_id"],
        "challenge_sha256": hashlib.sha256(canonical(challenge)).hexdigest(),
        "requester_peer_id": body["requester_peer_id"],
        "source_peer_id": body["source_peer_id"],
        "responder_peer_id": responder_peer_id,
        "responder_public_key": public.hex(),
        "manifest_id": body["manifest_id"], "shard_index": body["shard_index"],
        "shard_sha256": body["shard_sha256"],
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "ciphertext_sha256": hashlib.sha256(ciphertext).hexdigest(),
        "responded_at": int(time.time()) if now is None else int(now),
        "nonce": body["nonce"],
    }
    return {**response_body, "signature": key.sign(RESPONSE_DOMAIN + canonical(response_body)).hex()}


def verify_recovery_response(
    challenge: dict[str, Any], response: Any, *,
    expected_requester_public_key: bytes, expected_responder_public_key: bytes,
    expected_requester_peer_id: str, expected_responder_peer_id: str,
    now: int | None = None,
) -> bytes:
    challenge_body = verify_challenge(
        challenge, expected_requester_public_key=expected_requester_public_key, now=now,
    )
    if not isinstance(response, dict) or len(expected_responder_public_key) != 32:
        raise ValueError("IAO_RECOVERY_RESPONSE_UNTRUSTED")
    body = {k: v for k, v in response.items() if k != "signature"}
    try:
        if (body.get("schema") != "IAOGPT_INDEPENDENT_RECOVERY_RESPONSE_V1"
                or body.get("version") != 1
                or body.get("challenge_id") != challenge_body["challenge_id"]
                or body.get("challenge_sha256") != hashlib.sha256(canonical(challenge)).hexdigest()
                or body.get("requester_peer_id") != expected_requester_peer_id
                or body.get("responder_peer_id") != expected_responder_peer_id
                or expected_responder_peer_id in {challenge_body["requester_peer_id"], challenge_body["source_peer_id"]}
                or body.get("source_peer_id") != challenge_body["source_peer_id"]
                or body.get("responder_public_key") != expected_responder_public_key.hex()
                or body.get("manifest_id") != challenge_body["manifest_id"]
                or body.get("shard_index") != challenge_body["shard_index"]
                or body.get("shard_sha256") != challenge_body["shard_sha256"]
                or body.get("nonce") != challenge_body["nonce"]
                or not isinstance(body.get("responded_at"), int)
                or abs((int(time.time()) if now is None else int(now)) - body["responded_at"]) > MAX_CHALLENGE_TTL):
            raise ValueError("IAO_RECOVERY_RESPONSE_BINDING_INVALID")
        Ed25519PublicKey.from_public_bytes(expected_responder_public_key).verify(
            bytes.fromhex(response["signature"]), RESPONSE_DOMAIN + canonical(body))
        ciphertext = base64.b64decode(body["ciphertext_b64"], validate=True)
        if (not ciphertext or len(ciphertext) > MAX_RECOVERY_BYTES
                or hashlib.sha256(ciphertext).hexdigest() != body["ciphertext_sha256"]
                or body["ciphertext_sha256"] != challenge_body["shard_sha256"]):
            raise ValueError("IAO_RECOVERY_RESPONSE_CONTENT_INVALID")
        return ciphertext
    except (KeyError, TypeError, ValueError, InvalidSignature) as exc:
        raise ValueError("IAO_RECOVERY_RESPONSE_UNTRUSTED") from exc


class IndependentRecoveryProofStore:
    """Requester-owned proof ledger; records only independently verified bytes."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS independent_recovery_proofs (
                proof_id TEXT PRIMARY KEY, source_peer_id TEXT NOT NULL,
                responder_peer_id TEXT NOT NULL, manifest_id TEXT NOT NULL,
                shard_index INTEGER NOT NULL, proof_json TEXT NOT NULL,
                verified_at INTEGER NOT NULL,
                UNIQUE(source_peer_id, responder_peer_id, manifest_id, shard_index, proof_id)
            )""")

    def record(self, challenge: dict[str, Any], response: dict[str, Any], *,
               requester_key: Ed25519PrivateKey, expected_responder_public_key: bytes,
               expected_responder_peer_id: str, now: int | None = None) -> dict[str, Any]:
        requester_peer_id = challenge.get("requester_peer_id")
        requester_public = requester_key.public_key().public_bytes_raw()
        if challenge.get("requester_public_key") != requester_public.hex():
            raise ValueError("IAO_RECOVERY_REQUESTER_KEY_MISMATCH")
        ciphertext = verify_recovery_response(
            challenge, response, expected_requester_public_key=requester_public,
            expected_responder_public_key=expected_responder_public_key,
            expected_requester_peer_id=requester_peer_id,
            expected_responder_peer_id=expected_responder_peer_id, now=now,
        )
        proof_id = hashlib.sha256(canonical({
            "challenge": challenge, "response": response,
        })).hexdigest()
        proof = {
            "schema": "IAOGPT_INDEPENDENT_RECOVERY_PROOF_V1", "version": 1,
            "proof_id": proof_id, "challenge": challenge, "response": response,
            "ciphertext_sha256": hashlib.sha256(ciphertext).hexdigest(),
            "requester_peer_id": requester_peer_id,
            "source_peer_id": challenge["source_peer_id"],
            "responder_peer_id": expected_responder_peer_id,
        }
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("""INSERT OR IGNORE INTO independent_recovery_proofs
                (proof_id, source_peer_id, responder_peer_id, manifest_id,
                 shard_index, proof_json, verified_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)""", (
                proof_id, challenge["source_peer_id"], expected_responder_peer_id,
                challenge["manifest_id"], challenge["shard_index"],
                json.dumps(proof, sort_keys=True, separators=(",", ":")),
                int(time.time()) if now is None else int(now),
            ))
        return {"proof_id": proof_id, "ciphertext": ciphertext, "verified": True}

    def verified_count(self) -> int:
        with closing(sqlite3.connect(self.path)) as db:
            return int(db.execute("SELECT COUNT(*) FROM independent_recovery_proofs").fetchone()[0])


def count_verified_recovery_proofs(path: str | Path, *, now: int | None = None) -> int:
    """Revalidate stored signatures and current bilateral fetch admission at gate time."""
    current = int(time.time()) if now is None else int(now)
    with closing(sqlite3.connect(path)) as db:
        db.row_factory = sqlite3.Row
        try:
            rows = db.execute(
                "SELECT proof_json FROM independent_recovery_proofs"
            ).fetchall()
        except sqlite3.OperationalError:
            return 0
        verified = 0
        for row in rows:
            try:
                proof = json.loads(row["proof_json"])
                challenge = proof["challenge"]
                response = proof["response"]
                requester_public = bytes.fromhex(challenge["requester_public_key"])
                responder_public = bytes.fromhex(response["responder_public_key"])
                responded_at = response["responded_at"]
                challenge_body = verify_challenge(
                    challenge, expected_requester_public_key=requester_public, now=responded_at,
                )
                admission = db.execute(
                    "SELECT public_key, capabilities_json, expires_at, status FROM admissions WHERE peer_id=?",
                    (proof["responder_peer_id"],),
                ).fetchone()
                if (admission is None or admission["status"] not in {"ADMITTED_SCOPED", "EXPIRED"}
                        or admission["expires_at"] <= responded_at
                        or admission["public_key"] != responder_public.hex()
                        or RECOVERY_CAPABILITY not in json.loads(admission["capabilities_json"])
                        or challenge_body["source_peer_id"] != proof["source_peer_id"]
                        or challenge_body["requester_peer_id"] != proof["requester_peer_id"]
                        or response.get("responder_peer_id") != proof["responder_peer_id"]):
                    continue
                ciphertext = verify_recovery_response(
                    challenge, response, expected_requester_public_key=requester_public,
                    expected_responder_public_key=responder_public,
                    expected_requester_peer_id=proof["requester_peer_id"],
                    expected_responder_peer_id=proof["responder_peer_id"], now=responded_at,
                )
                if hashlib.sha256(ciphertext).hexdigest() != proof["ciphertext_sha256"]:
                    continue
                verified += 1
            except (KeyError, TypeError, ValueError, sqlite3.Error):
                continue
        return verified
