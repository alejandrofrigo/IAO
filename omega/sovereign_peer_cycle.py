"""Local, decentralized peer admission and signed application-message ledger.

This module is deliberately independent of GitHub, hosted services, and any
central membership registry. Each peer verifies and persists its own view.
Discovery and transport authentication alone never create an admission.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

CONSENT_DOMAIN = b"IAOGPT_BILATERAL_CONSENT_V1\\x00"
MESSAGE_DOMAIN = b"IAOGPT_SIGNED_APPLICATION_MESSAGE_V1\\x00"
MAX_LEASE_SECONDS = 30 * 24 * 60 * 60
MAX_MESSAGE_BYTES = 256 * 1024
_ID = re.compile(r"^[A-Za-z0-9:_-]{1,256}$")
_CAP = re.compile(r"^[a-z][a-z0-9_.-]{1,95}$")


def canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def identity(key: Ed25519PrivateKey) -> tuple[str, str]:
    public = key.public_key().public_bytes_raw()
    return hashlib.sha256(public).hexdigest(), public.hex()


def _verify_signature(document: dict[str, Any], public_hex: str,
                      signature_domain: bytes) -> dict[str, Any]:
    if not isinstance(document, dict) or not isinstance(public_hex, str):
        raise ValueError("SOVEREIGN_DOCUMENT_INVALID")
    try:
        public = bytes.fromhex(public_hex)
        signature = bytes.fromhex(document["signature"])
        if len(public) != 32:
            raise ValueError("SOVEREIGN_PUBLIC_KEY_INVALID")
        body = {k: v for k, v in document.items() if k != "signature"}
        Ed25519PublicKey.from_public_bytes(public).verify(
            signature, signature_domain + canonical(body))
        return body
    except (ValueError, KeyError, TypeError, InvalidSignature) as exc:
        raise ValueError("SOVEREIGN_SIGNATURE_INVALID") from exc


def create_consent_offer(
    key: Ed25519PrivateKey, *, sender_peer_id: str, recipient_peer_id: str,
    capabilities: list[str], storage_bytes: int = 0,
    lease_seconds: int = 3600, now: int | None = None,
) -> dict[str, Any]:
    """Create an explicit, scoped and expiring offer; this is not admission."""
    if not _ID.fullmatch(sender_peer_id) or not _ID.fullmatch(recipient_peer_id):
        raise ValueError("SOVEREIGN_PEER_ID_INVALID")
    if sender_peer_id == recipient_peer_id:
        raise ValueError("SOVEREIGN_SELF_ADMISSION_FORBIDDEN")
    if (not isinstance(capabilities, list) or len(capabilities) > 128
            or any(not isinstance(x, str) or not _CAP.fullmatch(x) for x in capabilities)):
        raise ValueError("SOVEREIGN_CAPABILITY_SCOPE_INVALID")
    if (isinstance(storage_bytes, bool) or not isinstance(storage_bytes, int)
            or not 0 <= storage_bytes <= 1_000_000_000_000):
        raise ValueError("SOVEREIGN_STORAGE_QUOTA_INVALID")
    if (isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int)
            or not 60 <= lease_seconds <= MAX_LEASE_SECONDS):
        raise ValueError("SOVEREIGN_LEASE_INVALID")
    node_id, public_hex = identity(key)
    body = {
        "schema": "IAOGPT_BILATERAL_CONSENT_V1", "version": 1,
        "offer_id": secrets.token_hex(16), "nonce": secrets.token_hex(32),
        "sender_node_id": node_id, "sender_public_key": public_hex,
        "sender_peer_id": sender_peer_id, "recipient_peer_id": recipient_peer_id,
        "capabilities": sorted(set(capabilities)), "storage_bytes": storage_bytes,
        "issued_at": int(time.time()) if now is None else int(now),
        "expires_at": (int(time.time()) if now is None else int(now)) + lease_seconds,
    }
    return {**body, "signature": key.sign(CONSENT_DOMAIN + canonical(body)).hex()}


def create_consent_acceptance(
    key: Ed25519PrivateKey, offer: dict[str, Any], *,
    responder_peer_id: str, accepted_capabilities: list[str] | None = None,
    now: int | None = None,
) -> dict[str, Any]:
    """Accept one offer with an explicitly negotiated subset of capabilities."""
    verified = verify_consent_offer(offer, expected_recipient_peer_id=responder_peer_id,
                                    now=now)
    node_id, public_hex = identity(key)
    if accepted_capabilities is None:
        accepted = verified["capabilities"]
    elif (not isinstance(accepted_capabilities, list)
          or len(accepted_capabilities) > 128
          or any(not isinstance(item, str) or not _CAP.fullmatch(item)
                 for item in accepted_capabilities)):
        raise ValueError("SOVEREIGN_ACCEPTED_CAPABILITIES_INVALID")
    else:
        accepted = sorted(set(accepted_capabilities))
    if not set(accepted).issubset(set(verified["capabilities"])):
        raise ValueError("SOVEREIGN_ACCEPTED_CAPABILITIES_OUTSIDE_OFFER")
    body = {
        "schema": "IAOGPT_BILATERAL_CONSENT_ACCEPT_V1", "version": 1,
        "offer_id": verified["offer_id"],
        "offer_digest": hashlib.sha256(canonical(offer)).hexdigest(),
        "responder_node_id": node_id, "responder_public_key": public_hex,
        "responder_peer_id": responder_peer_id,
        "initiator_peer_id": verified["sender_peer_id"],
        "accepted_capabilities": accepted,
        "accepted_storage_bytes": verified["storage_bytes"],
        "accepted_at": int(time.time()) if now is None else int(now),
        "expires_at": verified["expires_at"],
        "accept": True,
    }
    return {**body, "signature": key.sign(CONSENT_DOMAIN + canonical(body)).hex()}


def verify_consent_offer(offer: Any, *, expected_recipient_peer_id: str,
                         now: int | None = None) -> dict[str, Any]:
    if not isinstance(offer, dict):
        raise ValueError("SOVEREIGN_CONSENT_OFFER_INVALID")
    body = _verify_signature(offer, offer.get("sender_public_key"), CONSENT_DOMAIN)
    current = int(time.time()) if now is None else int(now)
    required = {"schema", "version", "offer_id", "nonce", "sender_node_id",
                "sender_public_key", "sender_peer_id", "recipient_peer_id",
                "capabilities", "storage_bytes", "issued_at", "expires_at"}
    if (set(body) != required or body["schema"] != "IAOGPT_BILATERAL_CONSENT_V1"
            or body["version"] != 1
            or body["recipient_peer_id"] != expected_recipient_peer_id
            or not _ID.fullmatch(body["sender_peer_id"])
            or body["sender_peer_id"] == expected_recipient_peer_id
            or hashlib.sha256(bytes.fromhex(body["sender_public_key"])).hexdigest() != body["sender_node_id"]
            or not isinstance(body["offer_id"], str) or not re.fullmatch(r"[0-9a-f]{32}", body["offer_id"])
            or not isinstance(body["nonce"], str) or not re.fullmatch(r"[0-9a-f]{64}", body["nonce"])
            or not isinstance(body["issued_at"], int) or isinstance(body["issued_at"], bool)
            or not isinstance(body["expires_at"], int) or isinstance(body["expires_at"], bool)
            or body["issued_at"] > current + 180 or body["expires_at"] <= current
            or body["expires_at"] - body["issued_at"] > MAX_LEASE_SECONDS
            or not isinstance(body["capabilities"], list)
            or len(body["capabilities"]) > 128
            or any(not isinstance(x, str) or not _CAP.fullmatch(x)
                   for x in body["capabilities"])
            or body["capabilities"] != sorted(set(body["capabilities"]))
            or isinstance(body["storage_bytes"], bool)
            or not isinstance(body["storage_bytes"], int) or body["storage_bytes"] < 0):
        raise ValueError("SOVEREIGN_CONSENT_OFFER_BINDING_INVALID")
    return body


def verify_bilateral_consent(
    offer: Any, acceptance: Any, *, initiator_peer_id: str,
    responder_peer_id: str, now: int | None = None,
) -> dict[str, Any]:
    offered = verify_consent_offer(offer, expected_recipient_peer_id=responder_peer_id, now=now)
    if not isinstance(acceptance, dict):
        raise ValueError("SOVEREIGN_CONSENT_ACCEPTANCE_INVALID")
    body = _verify_signature(acceptance, acceptance.get("responder_public_key"), CONSENT_DOMAIN)
    expected_digest = hashlib.sha256(canonical(offer)).hexdigest()
    current = int(time.time()) if now is None else int(now)
    if (body.get("schema") != "IAOGPT_BILATERAL_CONSENT_ACCEPT_V1"
            or body.get("version") != 1 or body.get("accept") is not True
            or body.get("offer_id") != offered["offer_id"]
            or body.get("offer_digest") != expected_digest
            or body.get("responder_peer_id") != responder_peer_id
            or body.get("initiator_peer_id") != initiator_peer_id
            or not isinstance(body.get("accepted_capabilities"), list)
            or len(body["accepted_capabilities"]) > 128
            or any(not isinstance(item, str) or not _CAP.fullmatch(item)
                   for item in body["accepted_capabilities"])
            or body["accepted_capabilities"] != sorted(set(body["accepted_capabilities"]))
            or not set(body["accepted_capabilities"]).issubset(set(offered["capabilities"]))
            or body.get("accepted_storage_bytes") != offered["storage_bytes"]
            or body.get("expires_at") != offered["expires_at"]
            or not isinstance(body.get("accepted_at"), int)
            or body["accepted_at"] > current + 180
            or body["expires_at"] <= current
            or hashlib.sha256(bytes.fromhex(body["responder_public_key"])).hexdigest() != body["responder_node_id"]):
        raise ValueError("SOVEREIGN_CONSENT_ACCEPTANCE_BINDING_INVALID")
    return {"offer": offered, "acceptance": body,
            "capabilities": offered["capabilities"],
            "storage_bytes": offered["storage_bytes"],
            "expires_at": offered["expires_at"]}


def sign_application_message(
    key: Ed25519PrivateKey, *, sender_peer_id: str, recipient_peer_id: str,
    sequence: int, capability: str, payload: dict[str, Any],
    now: int | None = None, lease_seconds: int = 120,
) -> dict[str, Any]:
    """Sign one bounded application message, bound to both peer IDs and sequence."""
    if (not _ID.fullmatch(sender_peer_id) or not _ID.fullmatch(recipient_peer_id)
            or sender_peer_id == recipient_peer_id):
        raise ValueError("SOVEREIGN_MESSAGE_PEER_BINDING_INVALID")
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise ValueError("SOVEREIGN_MESSAGE_SEQUENCE_INVALID")
    if not isinstance(capability, str) or not _CAP.fullmatch(capability):
        raise ValueError("SOVEREIGN_MESSAGE_CAPABILITY_INVALID")
    if not isinstance(payload, dict):
        raise ValueError("SOVEREIGN_MESSAGE_PAYLOAD_INVALID")
    encoded = canonical(payload)
    if len(encoded) > MAX_MESSAGE_BYTES:
        raise ValueError("SOVEREIGN_MESSAGE_TOO_LARGE")
    current = int(time.time()) if now is None else int(now)
    if not 1 <= lease_seconds <= 600:
        raise ValueError("SOVEREIGN_MESSAGE_LEASE_INVALID")
    node_id, public_hex = identity(key)
    body = {"schema": "IAOGPT_SIGNED_APPLICATION_MESSAGE_V1", "version": 1,
            "message_id": secrets.token_hex(16), "nonce": secrets.token_hex(32),
            "sender_node_id": node_id, "sender_public_key": public_hex,
            "sender_peer_id": sender_peer_id, "recipient_peer_id": recipient_peer_id,
            "sequence": sequence, "capability": capability,
            "payload": payload, "payload_sha256": hashlib.sha256(encoded).hexdigest(),
            "issued_at": current, "expires_at": current + lease_seconds}
    return {**body, "signature": key.sign(MESSAGE_DOMAIN + canonical(body)).hex()}


class SovereignPeerLedger:
    """Per-peer local admission and replay ledger; no shared authority exists."""

    def __init__(self, database: str | Path):
        self.path = Path(database)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS admissions (
                peer_id TEXT PRIMARY KEY, node_id TEXT NOT NULL,
                public_key TEXT NOT NULL, offer_digest TEXT NOT NULL,
                capabilities_json TEXT NOT NULL, storage_bytes INTEGER NOT NULL,
                expires_at INTEGER NOT NULL, status TEXT NOT NULL,
                local_offer_expires_at INTEGER, remote_offer_expires_at INTEGER)""")
            # Existing rows keep their previously accepted remote capability
            # scope. Add the opposite direction without invalidating old ledgers.
            admission_columns = {
                row["name"] for row in db.execute("PRAGMA table_info(admissions)")
            }
            if "granted_capabilities_json" not in admission_columns:
                db.execute(
                    "ALTER TABLE admissions ADD COLUMN granted_capabilities_json "
                    "TEXT NOT NULL DEFAULT '[]'"
                )
            if "local_offer_expires_at" not in admission_columns:
                db.execute("ALTER TABLE admissions ADD COLUMN local_offer_expires_at INTEGER")
            if "remote_offer_expires_at" not in admission_columns:
                db.execute("ALTER TABLE admissions ADD COLUMN remote_offer_expires_at INTEGER")
            # Legacy single-direction leases remain bounded until both sides renew.
            db.execute("UPDATE admissions SET local_offer_expires_at=expires_at "
                       "WHERE local_offer_expires_at IS NULL")
            db.execute("UPDATE admissions SET remote_offer_expires_at=expires_at "
                       "WHERE remote_offer_expires_at IS NULL")
            db.execute("""CREATE TABLE IF NOT EXISTS received_messages (
                sender_peer_id TEXT NOT NULL, message_id TEXT NOT NULL,
                sequence INTEGER NOT NULL, nonce TEXT NOT NULL,
                received_at INTEGER NOT NULL,
                PRIMARY KEY(sender_peer_id, message_id),
                UNIQUE(sender_peer_id, sequence), UNIQUE(sender_peer_id, nonce))""")
            db.execute("""CREATE TABLE IF NOT EXISTS admission_receipts (
                peer_id TEXT NOT NULL, local_peer_id TEXT NOT NULL,
                nonce TEXT NOT NULL, receipt_json TEXT NOT NULL,
                recorded_at INTEGER NOT NULL,
                PRIMARY KEY(peer_id, nonce))""")
            db.execute("""CREATE TABLE IF NOT EXISTS transport_identity_bindings (
                transport_id TEXT NOT NULL,
                transport_peer_id TEXT NOT NULL,
                node_id TEXT NOT NULL,
                public_key TEXT NOT NULL,
                binding_digest TEXT NOT NULL,
                binding_json TEXT NOT NULL,
                issued_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                recorded_at INTEGER NOT NULL,
                PRIMARY KEY(transport_id, transport_peer_id))""")
            db.execute("""CREATE INDEX IF NOT EXISTS transport_identity_by_node
                ON transport_identity_bindings(node_id, expires_at)""")

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def bind_transport_identity(
        self, binding: dict[str, Any], *, now: int | None = None,
    ) -> dict[str, Any]:
        """Persist a signed transport alias without granting federation membership."""
        from omega.transport_identity_binding import verify_transport_identity_binding

        verified = verify_transport_identity_binding(binding, now=now)
        current = int(time.time()) if now is None else int(now)
        with closing(self._connect()) as db, db:
            existing = db.execute(
                """SELECT node_id, public_key FROM transport_identity_bindings
                   WHERE transport_id=? AND transport_peer_id=?""",
                (verified["transport_id"], verified["transport_peer_id"]),
            ).fetchone()
            if existing is not None and (
                existing["node_id"] != verified["node_id"]
                or existing["public_key"] != verified["public_key"]
            ):
                raise ValueError("TRANSPORT_IDENTITY_ALIAS_CONFLICT")
            db.execute(
                """INSERT INTO transport_identity_bindings
                   (transport_id, transport_peer_id, node_id, public_key,
                    binding_digest, binding_json, issued_at, expires_at, recorded_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(transport_id, transport_peer_id) DO UPDATE SET
                   binding_digest=excluded.binding_digest,
                   binding_json=excluded.binding_json,
                   issued_at=excluded.issued_at,
                   expires_at=excluded.expires_at,
                   recorded_at=excluded.recorded_at""",
                (
                    verified["transport_id"], verified["transport_peer_id"],
                    verified["node_id"], verified["public_key"],
                    verified["binding_digest"],
                    json.dumps(binding, sort_keys=True, separators=(",", ":")),
                    verified["issued_at"], verified["expires_at"], current,
                ),
            )
        return {
            "transport_id": verified["transport_id"],
            "transport_peer_id": verified["transport_peer_id"],
            "node_id": verified["node_id"],
            "public_key": verified["public_key"],
            "expires_at": verified["expires_at"],
            "membership_granted": False,
        }

    def resolve_transport_identity(
        self, transport_id: str, transport_peer_id: str, *,
        now: int | None = None,
    ) -> dict[str, Any] | None:
        """Resolve a live transport alias to its canonical Ed25519 node ID."""
        current = int(time.time()) if now is None else int(now)
        with closing(self._connect()) as db:
            row = db.execute(
                """SELECT transport_id, transport_peer_id, node_id, public_key,
                          binding_digest, expires_at
                   FROM transport_identity_bindings
                   WHERE transport_id=? AND transport_peer_id=? AND expires_at>?""",
                (transport_id, transport_peer_id, current),
            ).fetchone()
        return dict(row) if row is not None else None

    def transport_identity_aliases(
        self, node_id: str, *, now: int | None = None,
    ) -> list[dict[str, Any]]:
        """List currently live native transport aliases for one canonical identity."""
        current = int(time.time()) if now is None else int(now)
        with closing(self._connect()) as db:
            rows = db.execute(
                """SELECT transport_id, transport_peer_id, node_id, public_key,
                          binding_digest, expires_at
                   FROM transport_identity_bindings
                   WHERE node_id=? AND expires_at>? ORDER BY transport_id, transport_peer_id""",
                (node_id, current),
            ).fetchall()
        return [dict(row) for row in rows]

    def admit(self, offer: dict[str, Any], acceptance: dict[str, Any], *,
              local_peer_id: str, remote_peer_id: str,
              now: int | None = None) -> dict[str, Any]:
        verified = verify_bilateral_consent(
            offer, acceptance, initiator_peer_id=offer.get("sender_peer_id", ""),
            responder_peer_id=remote_peer_id, now=now)
        if offer["sender_peer_id"] != local_peer_id:
            raise ValueError("SOVEREIGN_LOCAL_PEER_BINDING_INVALID")
        remote = verified["acceptance"]
        digest = hashlib.sha256(canonical(offer)).hexdigest()
        accepted = verified["acceptance"]["accepted_capabilities"]
        with closing(self._connect()) as db, db:
            db.execute("""INSERT INTO admissions
                (peer_id, node_id, public_key, offer_digest, capabilities_json,
                 storage_bytes, expires_at, status, granted_capabilities_json,
                 local_offer_expires_at, remote_offer_expires_at)
                VALUES (?, ?, ?, ?, '[]', 0, ?, 'ADMITTED_SCOPED', ?, ?, ?)
                ON CONFLICT(peer_id) DO UPDATE SET
                node_id=excluded.node_id, public_key=excluded.public_key,
                offer_digest=excluded.offer_digest,
                granted_capabilities_json=excluded.granted_capabilities_json,
                local_offer_expires_at=excluded.local_offer_expires_at,
                expires_at=MIN(excluded.local_offer_expires_at,
                               admissions.remote_offer_expires_at),
                status='ADMITTED_SCOPED'""",
                (remote_peer_id, remote["responder_node_id"], remote["responder_public_key"],
                 digest, verified["expires_at"], json.dumps(accepted),
                 verified["expires_at"], verified["expires_at"]))
        return {"peer_id": remote_peer_id, "node_id": remote["responder_node_id"],
                "status": "ADMITTED_SCOPED", "capabilities": accepted,
                "granted_capabilities": accepted, "storage_bytes": verified["storage_bytes"],
                "expires_at": verified["expires_at"]}

    def admit_remote_offer(self, offer: dict[str, Any], acceptance: dict[str, Any], *,
                           local_peer_id: str, remote_peer_id: str,
                           now: int | None = None) -> dict[str, Any]:
        """Persist the remote peer's offered capabilities after local signed acceptance."""
        verified = verify_bilateral_consent(
            offer, acceptance, initiator_peer_id=remote_peer_id,
            responder_peer_id=local_peer_id, now=now)
        if offer.get("sender_peer_id") != remote_peer_id:
            raise ValueError("SOVEREIGN_REMOTE_PEER_BINDING_INVALID")
        offered = verified["offer"]
        digest = hashlib.sha256(canonical(offer)).hexdigest()
        accepted = verified["acceptance"]["accepted_capabilities"]
        with closing(self._connect()) as db, db:
            db.execute("""INSERT INTO admissions
                (peer_id, node_id, public_key, offer_digest, capabilities_json,
                 storage_bytes, expires_at, status, granted_capabilities_json,
                 local_offer_expires_at, remote_offer_expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'ADMITTED_SCOPED', '[]', ?, ?)
                ON CONFLICT(peer_id) DO UPDATE SET
                node_id=excluded.node_id, public_key=excluded.public_key,
                offer_digest=excluded.offer_digest,
                capabilities_json=excluded.capabilities_json,
                storage_bytes=excluded.storage_bytes,
                remote_offer_expires_at=excluded.remote_offer_expires_at,
                expires_at=MIN(admissions.local_offer_expires_at,
                               excluded.remote_offer_expires_at),
                status='ADMITTED_SCOPED'""",
                (remote_peer_id, offered["sender_node_id"], offered["sender_public_key"],
                 digest, json.dumps(accepted), verified["storage_bytes"],
                 verified["expires_at"], verified["expires_at"], verified["expires_at"]))
        return {"peer_id": remote_peer_id, "node_id": offered["sender_node_id"],
                "status": "ADMITTED_SCOPED", "capabilities": accepted,
                "storage_bytes": verified["storage_bytes"], "expires_at": verified["expires_at"]}

    def record_verified_receipt(self, receipt: dict[str, Any], *,
                                peer_id: str, local_peer_id: str,
                                now: int | None = None) -> None:
        """Persist a receipt only after the transport has verified its Ed25519 signature."""
        if not isinstance(receipt, dict):
            raise ValueError("SOVEREIGN_ADMISSION_RECEIPT_INVALID")
        body = {key: value for key, value in receipt.items() if key != "signature"}
        if (not isinstance(receipt.get("signature"), str)
                or body.get("type") != "sovereign.admission.receipt"
                or body.get("local_peer_id") != peer_id
                or body.get("remote_peer_id") != local_peer_id
                or body.get("status") != "ADMITTED_SCOPED"
                or not isinstance(body.get("timestamp"), int)
                or not isinstance(body.get("nonce"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", body["nonce"])):
            raise ValueError("SOVEREIGN_ADMISSION_RECEIPT_INVALID")
        current = int(time.time()) if now is None else int(now)
        with closing(self._connect()) as db, db:
            admission = db.execute(
                "SELECT public_key, status FROM admissions WHERE peer_id=?",
                (peer_id,),
            ).fetchone()
            if admission is None or admission["status"] != "ADMITTED_SCOPED":
                raise ValueError("SOVEREIGN_ADMISSION_RECEIPT_WITHOUT_ADMISSION")
            try:
                Ed25519PublicKey.from_public_bytes(
                    bytes.fromhex(admission["public_key"])
                ).verify(
                    bytes.fromhex(receipt["signature"]),
                    bytes.fromhex(
                        "49414f4750545f534f5645524549474e5f41444d495353494f4e5f524543454950545f56315c783030"
                    ) + canonical(body),
                )
            except (ValueError, InvalidSignature) as exc:
                raise ValueError("SOVEREIGN_ADMISSION_RECEIPT_SIGNATURE_INVALID") from exc
            db.execute("""INSERT OR IGNORE INTO admission_receipts
                (peer_id, local_peer_id, nonce, receipt_json, recorded_at)
                VALUES (?, ?, ?, ?, ?)""",
                (peer_id, local_peer_id, body["nonce"],
                 json.dumps(receipt, sort_keys=True), current))

    def admitted_peer_ids(self, *, now: int | None = None) -> set[str]:
        """Return locally recorded bilateral members with a currently live lease."""
        current = int(time.time()) if now is None else int(now)
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT peer_id FROM admissions "
                "WHERE status='ADMITTED_SCOPED' AND expires_at>?",
                (current,),
            ).fetchall()
        return {str(row["peer_id"]) for row in rows if row["peer_id"]}

    def expire_leases(self, *, now: int | None = None) -> int:
        """Persist lease expiry as a terminal admission state until renewed."""
        current = int(time.time()) if now is None else int(now)
        with closing(self._connect()) as db, db:
            result = db.execute(
                "UPDATE admissions SET status='EXPIRED' "
                "WHERE status='ADMITTED_SCOPED' AND expires_at<=?", (current,)
            )
            return result.rowcount

    def revoke(self, peer_id: str) -> bool:
        with closing(self._connect()) as db, db:
            result = db.execute("UPDATE admissions SET status='REVOKED' WHERE peer_id=?",
                                (peer_id,))
            return result.rowcount == 1

    def require_admitted(self, peer_id: str, capability: str, *,
                         now: int | None = None,
                         expected_public_key: str | None = None) -> dict[str, Any]:
        """Fail closed unless this exact peer has a live bilateral capability lease."""
        current = int(time.time()) if now is None else int(now)
        if not isinstance(peer_id, str) or not _ID.fullmatch(peer_id):
            raise ValueError("SOVEREIGN_PEER_ID_INVALID")
        if not isinstance(capability, str) or not _CAP.fullmatch(capability):
            raise ValueError("SOVEREIGN_CAPABILITY_SCOPE_INVALID")
        with closing(self._connect()) as db:
            row = db.execute("SELECT * FROM admissions WHERE peer_id=?",
                             (peer_id,)).fetchone()
        if (row is None or row["status"] != "ADMITTED_SCOPED"
                or row["expires_at"] <= current):
            raise ValueError("SOVEREIGN_PEER_NOT_ADMITTED")
        if (expected_public_key is not None
                and row["public_key"] != expected_public_key):
            raise ValueError("SOVEREIGN_PEER_IDENTITY_MISMATCH")
        capabilities = json.loads(row["capabilities_json"])
        if capability not in capabilities:
            raise ValueError("SOVEREIGN_PEER_CAPABILITY_NOT_ADMITTED")
        return {"peer_id": peer_id, "node_id": row["node_id"],
                "public_key": row["public_key"], "capabilities": capabilities,
                "granted_capabilities": json.loads(row["granted_capabilities_json"] or "[]"),
                "storage_bytes": row["storage_bytes"], "expires_at": row["expires_at"]}

    def require_peer_granted(self, peer_id: str, capability: str, *,
                             now: int | None = None,
                             expected_public_key: str | None = None) -> dict[str, Any]:
        """Check a capability this node offered and the remote peer signed as accepted."""
        current = int(time.time()) if now is None else int(now)
        if not isinstance(peer_id, str) or not _ID.fullmatch(peer_id):
            raise ValueError("SOVEREIGN_PEER_ID_INVALID")
        if not isinstance(capability, str) or not _CAP.fullmatch(capability):
            raise ValueError("SOVEREIGN_CAPABILITY_SCOPE_INVALID")
        with closing(self._connect()) as db:
            row = db.execute("SELECT * FROM admissions WHERE peer_id=?",
                             (peer_id,)).fetchone()
        if (row is None or row["status"] != "ADMITTED_SCOPED"
                or row["expires_at"] <= current):
            raise ValueError("SOVEREIGN_PEER_NOT_ADMITTED")
        if (expected_public_key is not None
                and row["public_key"] != expected_public_key):
            raise ValueError("SOVEREIGN_PEER_IDENTITY_MISMATCH")
        granted = json.loads(row["granted_capabilities_json"] or "[]")
        if capability not in granted:
            raise ValueError("SOVEREIGN_LOCAL_CAPABILITY_NOT_GRANTED_TO_PEER")
        return {"peer_id": peer_id, "node_id": row["node_id"],
                "public_key": row["public_key"], "granted_capabilities": granted,
                "expires_at": row["expires_at"]}

    def verify_message(self, message: Any, *, local_peer_id: str,
                       now: int | None = None) -> dict[str, Any]:
        if not isinstance(message, dict):
            raise ValueError("SOVEREIGN_MESSAGE_INVALID")
        body = _verify_signature(message, message.get("sender_public_key"), MESSAGE_DOMAIN)
        current = int(time.time()) if now is None else int(now)
        public_hex = body.get("sender_public_key")
        try:
            public = bytes.fromhex(public_hex)
        except (TypeError, ValueError) as exc:
            raise ValueError("SOVEREIGN_MESSAGE_IDENTITY_INVALID") from exc
        if (body.get("schema") != "IAOGPT_SIGNED_APPLICATION_MESSAGE_V1"
                or body.get("version") != 1
                or hashlib.sha256(public).hexdigest() != body.get("sender_node_id")
                or body.get("recipient_peer_id") != local_peer_id
                or not _ID.fullmatch(body.get("sender_peer_id", ""))
                or not isinstance(body.get("sequence"), int) or isinstance(body.get("sequence"), bool)
                or body["sequence"] < 1
                or not isinstance(body.get("message_id"), str) or not re.fullmatch(r"[0-9a-f]{32}", body["message_id"])
                or not isinstance(body.get("nonce"), str) or not re.fullmatch(r"[0-9a-f]{64}", body["nonce"])
                or not isinstance(body.get("issued_at"), int) or body["issued_at"] > current + 180
                or not isinstance(body.get("expires_at"), int) or body["expires_at"] <= current
                or body["expires_at"] - body["issued_at"] > 600
                or not isinstance(body.get("payload"), dict)
                or hashlib.sha256(canonical(body["payload"])).hexdigest() != body.get("payload_sha256")):
            raise ValueError("SOVEREIGN_MESSAGE_BINDING_INVALID")
        with closing(self._connect()) as db, db:
            admission = db.execute("SELECT * FROM admissions WHERE peer_id=?",
                                   (body["sender_peer_id"],)).fetchone()
            if (admission is None or admission["status"] != "ADMITTED_SCOPED"
                    or admission["expires_at"] <= current
                    or admission["node_id"] != body["sender_node_id"]
                    or admission["public_key"] != public_hex
                    or body["capability"] not in json.loads(admission["capabilities_json"])):
                raise ValueError("SOVEREIGN_MESSAGE_PEER_NOT_ADMITTED")
            try:
                db.execute("""INSERT INTO received_messages VALUES (?, ?, ?, ?, ?)""",
                           (body["sender_peer_id"], body["message_id"], body["sequence"],
                            body["nonce"], current))
            except sqlite3.IntegrityError as exc:
                raise ValueError("SOVEREIGN_MESSAGE_REPLAY_OR_SEQUENCE_REUSE") from exc
        return body
