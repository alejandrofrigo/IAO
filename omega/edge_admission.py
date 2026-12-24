"""Consent-bound, decentralized admission registry for IAOGPT edge nodes.

A valid signed offer is the node's explicit opt-in. Admission is local to each
peer: no central authority is required. This module never executes peer code.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
import time
from pathlib import Path
from contextlib import closing
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SCHEMA = "iaogpt-edge-resource-offer"
VERSION = 1
DOMAIN = b"IAOGPT_EDGE_RESOURCE_OFFER_V1\x00"
MAX_LEASE_SECONDS = 7 * 24 * 60 * 60
MAX_STORAGE_BYTES = 1 << 40
MAX_MEMORY_BYTES = 1 << 40
MAX_BANDWIDTH_BPS = 10_000_000_000
MAX_CPU_PERCENT = 100
_ID = re.compile(r"^[a-f0-9]{64}$")


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _node_id(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()


def create_resource_offer(
    key: Ed25519PrivateKey,
    *,
    role: str = "storage",
    storage_bytes: int = 0,
    memory_bytes: int = 0,
    cpu_percent: int = 0,
    bandwidth_bps: int = 0,
    battery_min_percent: int = 30,
    battery_opt_in: bool = False,
    consent: bool = False,
    compute_opt_in: bool = False,
    lease_seconds: int = 3600,
    now: int | None = None,
) -> dict[str, Any]:
    """Create a signed, bounded offer; defaults are intentionally non-participating."""
    values = (storage_bytes, memory_bytes, cpu_percent, bandwidth_bps, battery_min_percent, lease_seconds)
    if any(not isinstance(v, int) or isinstance(v, bool) for v in values):
        raise ValueError("EDGE_OFFER_RESOURCE_TYPES_INVALID")
    if not isinstance(battery_opt_in, bool):
        raise ValueError("EDGE_OFFER_BATTERY_OPT_IN_INVALID")
    if role not in {"storage", "compute", "hybrid"}:
        raise ValueError("EDGE_OFFER_ROLE_INVALID")
    if not 0 <= storage_bytes <= MAX_STORAGE_BYTES or not 0 <= memory_bytes <= MAX_MEMORY_BYTES:
        raise ValueError("EDGE_OFFER_MEMORY_OR_STORAGE_INVALID")
    if not 0 <= cpu_percent <= MAX_CPU_PERCENT or not 0 <= bandwidth_bps <= MAX_BANDWIDTH_BPS:
        raise ValueError("EDGE_OFFER_CPU_OR_BANDWIDTH_INVALID")
    if not 0 <= battery_min_percent <= 100 or not 60 <= lease_seconds <= MAX_LEASE_SECONDS:
        raise ValueError("EDGE_OFFER_LIMIT_INVALID")
    if consent is not True:
        raise ValueError("EDGE_OFFER_EXPLICIT_CONSENT_REQUIRED")
    if role in {"compute", "hybrid"} and compute_opt_in is not True:
        raise ValueError("EDGE_COMPUTE_OPT_IN_REQUIRED")
    if role == "storage" and compute_opt_in:
        raise ValueError("EDGE_STORAGE_ROLE_CANNOT_COMPUTE")
    if role == "storage" and (cpu_percent or memory_bytes):
        raise ValueError("EDGE_STORAGE_ROLE_RESOURCE_SCOPE_INVALID")
    if role in {"compute", "hybrid"} and (cpu_percent < 1 or memory_bytes < 1):
        raise ValueError("EDGE_COMPUTE_RESOURCES_REQUIRED")

    public = key.public_key().public_bytes_raw()
    issued = int(time.time()) if now is None else int(now)
    body = {
        "schema": SCHEMA, "version": VERSION,
        "node_id": _node_id(public), "public_key": public.hex(),
        "role": role, "storage_bytes": storage_bytes,
        "memory_bytes": memory_bytes, "cpu_percent": cpu_percent,
        "bandwidth_bps": bandwidth_bps, "battery_min_percent": battery_min_percent,
        "battery_opt_in": battery_opt_in, "consent": True, "compute_opt_in": compute_opt_in,
        "issued_at": issued, "expires_at": issued + lease_seconds,
        "nonce": secrets.token_hex(32),
        "remote_code_execution": False, "private_data_access": False,
    }
    return {**body, "signature": key.sign(DOMAIN + _canonical(body)).hex()}


def verify_resource_offer(offer: Any, *, now: int | None = None) -> dict[str, Any]:
    """Verify signed consent, resource ceilings, identity, nonce and lease."""
    if not isinstance(offer, dict):
        return {"ok": False, "error": "EDGE_OFFER_INVALID"}
    required = {
        "schema", "version", "node_id", "public_key", "role", "storage_bytes",
        "memory_bytes", "cpu_percent", "bandwidth_bps", "battery_min_percent",
        "consent", "compute_opt_in", "issued_at", "expires_at", "nonce",
        "remote_code_execution", "private_data_access", "signature",
    }
    required_with_battery = required | {"battery_opt_in"}
    if set(offer) not in (required, required_with_battery):
        return {"ok": False, "error": "EDGE_OFFER_FIELDS_INVALID"}
    try:
        public = bytes.fromhex(offer["public_key"])
        signature = bytes.fromhex(offer["signature"])
        if len(public) != 32 or _node_id(public) != offer["node_id"]:
            return {"ok": False, "error": "EDGE_OFFER_IDENTITY_INVALID"}
        body = {k: v for k, v in offer.items() if k != "signature"}
        Ed25519PublicKey.from_public_bytes(public).verify(signature, DOMAIN + _canonical(body))
        ints = ("storage_bytes", "memory_bytes", "cpu_percent", "bandwidth_bps",
                "battery_min_percent", "issued_at", "expires_at")
        if any(not isinstance(offer[k], int) or isinstance(offer[k], bool) for k in ints):
            return {"ok": False, "error": "EDGE_OFFER_RESOURCE_TYPES_INVALID"}
        current = int(time.time()) if now is None else int(now)
        battery_opt_in = offer.get("battery_opt_in", False)
        if not isinstance(battery_opt_in, bool):
            return {"ok": False, "error": "EDGE_OFFER_BATTERY_OPT_IN_INVALID"}
        if (offer["schema"] != SCHEMA or offer["version"] != VERSION
                or offer["consent"] is not True
                or offer["remote_code_execution"] is not False
                or offer["private_data_access"] is not False
                or offer["role"] not in {"storage", "compute", "hybrid"}
                or not isinstance(offer["compute_opt_in"], bool)
                or offer["storage_bytes"] < 0 or offer["storage_bytes"] > MAX_STORAGE_BYTES
                or offer["memory_bytes"] < 0 or offer["memory_bytes"] > MAX_MEMORY_BYTES
                or not 0 <= offer["cpu_percent"] <= MAX_CPU_PERCENT
                or not 0 <= offer["bandwidth_bps"] <= MAX_BANDWIDTH_BPS
                or not 0 <= offer["battery_min_percent"] <= 100
                or offer["expires_at"] <= current
                or offer["issued_at"] > current + 60
                or not 60 <= offer["expires_at"] - offer["issued_at"] <= MAX_LEASE_SECONDS
                or not isinstance(offer["nonce"], str) or not re.fullmatch(r"[a-f0-9]{64}", offer["nonce"])):
            return {"ok": False, "error": "EDGE_OFFER_POLICY_INVALID"}
        if offer["role"] in {"compute", "hybrid"} and (
            offer["compute_opt_in"] is not True or offer["cpu_percent"] < 1 or offer["memory_bytes"] < 1
        ):
            return {"ok": False, "error": "EDGE_COMPUTE_OPT_IN_REQUIRED"}
        if offer["role"] == "storage" and (
            offer["compute_opt_in"] or offer["cpu_percent"] or offer["memory_bytes"]
        ):
            return {"ok": False, "error": "EDGE_STORAGE_SCOPE_INVALID"}
    except (ValueError, TypeError, KeyError, InvalidSignature):
        return {"ok": False, "error": "EDGE_OFFER_SIGNATURE_INVALID"}
    return {
        "ok": True, "node_id": offer["node_id"], "role": offer["role"],
        "status": "CRYPTOGRAPHICALLY_VERIFIED", "lease_expires_at": offer["expires_at"],
        "granted_resources": {
            "storage_bytes": offer["storage_bytes"], "memory_bytes": offer["memory_bytes"],
            "cpu_percent": offer["cpu_percent"], "bandwidth_bps": offer["bandwidth_bps"],
            "battery_min_percent": offer["battery_min_percent"],
            "battery_opt_in": battery_opt_in,
            "network_opt_in": offer["bandwidth_bps"] > 0,
        },
        "compute_opt_in": offer["compute_opt_in"],
    }


class EdgeAdmissionRegistry:
    """Persistent local admission, replay prevention, lease expiry and revocation."""

    def __init__(self, database: str | Path):
        self.database = str(database)
        Path(self.database).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS edge_nodes (
                node_id TEXT PRIMARY KEY, public_key TEXT NOT NULL, role TEXT NOT NULL,
                offer_json TEXT NOT NULL, status TEXT NOT NULL,
                admitted_at INTEGER NOT NULL, lease_expires_at INTEGER NOT NULL,
                last_nonce TEXT NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS edge_nonces (
                node_id TEXT NOT NULL, nonce TEXT NOT NULL, seen_at INTEGER NOT NULL,
                PRIMARY KEY(node_id, nonce)
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS local_resource_offer_state (
                peer_id TEXT PRIMARY KEY, last_attempt_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL, status TEXT NOT NULL
            )""")

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.database, timeout=15, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        return db

    def admit(self, offer: Any, *, now: int | None = None) -> dict[str, Any]:
        checked = verify_resource_offer(offer, now=now)
        if not checked.get("ok"):
            raise ValueError(checked["error"])
        current = int(time.time()) if now is None else int(now)
        with closing(self._connect()) as db, db:
            db.execute("DELETE FROM edge_nonces WHERE seen_at < ?", (current - MAX_LEASE_SECONDS,))
            try:
                db.execute("INSERT INTO edge_nonces VALUES (?, ?, ?)",
                           (offer["node_id"], offer["nonce"], current))
            except sqlite3.IntegrityError:
                raise ValueError("EDGE_OFFER_REPLAY_REJECTED") from None
            db.execute("""INSERT INTO edge_nodes
                (node_id, public_key, role, offer_json, status, admitted_at, lease_expires_at, last_nonce)
                VALUES (?, ?, ?, ?, 'ACTIVE_LIMITED', ?, ?, ?)
                ON CONFLICT(node_id) DO UPDATE SET
                public_key=excluded.public_key, role=excluded.role,
                offer_json=excluded.offer_json, status='ACTIVE_LIMITED',
                admitted_at=excluded.admitted_at, lease_expires_at=excluded.lease_expires_at,
                last_nonce=excluded.last_nonce""",
                (offer["node_id"], offer["public_key"], offer["role"],
                 json.dumps(offer, sort_keys=True), current, offer["expires_at"], offer["nonce"]))
        return {"node_id": offer["node_id"], "status": "ACTIVE_LIMITED",
                "lease_expires_at": offer["expires_at"], "role": offer["role"]}

    def resource_offer_due(
        self, peer_id: str, *, now: int | None = None,
        refresh_before: int = 3600, retry_after: int = 900,
    ) -> bool:
        """Refresh a signed local storage offer without flooding peers each cycle."""
        if (not isinstance(peer_id, str) or not 1 <= len(peer_id) <= 256
                or any(not (char.isalnum() or char in ":_-." ) for char in peer_id)
                or not isinstance(refresh_before, int) or isinstance(refresh_before, bool)
                or refresh_before < 0 or not isinstance(retry_after, int)
                or isinstance(retry_after, bool) or retry_after < 1):
            raise ValueError("EDGE_LOCAL_OFFER_REFRESH_REQUEST_INVALID")
        current = int(time.time()) if now is None else int(now)
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT last_attempt_at, expires_at, status FROM local_resource_offer_state WHERE peer_id=?",
                (peer_id,),
            ).fetchone()
        if row is None:
            return True
        if row["status"] != "ACTIVE_LIMITED":
            return current - int(row["last_attempt_at"]) >= retry_after
        return int(row["expires_at"]) <= current + refresh_before

    def record_resource_offer_attempt(
        self, peer_id: str, *, status: str, expires_at: int,
        now: int | None = None,
    ) -> None:
        """Persist success or bounded retry timing for an outbound resource offer."""
        if (not isinstance(peer_id, str) or not 1 <= len(peer_id) <= 256
                or any(not (char.isalnum() or char in ":_-." ) for char in peer_id)
                or status not in {"ACTIVE_LIMITED", "RETRYABLE_FAILURE"}
                or not isinstance(expires_at, int) or isinstance(expires_at, bool)
                or expires_at < 0):
            raise ValueError("EDGE_LOCAL_OFFER_STATE_INVALID")
        current = int(time.time()) if now is None else int(now)
        with closing(self._connect()) as db, db:
            db.execute("""INSERT INTO local_resource_offer_state
                (peer_id, last_attempt_at, expires_at, status)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(peer_id) DO UPDATE SET
                last_attempt_at=excluded.last_attempt_at,
                expires_at=excluded.expires_at, status=excluded.status""",
                (peer_id, current, expires_at, status))

    def revoke(self, node_id: str) -> bool:
        if not isinstance(node_id, str) or not _ID.fullmatch(node_id):
            raise ValueError("EDGE_NODE_ID_INVALID")
        with closing(self._connect()) as db, db:
            result = db.execute(
                "UPDATE edge_nodes SET status='REVOKED' WHERE node_id=?", (node_id,))
            return result.rowcount == 1

    def get(self, node_id: str, *, now: int | None = None) -> dict[str, Any] | None:
        current = int(time.time()) if now is None else int(now)
        with closing(self._connect()) as db, db:
            row = db.execute("SELECT * FROM edge_nodes WHERE node_id=?", (node_id,)).fetchone()
        if row is None:
            return None
        status = row["status"]
        if status == "ACTIVE_LIMITED" and row["lease_expires_at"] <= current:
            status = "EXPIRED"
        offer = json.loads(row["offer_json"])
        return {"node_id": row["node_id"], "role": row["role"], "status": status,
                "lease_expires_at": row["lease_expires_at"],
                "granted_resources": verify_resource_offer(offer, now=min(current, row["lease_expires_at"] - 1)).get("granted_resources", {})}
