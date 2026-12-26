"""Persistent, peer-bound runtime for locally approved declarative protocol bridges.

Plans are staged disabled and bound to the authenticated libp2p peer identity.
Only explicit local activation enables dispatch. Bridged messages are stored in
an idempotent SQLite inbox; no remote code is loaded or executed.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from pathlib import Path
from typing import Any

from omega.peer_protocol_bridge import dispatch_bridged_peer_message, translate_peer_message
from omega.peer_protocol_detection import detect_peer_wire_profile


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


class PeerProtocolBridgeRuntime:
    """Durable bridge-plan registry and inbox for authenticated libp2p peers."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS peer_wire_profiles (
                    peer_id TEXT NOT NULL,
                    peer_public_key TEXT NOT NULL,
                    profile_sha256 TEXT NOT NULL,
                    profile_json TEXT NOT NULL,
                    observed_at INTEGER NOT NULL,
                    PRIMARY KEY(peer_id, profile_sha256)
                );
                CREATE INDEX IF NOT EXISTS peer_wire_profiles_peer_observed
                    ON peer_wire_profiles(peer_id, observed_at);
                CREATE TABLE IF NOT EXISTS bridge_plans (
                    peer_id TEXT NOT NULL,
                    peer_public_key TEXT NOT NULL,
                    plan_digest TEXT NOT NULL,
                    plan_json TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL,
                    PRIMARY KEY(peer_id, plan_digest)
                );
                CREATE INDEX IF NOT EXISTS bridge_plans_peer_enabled
                    ON bridge_plans(peer_id, enabled);
                CREATE TABLE IF NOT EXISTS bridge_inbox (
                    message_id TEXT PRIMARY KEY,
                    peer_id TEXT NOT NULL,
                    plan_digest TEXT NOT NULL,
                    capability TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    received_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS bridge_inbox_peer_received
                    ON bridge_inbox(peer_id, received_at);
            """)

    def _connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        return db

    def record_authenticated_wire_profile(
        self,
        peer_id: str,
        peer_public_key: bytes,
        probe: bytes,
        *,
        content_type: str | None = None,
        alpn_protocol: str | None = None,
        negotiated_protocols: list[str] | tuple[str, ...] | None = None,
    ) -> dict[str, Any]:
        """Persist a bounded wire profile after the caller authenticates the peer.

        This records observations only. It cannot admit a peer, activate an
        adapter, or grant a capability.
        """
        if (not isinstance(peer_id, str) or not peer_id
                or not isinstance(peer_public_key, bytes) or len(peer_public_key) != 32):
            raise ValueError("PEER_BRIDGE_IDENTITY_INVALID")
        profile = detect_peer_wire_profile(
            probe,
            content_type=content_type,
            alpn_protocol=alpn_protocol,
            negotiated_protocols=negotiated_protocols,
        )
        canonical_profile = _canonical(profile)
        digest = hashlib.sha256(canonical_profile).hexdigest()
        observed_at = int(time.time())
        with self._connect() as db:
            db.execute("""
                INSERT OR IGNORE INTO peer_wire_profiles
                    (peer_id, peer_public_key, profile_sha256, profile_json, observed_at)
                VALUES (?, ?, ?, ?, ?)
            """, (peer_id, peer_public_key.hex(), digest,
                  canonical_profile.decode("utf-8"), observed_at))
        return {
            "status": "WIRE_PROFILE_RECORDED",
            "peer_id": peer_id,
            "profile_sha256": digest,
            "profile": profile,
            "membership_granted": False,
            "capabilities_granted": [],
        }

    def peer_wire_profiles(self, peer_id: str) -> list[dict[str, Any]]:
        """Return persisted profiles for a peer without granting trust."""
        with self._connect() as db:
            rows = db.execute("""
                SELECT profile_json, profile_sha256, observed_at
                FROM peer_wire_profiles WHERE peer_id=?
                ORDER BY observed_at DESC
            """, (peer_id,)).fetchall()
        return [
            {
                "profile": json.loads(row["profile_json"]),
                "profile_sha256": row["profile_sha256"],
                "observed_at": row["observed_at"],
            }
            for row in rows
        ]

    def stage_plan(self, peer_id: str, peer_public_key: str,
                   plan: dict[str, Any]) -> dict[str, Any]:
        """Persist a validated plan disabled; caller must explicitly activate it."""
        if (not isinstance(peer_id, str) or not peer_id
                or not isinstance(peer_public_key, str)
                or len(peer_public_key) != 64):
            raise ValueError("PEER_BRIDGE_IDENTITY_INVALID")
        try:
            bytes.fromhex(peer_public_key)
        except ValueError as exc:
            raise ValueError("PEER_BRIDGE_IDENTITY_INVALID") from exc
        if not isinstance(plan, dict) or plan.get("schema") != "IAOGPT_PEER_BRIDGE_PLAN_V1":
            raise ValueError("PEER_BRIDGE_PLAN_INVALID")
        digest = plan.get("plan_digest")
        # Validate digest, schema, field map and policy through the same parser
        # used for live messages, without enabling or executing the plan.
        probe = {field: None for field in plan.get("required_peer_fields", [])}
        if plan.get("peer_protocol") == "jsonrpc2":
            message = {"jsonrpc": "2.0", "method": plan.get("peer_message_type"),
                       "params": probe}
        else:
            message = {"protocol": plan.get("peer_protocol"),
                       "type": plan.get("peer_message_type"), "payload": probe}
        try:
            translate_peer_message(plan, message)
        except ValueError as exc:
            if str(exc) not in {"PEER_BRIDGE_REQUIRED_FIELDS_MISSING"}:
                # A plan with required fields mapped to null is still valid;
                # all other parser failures indicate malformed/tampered policy.
                raise
        if not isinstance(digest, str) or len(digest) != 64:
            raise ValueError("PEER_BRIDGE_PLAN_INVALID")
        with self._connect() as db:
            db.execute("""
                INSERT INTO bridge_plans
                    (peer_id, peer_public_key, plan_digest, plan_json, enabled, updated_at)
                VALUES (?, ?, ?, ?, 0, ?)
                ON CONFLICT(peer_id, plan_digest) DO UPDATE SET
                    peer_public_key=excluded.peer_public_key,
                    plan_json=excluded.plan_json, enabled=0,
                    updated_at=excluded.updated_at
            """, (peer_id, peer_public_key, digest,
                  _canonical(plan).decode("utf-8"), int(time.time())))
        return {"status": "STAGED_DISABLED", "peer_id": peer_id,
                "plan_digest": digest, "enabled": False}

    def accept_remote_plan(self, peer_id: str, peer_public_key: str,
                           plan: dict[str, Any], *, auto_accept: bool = False) -> dict[str, Any]:
        """Stage a peer-bound declarative plan; activate only under local opt-in."""
        if plan.get("iaogpt_capability") != "federation.message":
            raise ValueError("PEER_BRIDGE_CAPABILITY_NOT_SUPPORTED")
        staged = self.stage_plan(peer_id, peer_public_key, plan)
        if not auto_accept:
            return staged
        activated = self.activate_plan(
            peer_id, staged["plan_digest"], expected_public_key=peer_public_key,
        )
        return {**activated, "status": "AUTO_ACCEPTED_LOCAL_POLICY"}

    def activate_plan(self, peer_id: str, plan_digest: str, *,
                      expected_public_key: str) -> dict[str, Any]:
        """Enable one staged plan only for its pinned authenticated peer key."""
        with self._connect() as db:
            row = db.execute("""
                SELECT peer_public_key FROM bridge_plans
                WHERE peer_id=? AND plan_digest=?
            """, (peer_id, plan_digest)).fetchone()
            if row is None:
                raise ValueError("PEER_BRIDGE_PLAN_NOT_FOUND")
            if row["peer_public_key"] != expected_public_key:
                raise ValueError("PEER_BRIDGE_PEER_KEY_MISMATCH")
            db.execute("""
                UPDATE bridge_plans SET enabled=1, updated_at=?
                WHERE peer_id=? AND plan_digest=?
            """, (int(time.time()), peer_id, plan_digest))
        return {"status": "ACTIVE", "peer_id": peer_id,
                "plan_digest": plan_digest, "enabled": True}

    def revoke_plan(self, peer_id: str, plan_digest: str) -> None:
        with self._connect() as db:
            db.execute("""
                UPDATE bridge_plans SET enabled=0, updated_at=?
                WHERE peer_id=? AND plan_digest=?
            """, (int(time.time()), peer_id, plan_digest))

    def _active_plan(self, peer_id: str, peer_public_key: str) -> dict[str, Any]:
        with self._connect() as db:
            rows = db.execute("""
                SELECT plan_json FROM bridge_plans
                WHERE peer_id=? AND peer_public_key=? AND enabled=1
                ORDER BY updated_at DESC
            """, (peer_id, peer_public_key)).fetchall()
        if len(rows) != 1:
            raise ValueError("PEER_BRIDGE_ACTIVE_PLAN_AMBIGUOUS_OR_MISSING")
        return json.loads(rows[0]["plan_json"])

    def _store_message(self, peer_id: str, plan: dict[str, Any],
                       payload: dict[str, Any]) -> dict[str, Any]:
        payload_bytes = _canonical(payload)
        payload_hash = hashlib.sha256(payload_bytes).hexdigest()
        message_id = hashlib.sha256(
            (peer_id + ":" + plan["plan_digest"] + ":" + payload_hash).encode()
        ).hexdigest()
        received_at = int(time.time())
        with self._connect() as db:
            db.execute("""
                INSERT OR IGNORE INTO bridge_inbox
                    (message_id, peer_id, plan_digest, capability, payload_json,
                     payload_sha256, received_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (message_id, peer_id, plan["plan_digest"],
                  plan["iaogpt_capability"], payload_bytes.decode("utf-8"),
                  payload_hash, received_at))
            row = db.execute("""
                SELECT received_at FROM bridge_inbox WHERE message_id=?
            """, (message_id,)).fetchone()
        return {"message_id": message_id, "payload_sha256": payload_hash,
                "received_at": row["received_at"], "persisted": True}

    def dispatch(self, peer_id: str, peer_public_key: bytes,
                 message: dict[str, Any], *, ledger: Any) -> dict[str, Any]:
        """Translate and persist a message only after bilateral capability admission."""
        public_hex = peer_public_key.hex()
        plan = self._active_plan(peer_id, public_hex)
        capability = plan.get("iaogpt_capability")
        if capability != "federation.message":
            raise ValueError("PEER_BRIDGE_LOCAL_HANDLER_UNAVAILABLE")
        result = dispatch_bridged_peer_message(
            plan, message, peer_id=peer_id, peer_public_key=peer_public_key,
            ledger=ledger,
            local_handlers={"federation.message":
                            lambda payload: self._store_message(peer_id, plan, payload)},
        )
        return result

    def inbox_count(self, peer_id: str | None = None) -> int:
        with self._connect() as db:
            if peer_id is None:
                row = db.execute("SELECT COUNT(*) AS n FROM bridge_inbox").fetchone()
            else:
                row = db.execute(
                    "SELECT COUNT(*) AS n FROM bridge_inbox WHERE peer_id=?", (peer_id,)
                ).fetchone()
        return int(row["n"])
