"""Push receiver for resources explicitly shared by the trusted GPT authority.

The receiver accepts only root-signed catalogs. It never discovers resources,
creates trust from a resource's self-asserted key, executes remote code, or
grants capabilities merely because a catalog was accepted.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import time
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SCHEMA = "iao-gpt-shared-resources"
VERSION = 1
MAX_LEASE = 24 * 60 * 60
MAX_RESOURCES = 500
ALLOWED_CAPABILITIES = {"chat.completions", "models.list", "knowledge.search"}
ALLOWED_KINDS = {"api_endpoint", "node", "service"}


def _canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _root_key(value: str) -> bytes:
    try:
        key = bytes.fromhex(value)
    except (TypeError, ValueError):
        raise ValueError("GPT_SHARE_TRUST_ROOT_NOT_CONFIGURED")
    if len(key) != 32:
        raise ValueError("GPT_SHARE_TRUST_ROOT_INVALID")
    return key


def verify_share_catalog(catalog: object, trusted_root_hex: str, *, now: int | None = None) -> dict:
    """Verify a catalog signed by the configured GPT sharing authority key."""
    def fail(code: str) -> dict:
        return {"ok": False, "error": code}

    if not isinstance(catalog, dict):
        return fail("GPT_SHARE_CATALOG_INVALID")
    required = {"schema", "version", "issuer_id", "sequence", "issued_at",
                "expires_at", "resources", "revocations", "signature"}
    if set(catalog) != required:
        return fail("GPT_SHARE_FIELDS_INVALID")
    if catalog.get("schema") != SCHEMA or catalog.get("version") != VERSION:
        return fail("GPT_SHARE_VERSION_UNSUPPORTED")
    try:
        root = _root_key(trusted_root_hex)
    except ValueError as exc:
        return fail(str(exc))
    root_id = hashlib.sha256(root).hexdigest()
    if catalog.get("issuer_id") != root_id:
        return fail("GPT_SHARE_ISSUER_MISMATCH")
    sequence = catalog.get("sequence")
    issued, expires = catalog.get("issued_at"), catalog.get("expires_at")
    if any(not isinstance(x, int) or isinstance(x, bool) for x in (sequence, issued, expires)):
        return fail("GPT_SHARE_TIME_OR_SEQUENCE_INVALID")
    if sequence < 1 or expires <= issued or expires - issued > MAX_LEASE:
        return fail("GPT_SHARE_LEASE_INVALID")
    current = int(time.time()) if now is None else int(now)
    if issued > current + 60:
        return fail("GPT_SHARE_FROM_FUTURE")
    if expires <= current:
        return fail("GPT_SHARE_EXPIRED")
    resources, revocations = catalog.get("resources"), catalog.get("revocations")
    if not isinstance(resources, list) or len(resources) > MAX_RESOURCES or not isinstance(revocations, list):
        return fail("GPT_SHARE_RESOURCES_INVALID")
    seen = set()
    for item in resources:
        if not isinstance(item, dict) or set(item) != {"resource_id", "kind", "endpoint", "capabilities", "consent"}:
            return fail("GPT_SHARE_RESOURCE_INVALID")
        rid, kind, endpoint, caps = item["resource_id"], item["kind"], item["endpoint"], item["capabilities"]
        if not isinstance(rid, str) or not 1 <= len(rid) <= 128 or rid in seen:
            return fail("GPT_SHARE_RESOURCE_ID_INVALID")
        seen.add(rid)
        parsed = urlsplit(endpoint) if isinstance(endpoint, str) else None
        if (item["kind"] not in ALLOWED_KINDS or parsed is None or parsed.scheme != "https"
                or not parsed.hostname or parsed.username or parsed.password or parsed.fragment):
            return fail("GPT_SHARE_RESOURCE_ENDPOINT_INVALID")
        if item["consent"] is not True:
            return fail("GPT_SHARE_CONSENT_REQUIRED")
        if (not isinstance(caps, list) or not caps
                or any(not isinstance(c, str) or c not in ALLOWED_CAPABILITIES for c in caps)
                or caps != sorted(set(caps))):
            return fail("GPT_SHARE_CAPABILITIES_INVALID")
    if (len(revocations) > MAX_RESOURCES
            or any(not isinstance(x, str) or not 1 <= len(x) <= 128 for x in revocations)
            or len(set(revocations)) != len(revocations)):
        return fail("GPT_SHARE_REVOCATIONS_INVALID")
    body = {k: v for k, v in catalog.items() if k != "signature"}
    try:
        signature = base64.b64decode(catalog["signature"], validate=True)
        Ed25519PublicKey.from_public_bytes(root).verify(signature, _canonical(body))
    except (ValueError, TypeError, InvalidSignature):
        return fail("GPT_SHARE_SIGNATURE_INVALID")
    return {"ok": True, "issuer_id": root_id, "sequence": sequence,
            "resources": resources, "revocations": revocations,
            "expires_at": expires, "status": "VERIFIED_GPT_SHARE"}


class GPTShareRegistry:
    """Durable, replay-resistant inventory for resources pushed by GPT."""

    def __init__(self, database: str | Path, trusted_root_hex: str):
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self.trusted_root_hex = trusted_root_hex
        # Fail closed during construction if no legitimate root is configured.
        _root_key(trusted_root_hex)
        with self._connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS gpt_share_meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL)")
            db.execute("INSERT OR IGNORE INTO gpt_share_meta(key,value) VALUES('sequence',0)")
            db.execute("""CREATE TABLE IF NOT EXISTS gpt_shared_resources (
                resource_id TEXT PRIMARY KEY, kind TEXT NOT NULL, endpoint TEXT NOT NULL,
                capabilities_json TEXT NOT NULL, status TEXT NOT NULL, catalog_sequence INTEGER NOT NULL,
                lease_expires_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS gpt_share_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL,
                catalog_sequence INTEGER NOT NULL, resource_id TEXT NOT NULL, created_at INTEGER NOT NULL)""")

    def _connect(self):
        db = sqlite3.connect(self.database, timeout=10, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        return db

    def accept(self, catalog: object, *, now: int | None = None) -> dict:
        verified = verify_share_catalog(catalog, self.trusted_root_hex, now=now)
        if not verified["ok"]:
            return verified
        current = int(time.time()) if now is None else int(now)
        try:
            with self._connect() as db:
                # Lock before reading the sequence to serialize concurrent pushes.
                db.execute("BEGIN IMMEDIATE")
                previous = db.execute("SELECT value FROM gpt_share_meta WHERE key='sequence'").fetchone()["value"]
                if verified["sequence"] <= previous:
                    return {"ok": False, "error": "GPT_SHARE_REPLAY_OR_STALE_SEQUENCE",
                            "last_sequence": previous}
                for item in verified["resources"]:
                    db.execute("""INSERT INTO gpt_shared_resources
                        (resource_id,kind,endpoint,capabilities_json,status,catalog_sequence,lease_expires_at,updated_at)
                        VALUES(?,?,?,?,?,?,?,?)
                        ON CONFLICT(resource_id) DO UPDATE SET kind=excluded.kind, endpoint=excluded.endpoint,
                        capabilities_json=excluded.capabilities_json, status='SHARED_BY_GPT',
                        catalog_sequence=excluded.catalog_sequence, lease_expires_at=excluded.lease_expires_at,
                        updated_at=excluded.updated_at""",
                        (item["resource_id"], item["kind"], item["endpoint"],
                         json.dumps(item["capabilities"]), "SHARED_BY_GPT",
                         verified["sequence"], verified["expires_at"], current))
                    db.execute("INSERT INTO gpt_share_events(event,catalog_sequence,resource_id,created_at) VALUES(?,?,?,?)",
                               ("RESOURCE_SHARED", verified["sequence"], item["resource_id"], current))
                for rid in verified["revocations"]:
                    db.execute("UPDATE gpt_shared_resources SET status='REVOKED',catalog_sequence=?,updated_at=? WHERE resource_id=?",
                               (verified["sequence"], current, rid))
                    db.execute("INSERT INTO gpt_share_events(event,catalog_sequence,resource_id,created_at) VALUES(?,?,?,?)",
                               ("RESOURCE_REVOKED", verified["sequence"], rid, current))
                # Expired resources are never returned as usable, even if not yet pruned.
                db.execute("UPDATE gpt_shared_resources SET status='EXPIRED' WHERE status='SHARED_BY_GPT' AND lease_expires_at<=?",
                           (current,))
                db.execute("UPDATE gpt_share_meta SET value=? WHERE key='sequence'", (verified["sequence"],))
        except sqlite3.Error:
            return {"ok": False, "error": "GPT_SHARE_STORAGE_FAILURE"}
        return {"ok": True, "status": "GPT_SHARE_CATALOG_ACCEPTED",
                "sequence": verified["sequence"], "shared_count": len(verified["resources"]),
                "revoked_count": len(verified["revocations"]),
                "permissions_granted": False, "remote_code_execution": False}

    def status(self, *, now: int | None = None) -> dict:
        current = int(time.time()) if now is None else int(now)
        with self._connect() as db:
            rows = db.execute("SELECT resource_id,kind,endpoint,capabilities_json,status,lease_expires_at "
                              "FROM gpt_shared_resources ORDER BY resource_id").fetchall()
            last = db.execute("SELECT value FROM gpt_share_meta WHERE key='sequence'").fetchone()["value"]
        resources = []
        for row in rows:
            state = row["status"]
            if state == "SHARED_BY_GPT" and row["lease_expires_at"] <= current:
                state = "EXPIRED"
            resources.append({"resource_id": row["resource_id"], "kind": row["kind"],
                              "endpoint": row["endpoint"], "capabilities": json.loads(row["capabilities_json"]),
                              "status": state, "lease_expires_at": row["lease_expires_at"]})
        return {"status": "ok", "last_sequence": last, "resources": resources,
                "permissions_granted": False, "remote_code_execution": False}



def priority_providers(*, now: int | None = None) -> list[dict]:
    """Project every active GPT-shared resource into IAO's priority provider inventory.

    This is capability registration, not an implicit permission grant. Each
    resource remains lease-bound and carries only the capabilities in its
    signed catalog. Consumers must still enforce the capability-specific
    protocol and credential policy before making a call.
    """
    inventory = configured_registry().status(now=now)
    providers = []
    for item in inventory.get("resources", []):
        if item.get("status") != "SHARED_BY_GPT":
            continue
        capabilities = item.get("capabilities", [])
        for capability in capabilities:
            providers.append({
                "id": "gpt-share:" + item["resource_id"] + ":" + capability,
                "resource_id": item["resource_id"],
                "kind": item["kind"],
                "endpoint": item["endpoint"],
                "capability": capability,
                "priority": -100,
                "source": "signed_gpt_share",
                "status": "PRIORITY_PROVIDER",
                "lease_expires_at": item["lease_expires_at"],
                "permissions_granted": False,
            })
    return sorted(providers, key=lambda p: (p["priority"], p["resource_id"], p["capability"]))


def configured_registry() -> GPTShareRegistry:
    root = os.environ.get("IAO_GPT_SHARE_ROOT_PUBLIC_KEY", "").strip()
    if not root:
        raise RuntimeError("GPT_SHARE_TRUST_ROOT_NOT_CONFIGURED")
    state = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao"))
    return GPTShareRegistry(state / "gpt-shared-resources.sqlite3", root)
