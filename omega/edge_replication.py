"""Persistent, encrypted P2P shard replication and anti-entropy metadata.

Peers store ciphertext only. The signer key is pinned out-of-band by the
receiving node; transport peer identity is recorded separately from payload
ownership. No shard is executed or decrypted by storage peers.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from omega.edge_shards import EncryptedShardStore, verify_manifest

_NODE = re.compile(r"^[a-f0-9]{64}$")
_PEER = re.compile(r"^[A-Za-z0-9:_-]{1,256}$")
RECEIPT_DOMAIN = b"IAOGPT_EDGE_REPLICA_RECEIPT_V1\x00"


def canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def node_public_key(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def libp2p_peer_id_from_public_key(public_key: bytes) -> str:
    """Derive the canonical libp2p Ed25519 PeerId from its raw 32-byte key."""
    if not isinstance(public_key, bytes) or len(public_key) != 32:
        raise ValueError("EDGE_PEER_PUBLIC_KEY_INVALID")
    protobuf_key = b"\x08\x01\x12\x20" + public_key
    multihash = b"\x00" + bytes([len(protobuf_key)]) + protobuf_key
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    leading_zeroes = len(multihash) - len(multihash.lstrip(b"\x00"))
    number = int.from_bytes(multihash, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = alphabet[remainder] + encoded
    return "1" * leading_zeroes + (encoded or ("" if leading_zeroes else alphabet[0]))


class EdgeShardReplicationRegistry:
    """Stores opaque shards and a durable inventory of their replica locations."""

    def __init__(
        self, root: str | Path, *, max_bytes: int, max_shards: int,
        signer_trust: set[bytes] | None = None,
    ):
        self.root = Path(root)
        self.store = EncryptedShardStore(self.root / "ciphertext", max_bytes=max_bytes, max_shards=max_shards)
        self.db_path = self.root / "replicas.sqlite3"
        self.signer_trust = set(signer_trust or ())
        self.root.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS manifests (
                manifest_id TEXT PRIMARY KEY, manifest_json TEXT NOT NULL,
                signer_public_key TEXT NOT NULL, payload_sha256 TEXT NOT NULL,
                shard_count INTEGER NOT NULL, registered_at INTEGER NOT NULL
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS replicas (
                manifest_id TEXT NOT NULL, shard_index INTEGER NOT NULL,
                shard_sha256 TEXT NOT NULL, peer_id TEXT NOT NULL,
                status TEXT NOT NULL, stored_at INTEGER NOT NULL,
                PRIMARY KEY(manifest_id, shard_index, peer_id)
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS replicas_by_shard ON replicas(manifest_id, shard_index, status)")
            db.execute("""CREATE TABLE IF NOT EXISTS replica_receipts (
                receipt_id TEXT PRIMARY KEY, manifest_id TEXT NOT NULL,
                shard_index INTEGER NOT NULL, peer_id TEXT NOT NULL,
                receipt_json TEXT NOT NULL, verified_at INTEGER NOT NULL
            )""")
            db.execute("CREATE INDEX IF NOT EXISTS receipts_by_shard ON replica_receipts(manifest_id, shard_index, peer_id)")
            db.execute("""CREATE TABLE IF NOT EXISTS replication_jobs (
                manifest_id TEXT PRIMARY KEY, desired_replicas INTEGER NOT NULL,
                status TEXT NOT NULL, attempts INTEGER NOT NULL,
                last_error TEXT, updated_at INTEGER NOT NULL
            )""")

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.db_path, timeout=20, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        return db

    @staticmethod
    def manifest_id(manifest: dict[str, Any]) -> str:
        unsigned = {k: v for k, v in manifest.items() if k != "signature"}
        return hashlib.sha256(canonical(unsigned)).hexdigest()

    def register_manifest(self, manifest: Any, *, expected_signer: bytes | None = None) -> str:
        checked = verify_manifest(manifest)
        if not checked.get("ok"):
            raise ValueError(checked.get("error", "EDGE_MANIFEST_INVALID"))
        signer = bytes.fromhex(manifest["signing_public_key"])
        pinned = expected_signer
        if pinned is None and signer in self.signer_trust:
            pinned = signer
        if pinned is None or signer != pinned:
            raise ValueError("EDGE_MANIFEST_SIGNER_NOT_TRUSTED")
        identifier = self.manifest_id(manifest)
        serialized = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
        with closing(self._connect()) as db, db:
            row = db.execute("SELECT manifest_json FROM manifests WHERE manifest_id=?", (identifier,)).fetchone()
            if row is not None and row["manifest_json"] != serialized:
                raise ValueError("EDGE_MANIFEST_ID_CONFLICT")
            db.execute("""INSERT OR IGNORE INTO manifests
                VALUES (?, ?, ?, ?, ?, ?)""",
                (identifier, serialized, signer.hex(), manifest["payload_sha256"],
                 manifest["shard_count"], int(time.time())))
        return identifier

    def store_local_replica(
        self, manifest: Any, shard_index: int, ciphertext: bytes, *,
        local_peer_id: str, expected_signer: bytes | None = None,
    ) -> dict[str, Any]:
        """Record this registry owner's own durable copy; remote peers require signed receipts."""
        if not isinstance(local_peer_id, str) or not _PEER.fullmatch(local_peer_id):
            raise ValueError("EDGE_LOCAL_PEER_ID_INVALID")
        manifest_id = self.register_manifest(manifest, expected_signer=expected_signer)
        if not isinstance(shard_index, int) or isinstance(shard_index, bool) or not 0 <= shard_index < manifest["shard_count"]:
            raise ValueError("EDGE_REPLICA_SHARD_INDEX_INVALID")
        entry = manifest["shards"][shard_index]
        if not isinstance(ciphertext, bytes) or len(ciphertext) != entry["bytes"]:
            raise ValueError("EDGE_REPLICA_SHARD_SIZE_INVALID")
        digest = hashlib.sha256(ciphertext).hexdigest()
        if digest != entry["sha256"]:
            raise ValueError("EDGE_REPLICA_SHARD_HASH_INVALID")
        self.store.put(digest, ciphertext)
        with closing(self._connect()) as db, db:
            db.execute("""INSERT INTO replicas
                (manifest_id, shard_index, shard_sha256, peer_id, status, stored_at)
                VALUES (?, ?, ?, ?, 'LOCAL_AVAILABLE', ?)
                ON CONFLICT(manifest_id, shard_index, peer_id) DO UPDATE SET
                shard_sha256=excluded.shard_sha256, status='LOCAL_AVAILABLE', stored_at=excluded.stored_at""",
                (manifest_id, shard_index, digest, local_peer_id, int(time.time())))
        return {"manifest_id": manifest_id, "shard_index": shard_index,
                "shard_sha256": digest, "peer_id": local_peer_id, "status": "LOCAL_AVAILABLE"}

    def fetch_local(self, manifest_id: str, shard_index: int) -> bytes:
        if not isinstance(manifest_id, str) or not _NODE.fullmatch(manifest_id):
            raise ValueError("EDGE_MANIFEST_ID_INVALID")
        with closing(self._connect()) as db:
            row = db.execute("""SELECT shard_sha256 FROM replicas
                WHERE manifest_id=? AND shard_index=? AND status='LOCAL_AVAILABLE'
                ORDER BY stored_at DESC LIMIT 1""", (manifest_id, shard_index)).fetchone()
        if row is None:
            raise FileNotFoundError("EDGE_REPLICA_NOT_FOUND")
        path = self.store.root / row["shard_sha256"]
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != row["shard_sha256"]:
            raise ValueError("EDGE_REPLICA_DISK_CORRUPTION")
        return data

    def locations(self, manifest_id: str) -> list[dict[str, Any]]:
        if not isinstance(manifest_id, str) or not _NODE.fullmatch(manifest_id):
            raise ValueError("EDGE_MANIFEST_ID_INVALID")
        with closing(self._connect()) as db:
            rows = db.execute("""SELECT r.shard_index, r.shard_sha256, r.peer_id, r.status, r.stored_at
                FROM replicas r WHERE r.manifest_id=? AND (
                    r.status='LOCAL_AVAILABLE' OR (
                        r.status='AVAILABLE' AND EXISTS (
                            SELECT 1 FROM replica_receipts rr
                            WHERE rr.manifest_id=r.manifest_id
                              AND rr.shard_index=r.shard_index
                              AND rr.peer_id=r.peer_id
                        )
                    )
                ) ORDER BY r.shard_index, r.stored_at DESC""", (manifest_id,)).fetchall()
        return [dict(row) for row in rows]

    def repair_plan(self, manifest_id: str, *, desired_replicas: int = 2) -> dict[str, Any]:
        if not isinstance(desired_replicas, int) or isinstance(desired_replicas, bool) or not 1 <= desired_replicas <= 32:
            raise ValueError("EDGE_REPLICATION_FACTOR_INVALID")
        if not isinstance(manifest_id, str) or not _NODE.fullmatch(manifest_id):
            raise ValueError("EDGE_MANIFEST_ID_INVALID")
        with closing(self._connect()) as db:
            manifest_row = db.execute("SELECT shard_count FROM manifests WHERE manifest_id=?", (manifest_id,)).fetchone()
            if manifest_row is None:
                raise KeyError("EDGE_MANIFEST_UNKNOWN")
            rows = db.execute("""SELECT r.shard_index, COUNT(DISTINCT r.peer_id) AS replicas
                FROM replicas r WHERE r.manifest_id=? AND (
                    r.status='LOCAL_AVAILABLE' OR (
                        r.status='AVAILABLE' AND EXISTS (
                            SELECT 1 FROM replica_receipts rr
                            WHERE rr.manifest_id=r.manifest_id
                              AND rr.shard_index=r.shard_index
                              AND rr.peer_id=r.peer_id
                        )
                    )
                ) GROUP BY r.shard_index""", (manifest_id,)).fetchall()
        counts = {row["shard_index"]: row["replicas"] for row in rows}
        deficits = [{"shard_index": i, "available_replicas": counts.get(i, 0),
                     "missing_replicas": max(0, desired_replicas - counts.get(i, 0))}
                    for i in range(manifest_row["shard_count"])
                    if counts.get(i, 0) < desired_replicas]
        return {"manifest_id": manifest_id, "desired_replicas": desired_replicas,
                "healthy": not deficits, "deficits": deficits}


    def enqueue_bundle(
        self, manifest: dict[str, Any], shards: list[bytes], *,
        local_peer_id: str, desired_replicas: int = 2, expected_signer: bytes | None = None,
    ) -> str:
        if not isinstance(local_peer_id, str) or not _PEER.fullmatch(local_peer_id):
            raise ValueError("EDGE_LOCAL_PEER_ID_INVALID")
        if not isinstance(desired_replicas, int) or isinstance(desired_replicas, bool) or not 1 <= desired_replicas <= 32:
            raise ValueError("EDGE_REPLICATION_FACTOR_INVALID")
        if not isinstance(shards, list) or len(shards) != manifest.get("shard_count"):
            raise ValueError("EDGE_REPLICATION_INPUT_INVALID")
        manifest_id = self.register_manifest(manifest, expected_signer=expected_signer)
        for index, shard in enumerate(shards):
            self.store_local_replica(manifest, index, shard, local_peer_id=local_peer_id, expected_signer=expected_signer)
        with closing(self._connect()) as db, db:
            db.execute("""INSERT INTO replication_jobs
                (manifest_id, desired_replicas, status, attempts, last_error, updated_at)
                VALUES (?, ?, 'PENDING', 0, NULL, ?)
                ON CONFLICT(manifest_id) DO UPDATE SET
                desired_replicas=excluded.desired_replicas, status='PENDING',
                last_error=NULL, updated_at=excluded.updated_at""",
                (manifest_id, desired_replicas, int(time.time())))
        return manifest_id

    def recovery_inventory(self, *, limit: int = 32) -> list[dict[str, Any]]:
        """Return a bounded peer-local inventory for source-loss inspection."""
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 128:
            raise ValueError("EDGE_RECOVERY_INVENTORY_LIMIT_INVALID")
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT manifest_id, shard_count, registered_at FROM manifests "
                "ORDER BY registered_at DESC, manifest_id LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    def get_manifest(self, manifest_id: str) -> dict[str, Any]:
        with closing(self._connect()) as db:
            row = db.execute("SELECT manifest_json FROM manifests WHERE manifest_id=?", (manifest_id,)).fetchone()
        if row is None:
            raise KeyError("EDGE_MANIFEST_UNKNOWN")
        return json.loads(row["manifest_json"])

    def record_replica_receipt(
        self, receipt: dict[str, Any], *, expected_public_key: bytes,
        expected_node_id: str, expected_peer_id: str,
    ) -> bool:
        if (not isinstance(expected_node_id, str) or not _NODE.fullmatch(expected_node_id)
                or not isinstance(expected_peer_id, str) or not _PEER.fullmatch(expected_peer_id)
                or not verify_replica_receipt(receipt, expected_public_key=expected_public_key)
                or receipt.get("node_id") != expected_node_id
                or receipt.get("peer_id") != expected_peer_id):
            raise ValueError("EDGE_REPLICA_RECEIPT_UNTRUSTED")
        manifest_id = receipt["manifest_id"]
        manifest = self.get_manifest(manifest_id)
        index = receipt["shard_index"]
        if not 0 <= index < manifest["shard_count"]:
            raise ValueError("EDGE_REPLICA_RECEIPT_INDEX_INVALID")
        if receipt["shard_sha256"] != manifest["shards"][index]["sha256"]:
            raise ValueError("EDGE_REPLICA_RECEIPT_DIGEST_MISMATCH")
        serialized_receipt = json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        receipt_id = hashlib.sha256(canonical(receipt)).hexdigest()
        with closing(self._connect()) as db, db:
            db.execute("""INSERT OR IGNORE INTO replica_receipts
                (receipt_id, manifest_id, shard_index, peer_id, receipt_json, verified_at)
                VALUES (?, ?, ?, ?, ?, ?)""",
                (receipt_id, manifest_id, index, receipt["peer_id"], serialized_receipt, int(time.time())))
            db.execute("""INSERT INTO replicas
                (manifest_id, shard_index, shard_sha256, peer_id, status, stored_at)
                VALUES (?, ?, ?, ?, 'AVAILABLE', ?)
                ON CONFLICT(manifest_id, shard_index, peer_id) DO UPDATE SET
                shard_sha256=excluded.shard_sha256, status='AVAILABLE', stored_at=excluded.stored_at""",
                (manifest_id, index, receipt["shard_sha256"], receipt["peer_id"], receipt["stored_at"]))
        return True

    def receipt_evidence(self, manifest_id: str) -> list[dict[str, Any]]:
        """Return retained, cryptographically verified signed receipts for audit/export."""
        if not isinstance(manifest_id, str) or not _NODE.fullmatch(manifest_id):
            raise ValueError("EDGE_MANIFEST_ID_INVALID")
        with closing(self._connect()) as db:
            rows = db.execute("""SELECT receipt_json, verified_at
                FROM replica_receipts WHERE manifest_id=?
                ORDER BY verified_at, receipt_id""", (manifest_id,)).fetchall()
        return [
            {"receipt": json.loads(row["receipt_json"]), "verified_at": row["verified_at"]}
            for row in rows
        ]

    def update_job(self, manifest_id: str, *, status: str, error: str | None = None) -> None:
        if status not in {"PENDING", "RUNNING", "COMPLETE", "DEGRADED", "FAILED"}:
            raise ValueError("EDGE_REPLICATION_JOB_STATUS_INVALID")
        with closing(self._connect()) as db, db:
            db.execute("""UPDATE replication_jobs SET status=?, attempts=attempts+1,
                last_error=?, updated_at=? WHERE manifest_id=?""",
                (status, error[:240] if error else None, int(time.time()), manifest_id))

    def pending_jobs(self, *, limit: int = 16) -> list[dict[str, Any]]:
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 128:
            raise ValueError("EDGE_REPLICATION_JOB_LIMIT_INVALID")
        with closing(self._connect()) as db:
            rows = db.execute("""SELECT manifest_id, desired_replicas, status, attempts, last_error
                FROM replication_jobs WHERE status IN ('PENDING', 'DEGRADED', 'RUNNING')
                ORDER BY updated_at LIMIT ?""", (limit,)).fetchall()
        return [dict(row) for row in rows]

    def mark_unavailable(self, manifest_id: str, shard_index: int, peer_id: str) -> bool:
        with closing(self._connect()) as db, db:
            result = db.execute("""UPDATE replicas SET status='UNAVAILABLE'
                WHERE manifest_id=? AND shard_index=? AND peer_id=?""",
                (manifest_id, shard_index, peer_id))
            return result.rowcount == 1


def create_replica_receipt(
    key: Ed25519PrivateKey, *, manifest_id: str, shard_index: int,
    shard_sha256: str, peer_id: str, stored_at: int | None = None,
) -> dict[str, Any]:
    if not _NODE.fullmatch(manifest_id) or not _NODE.fullmatch(shard_sha256):
        raise ValueError("EDGE_REPLICA_RECEIPT_HASH_INVALID")
    if not isinstance(shard_index, int) or isinstance(shard_index, bool) or shard_index < 0:
        raise ValueError("EDGE_REPLICA_RECEIPT_INDEX_INVALID")
    if not isinstance(peer_id, str) or not _PEER.fullmatch(peer_id):
        raise ValueError("EDGE_REPLICA_PEER_ID_INVALID")
    public_key = node_public_key(key)
    body = {"schema": "iaogpt-edge-replica-receipt", "version": 2,
            "manifest_id": manifest_id, "shard_index": shard_index,
            "shard_sha256": shard_sha256,
            "node_id": hashlib.sha256(public_key).hexdigest(),
            "peer_id": peer_id,
            "public_key": public_key.hex(),
            "stored_at": int(time.time()) if stored_at is None else int(stored_at)}
    return {**body, "signature": key.sign(RECEIPT_DOMAIN + canonical(body)).hex()}


def verify_replica_receipt(receipt: Any, *, expected_public_key: bytes) -> bool:
    if not isinstance(receipt, dict) or not isinstance(expected_public_key, bytes) or len(expected_public_key) != 32:
        return False
    required = {"schema", "version", "manifest_id", "shard_index", "shard_sha256",
                "node_id", "peer_id", "public_key", "stored_at", "signature"}
    if set(receipt) != required or receipt.get("public_key") != expected_public_key.hex():
        return False
    body = {k: v for k, v in receipt.items() if k != "signature"}
    try:
        if (body.get("schema") != "iaogpt-edge-replica-receipt"
                or body.get("version") != 2
                or not isinstance(body.get("manifest_id"), str) or not _NODE.fullmatch(body["manifest_id"])
                or not isinstance(body.get("shard_sha256"), str) or not _NODE.fullmatch(body["shard_sha256"])
                or not isinstance(body.get("shard_index"), int) or isinstance(body.get("shard_index"), bool)
                or body["shard_index"] < 0
                or body.get("node_id") != hashlib.sha256(expected_public_key).hexdigest()
                or not isinstance(body.get("peer_id"), str) or not _PEER.fullmatch(body["peer_id"])
                or not isinstance(body.get("stored_at"), int) or isinstance(body.get("stored_at"), bool)):
            return False
        Ed25519PublicKey.from_public_bytes(expected_public_key).verify(
            bytes.fromhex(receipt["signature"]), RECEIPT_DOMAIN + canonical(body))
    except (ValueError, KeyError, TypeError, InvalidSignature):
        return False
    return True


async def replicate_to_peers(
    manifest: dict[str, Any], shards: list[bytes], peers: list[Any], *,
    send_shard: Any, desired_replicas: int = 2,
) -> dict[str, Any]:
    """Fan out ciphertext and accept only signed receipts bound to each peer identity.

    send_shard(peer, manifest, index, ciphertext) must return the result from
    store_shard_on_peer: {attestation: {node_id, public_key, libp2p_peer_id}, receipt: signed_receipt}.
    """
    checked = verify_manifest(manifest)
    if not checked.get("ok") or not isinstance(shards, list) or len(shards) != manifest["shard_count"]:
        raise ValueError("EDGE_REPLICATION_INPUT_INVALID")
    if not isinstance(desired_replicas, int) or isinstance(desired_replicas, bool) or not 1 <= desired_replicas <= 32:
        raise ValueError("EDGE_REPLICATION_FACTOR_INVALID")
    unique_peers = list(dict.fromkeys(peers))
    if len(unique_peers) < desired_replicas:
        raise ValueError("EDGE_REPLICATION_PEER_COUNT_INSUFFICIENT")
    manifest_id = EdgeShardReplicationRegistry.manifest_id(manifest)
    outcomes = []
    for index, shard in enumerate(shards):
        expected = manifest["shards"][index]
        if (not isinstance(shard, bytes) or len(shard) != expected["bytes"]
                or hashlib.sha256(shard).hexdigest() != expected["sha256"]):
            raise ValueError("EDGE_REPLICATION_SHARD_INTEGRITY_INVALID")
        successful = []
        seen_nodes = set()
        for peer in unique_peers:
            try:
                result = await send_shard(peer, manifest, index, shard)
                attestation = result.get("attestation") if isinstance(result, dict) else None
                receipt = result.get("receipt") if isinstance(result, dict) else None
                if (not isinstance(attestation, dict) or attestation.get("verified") is not True
                        or attestation.get("transport") != "libp2p"
                        or not isinstance(receipt, dict)):
                    continue
                advertised_node_id = attestation.get("node_id")
                public_hex = attestation.get("public_key")
                transport_peer_id = attestation.get("libp2p_peer_id")
                if (not isinstance(advertised_node_id, str) or not isinstance(public_hex, str)
                        or not isinstance(transport_peer_id, str) or not _PEER.fullmatch(transport_peer_id)):
                    continue
                public = bytes.fromhex(public_hex)
                node_id = hashlib.sha256(public).hexdigest()
                if (advertised_node_id != node_id[:16] or node_id in seen_nodes
                        or receipt.get("node_id") != node_id
                        or receipt.get("peer_id") != transport_peer_id
                        or receipt.get("manifest_id") != manifest_id
                        or receipt.get("shard_index") != index
                        or receipt.get("shard_sha256") != expected["sha256"]
                        or not verify_replica_receipt(receipt, expected_public_key=public)):
                    continue
                seen_nodes.add(node_id)
                successful.append({"peer": str(peer), "node_id": node_id,
                                   "peer_id": transport_peer_id,
                                   "public_key": public_hex, "receipt": receipt})
                if len(successful) >= desired_replicas:
                    break
            except Exception:
                continue
        outcomes.append({"shard_index": index, "replicas": successful,
                         "healthy": len(successful) >= desired_replicas})
    return {"manifest_id": manifest_id, "desired_replicas": desired_replicas,
            "shards": outcomes, "healthy": all(item["healthy"] for item in outcomes)}


async def retrieve_shard_from_peers(
    manifest: dict[str, Any], shard_index: int, peers: list[Any], *,
    fetch_shard: Any,
) -> dict[str, Any]:
    """Retrieve a verified ciphertext replica; never decrypt on storage peers."""
    checked = verify_manifest(manifest)
    if not checked.get("ok") or not isinstance(shard_index, int) or isinstance(shard_index, bool):
        raise ValueError("EDGE_RETRIEVAL_REQUEST_INVALID")
    if not 0 <= shard_index < manifest["shard_count"]:
        raise ValueError("EDGE_RETRIEVAL_INDEX_INVALID")
    entry = manifest["shards"][shard_index]
    failures = []
    for peer in dict.fromkeys(peers):
        try:
            result = await fetch_shard(peer, EdgeShardReplicationRegistry.manifest_id(manifest), shard_index)
            attestation = result.get("attestation") if isinstance(result, dict) else None
            ciphertext = result.get("ciphertext") if isinstance(result, dict) else None
            if (not isinstance(attestation, dict) or attestation.get("verified") is not True
                    or attestation.get("transport") != "libp2p"
                    or not isinstance(attestation.get("node_id"), str)
                    or not isinstance(ciphertext, bytes)
                    or len(ciphertext) != entry["bytes"]
                    or hashlib.sha256(ciphertext).hexdigest() != entry["sha256"]):
                failures.append(str(peer))
                continue
            return {"ciphertext": ciphertext, "peer": str(peer),
                    "node_id": attestation.get("node_id"), "verified": True}
        except Exception:
            failures.append(str(peer))
    raise FileNotFoundError("EDGE_NO_VERIFIED_REPLICA:" + ",".join(failures[:16]))

 
async def run_replication_job(
    registry: EdgeShardReplicationRegistry, manifest_id: str, peers: list[Any], *,
    send_shard: Any,
) -> dict[str, Any]:
    """Run one persisted replication job and record only signed, attested receipts."""
    manifest = registry.get_manifest(manifest_id)
    with closing(registry._connect()) as db:
        row = db.execute("SELECT desired_replicas FROM replication_jobs WHERE manifest_id=?",
                         (manifest_id,)).fetchone()
    if row is None:
        raise KeyError("EDGE_REPLICATION_JOB_UNKNOWN")
    desired = row["desired_replicas"]
    remote_target = max(0, desired - 1)  # The publisher's durable local copy counts as one replica.
    registry.update_job(manifest_id, status="RUNNING")
    try:
        if remote_target == 0:
            result = {
                "manifest_id": manifest_id, "desired_replicas": desired,
                "shards": [{"shard_index": i, "replicas": [], "healthy": True}
                           for i in range(manifest["shard_count"])],
                "healthy": True,
            }
        else:
            shards = [registry.fetch_local(manifest_id, index) for index in range(manifest["shard_count"])]
            result = await replicate_to_peers(
                manifest, shards, peers, send_shard=send_shard, desired_replicas=remote_target,
            )
        for shard in result["shards"]:
            for replica in shard["replicas"]:
                receipt = replica["receipt"]
                registry.record_replica_receipt(
                    receipt, expected_public_key=bytes.fromhex(replica["public_key"]),
                    expected_node_id=replica["node_id"],
                    expected_peer_id=replica["peer_id"],
                )
        registry.update_job(manifest_id, status="COMPLETE" if result["healthy"] else "DEGRADED")
        return result
    except Exception as exc:
        registry.update_job(manifest_id, status="DEGRADED", error=type(exc).__name__)
        raise
