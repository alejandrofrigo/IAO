#!/usr/bin/env python3
"""Continuously encrypt and enqueue approved IAOGPT edge payloads.

Only files ending in .ready are eligible. The directory is operator-managed;
this process never crawls user files or the host filesystem.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from omega.edge_replication import EdgeShardReplicationRegistry
from omega.edge_shards import build_encrypted_shards, verify_manifest
from omega.federation_identity import load_or_create_key

DEFAULT_SOURCE = Path("/var/lib/iao/edge-publish/inbox")
DEFAULT_STATE = Path("/var/lib/iao/federation/edge-publish.sqlite3")


class EdgeSpoolPublisher:
    """Idempotent directory-to-replication-queue publisher."""

    def __init__(
        self,
        source_dir: str | Path,
        state_db: str | Path,
        registry: EdgeShardReplicationRegistry,
        *,
        encryption_key: bytes,
        signing_key: Any,
        local_peer_id: str,
        desired_replicas: int = 3,
        chunk_bytes: int = 64 * 1024,
        model_version: str = "1",
        max_source_bytes: int = 512 * 1024 * 1024,
    ) -> None:
        if not isinstance(encryption_key, bytes) or len(encryption_key) != 32:
            raise ValueError("IAO_EDGE_ENCRYPTION_KEY_MUST_BE_32_BYTES")
        if not 1 <= desired_replicas <= 32:
            raise ValueError("EDGE_REPLICATION_FACTOR_INVALID")
        if not 1 <= chunk_bytes <= 256 * 1024:
            raise ValueError("EDGE_CHUNK_SIZE_INVALID")
        if max_source_bytes < 1:
            raise ValueError("EDGE_SOURCE_LIMIT_INVALID")
        self.source_dir = Path(source_dir)
        self.state_db = Path(state_db)
        self.prepared_dir = self.state_db.parent / "prepared-edge-bundles"
        self.registry = registry
        self.encryption_key = encryption_key
        self.signing_key = signing_key
        self.signer_public = signing_key.public_key().public_bytes_raw()
        self.local_peer_id = local_peer_id
        self.desired_replicas = desired_replicas
        self.chunk_bytes = chunk_bytes
        self.model_version = model_version
        self.max_source_bytes = max_source_bytes
        self.source_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.source_dir.is_symlink() or not self.source_dir.is_dir():
            raise ValueError("EDGE_SOURCE_DIRECTORY_INVALID")
        self.state_db.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.prepared_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.prepared_dir.is_symlink() or not self.prepared_dir.is_dir():
            raise ValueError("EDGE_PREPARED_DIRECTORY_INVALID")
        with closing(self._connect()) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("""CREATE TABLE IF NOT EXISTS published_payloads (
                payload_sha256 TEXT PRIMARY KEY,
                manifest_id TEXT NOT NULL,
                source_name TEXT NOT NULL,
                published_at INTEGER NOT NULL
            )""")

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.state_db, timeout=20)

    def process_file(self, path: str | Path) -> dict[str, Any]:
        candidate = Path(path)
        if candidate.suffix != ".ready":
            return {"status": "IGNORED", "reason": "NOT_READY_SUFFIX"}
        if candidate.is_symlink() or not candidate.is_file():
            return {"status": "REJECTED", "reason": "SOURCE_NOT_REGULAR_FILE"}
        resolved = candidate.resolve(strict=True)
        if resolved.parent != self.source_dir.resolve(strict=True):
            return {"status": "REJECTED", "reason": "SOURCE_OUTSIDE_INBOX"}

        before = candidate.stat()
        if before.st_size <= 0 or before.st_size > self.max_source_bytes:
            return {"status": "REJECTED", "reason": "SOURCE_SIZE_OUT_OF_POLICY"}
        payload = candidate.read_bytes()
        after = candidate.stat()
        if (before.st_size != after.st_size or before.st_mtime_ns != after.st_mtime_ns
                or len(payload) != after.st_size):
            return {"status": "RETRY", "reason": "SOURCE_CHANGED_DURING_READ"}

        payload_digest = hashlib.sha256(payload).hexdigest()
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT manifest_id FROM published_payloads WHERE payload_sha256=?",
                (payload_digest,),
            ).fetchone()
        if row is not None:
            return {"status": "ALREADY_PUBLISHED", "manifest_id": row[0],
                    "payload_sha256": payload_digest}

        manifest, shards = self._load_or_prepare_bundle(payload, payload_digest)
        manifest_id = self.registry.enqueue_bundle(
            manifest, shards,
            local_peer_id=self.local_peer_id,
            desired_replicas=self.desired_replicas,
            expected_signer=self.signer_public,
        )
        # The encrypted bundle is durably staged before queue insertion. If the
        # process crashes before the ledger insert, the next scan reuses the
        # exact manifest and ciphertext rather than generating fresh GCM nonces.
        with closing(self._connect()) as db, db:
            db.execute(
                """INSERT OR IGNORE INTO published_payloads
                   (payload_sha256, manifest_id, source_name, published_at)
                   VALUES (?, ?, ?, ?)""",
                (payload_digest, manifest_id, candidate.name, int(time.time())),
            )
        return {"status": "QUEUED", "manifest_id": manifest_id,
                "payload_sha256": payload_digest, "shards": len(shards)}

    def _load_or_prepare_bundle(self, payload: bytes, payload_digest: str) -> tuple[dict[str, Any], list[bytes]]:
        bundle_dir = self.prepared_dir / payload_digest
        if not bundle_dir.exists():
            manifest, shards = build_encrypted_shards(
                payload,
                encryption_key=self.encryption_key,
                signing_key=self.signing_key,
                chunk_bytes=self.chunk_bytes,
                model_version=self.model_version,
            )
            temporary = Path(tempfile.mkdtemp(prefix=".bundle-", dir=self.prepared_dir))
            try:
                manifest_path = temporary / "manifest.json"
                with manifest_path.open("x", encoding="utf-8") as handle:
                    json.dump(manifest, handle, sort_keys=True, separators=(",", ":"))
                    handle.flush()
                    os.fsync(handle.fileno())
                for index, shard in enumerate(shards):
                    shard_path = temporary / f"{index:04d}.ciphertext"
                    with shard_path.open("xb") as handle:
                        handle.write(shard)
                        handle.flush()
                        os.fsync(handle.fileno())
                try:
                    os.rename(temporary, bundle_dir)
                except FileExistsError:
                    # Another publisher process won the same digest race.
                    shutil.rmtree(temporary, ignore_errors=True)
            except Exception:
                shutil.rmtree(temporary, ignore_errors=True)
                raise

        try:
            manifest = json.loads((bundle_dir / "manifest.json").read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError("EDGE_PREPARED_MANIFEST_UNREADABLE") from exc
        checked = verify_manifest(manifest)
        if (not checked.get("ok")
                or manifest.get("signing_public_key") != self.signer_public.hex()
                or manifest.get("payload_sha256") != payload_digest):
            raise ValueError("EDGE_PREPARED_MANIFEST_UNTRUSTED")
        shards = []
        for index, entry in enumerate(manifest["shards"]):
            shard_path = bundle_dir / f"{index:04d}.ciphertext"
            try:
                shard = shard_path.read_bytes()
            except OSError as exc:
                raise ValueError("EDGE_PREPARED_SHARD_MISSING") from exc
            if (len(shard) != entry["bytes"]
                    or hashlib.sha256(shard).hexdigest() != entry["sha256"]):
                raise ValueError("EDGE_PREPARED_SHARD_CORRUPT")
            shards.append(shard)
        return manifest, shards

    def scan_once(self) -> list[dict[str, Any]]:
        outcomes = []
        for candidate in sorted(self.source_dir.iterdir(), key=lambda item: item.name):
            if candidate.suffix != ".ready":
                continue
            try:
                outcomes.append({"source": candidate.name, **self.process_file(candidate)})
            except Exception as exc:
                outcomes.append({"source": candidate.name, "status": "RETRY",
                                 "reason": type(exc).__name__})
        return outcomes


def build_publisher() -> EdgeSpoolPublisher:
    enabled = os.environ.get("IAO_EDGE_PUBLISH_ENABLED", "").strip().lower()
    if enabled not in {"1", "true", "yes", "on"}:
        raise RuntimeError("IAO_EDGE_PUBLISH_ENABLED_MUST_BE_TRUE")
    state = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao")).expanduser()
    source = Path(os.environ.get("IAO_EDGE_SOURCE_DIR", str(DEFAULT_SOURCE))).expanduser()
    encryption_hex = os.environ.get("IAO_EDGE_ENCRYPTION_KEY", "")
    try:
        encryption_key = bytes.fromhex(encryption_hex)
    except ValueError as exc:
        raise RuntimeError("IAO_EDGE_ENCRYPTION_KEY_MUST_BE_64_HEX_CHARACTERS") from exc
    if len(encryption_key) != 32:
        raise RuntimeError("IAO_EDGE_ENCRYPTION_KEY_MUST_BE_64_HEX_CHARACTERS")

    signing_key = load_or_create_key(state / "federation-node-ed25519.key")
    from omega.libp2p_federation import _node_identity
    public_key = signing_key.public_key().public_bytes_raw()
    registry = EdgeShardReplicationRegistry(
        state / "federation" / "edge-replicas",
        max_bytes=max(1, int(os.environ.get("IAO_EDGE_STORAGE_QUOTA_BYTES", str(512 * 1024 * 1024)))),
        max_shards=max(1, int(os.environ.get("IAO_EDGE_STORAGE_QUOTA_SHARDS", "4096"))),
        signer_trust={public_key},
    )
    local_peer_id, _ = _node_identity(signing_key)
    return EdgeSpoolPublisher(
        source,
        state / "federation" / "edge-publish.sqlite3",
        registry,
        encryption_key=encryption_key,
        signing_key=signing_key,
        local_peer_id=local_peer_id,
        desired_replicas=int(os.environ.get("IAO_EDGE_DESIRED_REPLICAS", "3")),
        chunk_bytes=int(os.environ.get("IAO_EDGE_CHUNK_BYTES", str(64 * 1024))),
        model_version=os.environ.get("IAO_EDGE_MODEL_VERSION", "1"),
        max_source_bytes=int(os.environ.get("IAO_EDGE_MAX_SOURCE_BYTES", str(512 * 1024 * 1024))),
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true", help="scan the inbox once and exit")
    parser.add_argument("--interval", type=int, default=30, help="continuous scan interval in seconds")
    args = parser.parse_args()
    if not 5 <= args.interval <= 3600:
        raise SystemExit("EDGE_PUBLISH_INTERVAL_OUT_OF_RANGE")
    publisher = build_publisher()
    while True:
        for outcome in publisher.scan_once():
            print(outcome, flush=True)
        if args.once:
            return 0
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
