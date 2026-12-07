#!/usr/bin/env python3
"""Encrypt and enqueue an edge payload for the persistent libp2p replication node."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from omega.edge_replication import EdgeShardReplicationRegistry
from omega.edge_shards import build_encrypted_shards
from omega.federation_identity import load_or_create_key
from omega.libp2p_federation import _node_identity


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("payload", type=Path, help="Local model/data file to encrypt and replicate")
    parser.add_argument("--desired-replicas", type=int, default=3,
                        help="Total copies including this publisher (default: 3)")
    parser.add_argument("--chunk-bytes", type=int, default=64 * 1024)
    args = parser.parse_args()

    state = Path(os.environ.get("IAO_STATE_DIR", "/var/lib/iao")).expanduser()
    encryption_hex = os.environ.get("IAO_EDGE_ENCRYPTION_KEY", "")
    try:
        encryption_key = bytes.fromhex(encryption_hex)
    except ValueError as exc:
        raise SystemExit("IAO_EDGE_ENCRYPTION_KEY must be 64 hex characters") from exc
    if len(encryption_key) != 32:
        raise SystemExit("IAO_EDGE_ENCRYPTION_KEY must be a 32-byte key")
    if not args.payload.is_file():
        raise SystemExit("EDGE_PAYLOAD_FILE_NOT_FOUND")
    payload = args.payload.read_bytes()
    if not payload:
        raise SystemExit("EDGE_PAYLOAD_EMPTY")

    signing_key = load_or_create_key(state / "federation-node-ed25519.key")
    public_key = signing_key.public_key().public_bytes_raw()
    manifest, shards = build_encrypted_shards(
        payload, encryption_key=encryption_key, signing_key=signing_key,
        chunk_bytes=args.chunk_bytes,
    )
    registry = EdgeShardReplicationRegistry(
        state / "federation" / "edge-replicas",
        max_bytes=max(1, int(os.environ.get("IAO_EDGE_STORAGE_QUOTA_BYTES", str(512 * 1024 * 1024)))),
        max_shards=max(1, int(os.environ.get("IAO_EDGE_STORAGE_QUOTA_SHARDS", "4096"))),
        signer_trust={public_key},
    )
    node_id, _ = _node_identity(signing_key)
    manifest_id = registry.enqueue_bundle(
        manifest, shards, local_peer_id=node_id,
        desired_replicas=args.desired_replicas, expected_signer=public_key,
    )
    print(f"queued manifest={manifest_id} shards={len(shards)} desired_total_replicas={args.desired_replicas}")
    print("The 32-byte encryption key remains in caller custody; it is not stored with ciphertext.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
