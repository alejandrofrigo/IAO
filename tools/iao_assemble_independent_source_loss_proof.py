#!/usr/bin/env python3
"""Assemble and verify the two independently signed source-loss attestations."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Sequence

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from omega.independent_source_loss_proof import verify_document  # noqa: E402


def _write_new_file(path: Path, content: bytes) -> None:
    if path.exists() or path.is_symlink():
        raise ValueError("OUTPUT_FILE_ALREADY_EXISTS_OR_UNSAFE")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(path), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        try:
            path.unlink()
        except OSError:
            pass
        raise


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-attestation", required=True, type=Path)
    parser.add_argument("--replica-attestation", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        source = json.loads(args.source_attestation.read_text(encoding="utf-8"))
        replica = json.loads(args.replica_attestation.read_text(encoding="utf-8"))
        if not isinstance(source, dict) or not isinstance(replica, dict):
            raise ValueError("ATTESTATION_DOCUMENT_INVALID")
        fields = (
            "challenge_id", "challenge_nonce", "manifest_id",
            "shard_sha256", "expected_plaintext_sha256",
        )
        if any(source.get(field) != replica.get(field) for field in fields):
            raise ValueError("ATTESTATION_BINDING_MISMATCH")
        document = {
            "schema": "iaogpt-independent-source-loss-proof",
            "version": 3,
            **{field: source[field] for field in fields},
            "source_peer_id": source.get("peer_id"),
            "replica_peer_id": replica.get("peer_id"),
            "source_attestation": source,
            "replica_attestation": replica,
            "source_loss_recovery": {
                "source_was_unavailable": True,
                "replica_restarted": True,
                "manifest_and_ciphertext_fetched_from_replica": True,
                "recovered_plaintext_sha256": source.get("recovered_plaintext_sha256"),
            },
        }
        verified = verify_document(document)
        encoded = (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode()
        _write_new_file(args.output.expanduser(), encoded)
        print(json.dumps({
            "result": "SOURCE_LOSS_PROOF_ASSEMBLED_AND_SIGNATURES_VERIFIED",
            "proof_sha256": __import__("hashlib").sha256(encoded).hexdigest(),
            "source_peer_id": verified["source_peer_id"],
            "replica_peer_id": verified["replica_peer_id"],
            "operator_identity_scope": verified["operator_identity_scope"],
            "physical_event_independently_verified": False,
            "output": str(args.output),
        }, sort_keys=True))
        return 0
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
        print(json.dumps({
            "result": "BLOCKED",
            "reason": str(exc) or type(exc).__name__,
        }, sort_keys=True))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
