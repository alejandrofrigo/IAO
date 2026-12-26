"""Cycle-local ingestion of independently signed source-loss recovery proofs.

The persistent P2P daemon scans a bounded operator-supplied inbox each cycle.
This stage verifies evidence; it never invents attestations or treats a CI
runner, DHT candidate, or unsigned recovery claim as a verified replica.
"""
from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

from omega.independent_source_loss_proof import verify_document

MAX_PROOFS_PER_CYCLE = 16
MAX_PROOF_BYTES = 1_000_000


def verify_source_loss_proof_inbox(
    inbox: str | Path, *, max_documents: int = MAX_PROOFS_PER_CYCLE,
    now: int | None = None,
) -> dict[str, Any]:
    if (isinstance(max_documents, bool) or not isinstance(max_documents, int)
            or not 1 <= max_documents <= MAX_PROOFS_PER_CYCLE):
        raise ValueError("SOURCE_LOSS_PROOF_BATCH_LIMIT_INVALID")
    root = Path(inbox)
    if root.is_symlink():
        return {
            "status": "BLOCKED_INBOX_PATH_INVALID",
            "discovered": 0, "verified": 0, "rejected": 0, "proofs": [],
        }
    if not root.exists():
        return {
            "status": "NO_OPERATOR_PROOFS_SUBMITTED",
            "discovered": 0, "verified": 0, "rejected": 0, "proofs": [],
        }
    if not root.is_dir():
        return {
            "status": "BLOCKED_INBOX_PATH_INVALID",
            "discovered": 0, "verified": 0, "rejected": 0, "proofs": [],
        }

    paths = sorted(root.glob("*.json"))[:max_documents]
    results = []
    verified = rejected = 0
    for path in paths:
        entry: dict[str, Any] = {"file": path.name}
        try:
            if path.is_symlink() or not path.is_file():
                raise ValueError("PROOF_FILE_PATH_REFUSED")
            if path.stat().st_size > MAX_PROOF_BYTES:
                raise ValueError("PROOF_FILE_TOO_LARGE")
            raw = path.read_bytes()
            document = json.loads(raw)
            result = verify_document(document, now=now)
            proof_id = hashlib.sha256(raw).hexdigest()
            verified += 1
            entry.update({
                "status": "VERIFIED",
                "proof_id": proof_id,
                "source_peer_id": result["source_peer_id"],
                "replica_peer_id": result["replica_peer_id"],
                "source_peer_public_key": result["source_peer_public_key"],
                "replica_peer_public_key": result["replica_peer_public_key"],
                "source_operator_control_key_id": result["source_operator_control_key_id"],
                "replica_operator_control_key_id": result["replica_operator_control_key_id"],
                "operator_identity_scope": result["operator_identity_scope"],
                "manifest_id": result["manifest_id"],
                "recovered_plaintext_sha256": result["recovered_plaintext_sha256"],
            })
        except (OSError, UnicodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
            rejected += 1
            entry.update({
                "status": "REJECTED",
                "reason": str(exc)[:120] or type(exc).__name__,
            })
        results.append(entry)

    return {
        "status": (
            "OPERATOR_SOURCE_LOSS_PROOFS_VERIFIED" if verified
            else "OPERATOR_PROOFS_REJECTED" if rejected
            else "NO_OPERATOR_PROOFS_SUBMITTED"
        ),
        "discovered": len(paths),
        "verified": verified,
        "rejected": rejected,
        "proofs": results,
        "global_mesh_claim": False,
    }
