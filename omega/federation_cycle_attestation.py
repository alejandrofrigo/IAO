"""Self-verifying signatures for persistent IAOGPT cycle evidence.

A local signature proves report integrity and node authorship only. It never
substitutes for remote peer receipts, signed messages, or replica proofs.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from omega.sovereign_peer_cycle import identity

DOMAIN = b"IAOGPT_FEDERATION_CYCLE_ATTESTATION_V1\x00"
SCHEMA = "IAOGPT_FEDERATION_CYCLE_ATTESTATION_V1"


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, allow_nan=False,
    ).encode("utf-8")


def build_cycle_attestation(
    report: dict[str, Any], signing_key: Any, *, peer_id: str,
    issued_at: int | None = None,
) -> dict[str, Any]:
    """Sign the exact report body with the persistent node's Ed25519 key."""
    if not isinstance(report, dict) or not isinstance(peer_id, str) or not peer_id:
        raise ValueError("FEDERATION_CYCLE_ATTESTATION_INPUT_INVALID")
    cycle = report.get("cycle")
    cycle_id = cycle.get("cycle_id") if isinstance(cycle, dict) else None
    if not isinstance(cycle_id, str) or not cycle_id:
        raise ValueError("FEDERATION_CYCLE_ATTESTATION_CYCLE_ID_MISSING")
    node_id, public_key = identity(signing_key)
    unsigned_report = {key: value for key, value in report.items() if key != "cycle_attestation"}
    body = {
        "schema": SCHEMA,
        "cycle_id": cycle_id,
        "peer_id": peer_id,
        "node_id": node_id,
        "public_key": public_key,
        "issued_at": int(time.time()) if issued_at is None else issued_at,
        "report_sha256": hashlib.sha256(_canonical(unsigned_report)).hexdigest(),
        "attestation_scope": "SELF_SIGNED_LOCAL_CYCLE_REPORT_NOT_REMOTE_PEER_ATTESTATION",
    }
    if isinstance(body["issued_at"], bool) or not isinstance(body["issued_at"], int) or body["issued_at"] <= 0:
        raise ValueError("FEDERATION_CYCLE_ATTESTATION_TIME_INVALID")
    return {**body, "signature": signing_key.sign(DOMAIN + _canonical(body)).hex()}


def verify_cycle_attestation(
    report: dict[str, Any], attestation: dict[str, Any], *,
    expected_peer_id: str | None = None,
) -> dict[str, Any]:
    """Verify signer identity, cycle binding, report digest, and Ed25519 signature."""
    if not isinstance(report, dict) or not isinstance(attestation, dict):
        raise ValueError("FEDERATION_CYCLE_ATTESTATION_INVALID")
    body = {key: value for key, value in attestation.items() if key != "signature"}
    signature = attestation.get("signature")
    unsigned_report = {key: value for key, value in report.items() if key != "cycle_attestation"}
    cycle = report.get("cycle")
    cycle_id = cycle.get("cycle_id") if isinstance(cycle, dict) else None
    public_hex = body.get("public_key")
    peer_id = body.get("peer_id")
    if (
        body.get("schema") != SCHEMA
        or body.get("attestation_scope") != "SELF_SIGNED_LOCAL_CYCLE_REPORT_NOT_REMOTE_PEER_ATTESTATION"
        or not isinstance(cycle_id, str)
        or body.get("cycle_id") != cycle_id
        or not isinstance(peer_id, str)
        or not peer_id
        or (expected_peer_id is not None and peer_id != expected_peer_id)
        or not isinstance(body.get("issued_at"), int)
        or isinstance(body.get("issued_at"), bool)
        or not isinstance(public_hex, str)
        or len(public_hex) != 64
        or body.get("node_id") != hashlib.sha256(bytes.fromhex(public_hex)).hexdigest()
        or body.get("report_sha256") != hashlib.sha256(_canonical(unsigned_report)).hexdigest()
        or not isinstance(signature, str)
    ):
        raise ValueError("FEDERATION_CYCLE_ATTESTATION_BINDING_INVALID")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(
            bytes.fromhex(signature), DOMAIN + _canonical(body),
        )
    except (ValueError, TypeError, InvalidSignature) as exc:
        raise ValueError("FEDERATION_CYCLE_ATTESTATION_SIGNATURE_INVALID") from exc
    return body


def persist_cycle_evidence(report: dict[str, Any], state_dir: str | Path) -> dict[str, Any]:
    """Archive each cycle report immutably and index its verified signature.

    The latest federation-report.json remains a convenient snapshot; this archive
    preserves every cycle so later reports cannot erase earlier signed evidence.
    """
    if not isinstance(report, dict):
        raise ValueError("FEDERATION_CYCLE_ARCHIVE_REPORT_INVALID")
    cycle = report.get("cycle")
    cycle_id = cycle.get("cycle_id") if isinstance(cycle, dict) else None
    if not isinstance(cycle_id, str) or not cycle_id:
        raise ValueError("FEDERATION_CYCLE_ARCHIVE_CYCLE_ID_MISSING")
    root = Path(state_dir) / "federation" / "libp2p"
    archive = root / "cycles"
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    archive.mkdir(parents=True, exist_ok=True, mode=0o700)
    if root.is_symlink() or archive.is_symlink():
        raise ValueError("FEDERATION_CYCLE_ARCHIVE_PATH_SYMLINK")
    filename = hashlib.sha256(cycle_id.encode("utf-8")).hexdigest() + ".json"
    report_path = archive / filename
    encoded_report = _canonical(report) + b"\\n"
    if report_path.exists():
        if report_path.is_symlink() or report_path.read_bytes() != encoded_report:
            raise ValueError("FEDERATION_CYCLE_ARCHIVE_ID_CONFLICT")
    else:
        temporary = report_path.with_suffix(".tmp")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(encoded_report)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, report_path)
            os.chmod(report_path, 0o600)
        finally:
            if temporary.exists():
                temporary.unlink()
    attestation = report.get("cycle_attestation")
    if not isinstance(attestation, dict):
        return {"status": "ARCHIVED_UNSIGNED", "report_file": str(report_path)}
    verified = verify_cycle_attestation(
        report, attestation, expected_peer_id=attestation.get("peer_id"),
    )
    index_path = archive / "cycle-attestations.jsonl"
    record = {
        "schema": SCHEMA,
        "cycle_id": cycle_id,
        "report_file": filename,
        "report_sha256": verified["report_sha256"],
        "attestation": attestation,
    }
    encoded_record = _canonical(record) + b"\\n"
    if index_path.exists():
        if index_path.is_symlink():
            raise ValueError("FEDERATION_CYCLE_ATTESTATION_INDEX_SYMLINK")
        with index_path.open("rb") as stream:
            for line in stream:
                try:
                    existing = json.loads(line)
                except (ValueError, UnicodeDecodeError):
                    continue
                if isinstance(existing, dict) and existing.get("cycle_id") == cycle_id:
                    if line.rstrip(b"\\r\\n") != encoded_record.rstrip(b"\\r\\n"):
                        raise ValueError("FEDERATION_CYCLE_ATTESTATION_INDEX_CONFLICT")
                    return {
                        "status": "ARCHIVED_AND_ATTESTED",
                        "report_file": str(report_path),
                        "attestation_index": str(index_path),
                    }
    descriptor = os.open(index_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(descriptor, encoded_record)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.chmod(index_path, 0o600)
    return {
        "status": "ARCHIVED_AND_ATTESTED",
        "report_file": str(report_path),
        "attestation_index": str(index_path),
    }
