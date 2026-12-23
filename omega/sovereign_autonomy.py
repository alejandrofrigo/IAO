"""Policy-bounded local adapters for four sovereign autonomy nuclei.

All network and filesystem mutation is explicit. Replica artifacts are staged
only in quarantine; memory snapshots are signed and merged append-only; self
improvement remains a quarantined proposal; expansion performs one explicit
discovery/admission cycle and relies on the existing bilateral peer protocol.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path, PurePosixPath
from typing import Any, TYPE_CHECKING

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)

if TYPE_CHECKING:
    from omega.sovereign_digital_brain import SovereignDigitalBrain

REPLICA_DOMAIN = b"IAOGPT_SOVEREIGN_REPLICA_MANIFEST_V1\x00"
MEMORY_DOMAIN = b"IAOGPT_DISTRIBUTED_MEMORY_SNAPSHOT_V1\x00"
MAX_REPLICA_FILES = 256
MAX_REPLICA_FILE_BYTES = 2 * 1024 * 1024
MAX_REPLICA_TOTAL_BYTES = 16 * 1024 * 1024
MAX_MEMORY_EVENTS = 5000
MAX_MEMORY_BYTES = 8 * 1024 * 1024
_ALLOWED_REPLICA_ROOTS = ("omega", "tools", "docs")


class SovereignAutonomyError(ValueError):
    """An autonomy operation failed a sovereignty or integrity gate."""


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _peer_id(value: Any) -> str:
    if not isinstance(value, str) or not 8 <= len(value) <= 128:
        raise SovereignAutonomyError("PEER_ID_INVALID")
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in value):
        raise SovereignAutonomyError("PEER_ID_INVALID")
    return value


def _safe_relative(value: Any) -> str:
    if not isinstance(value, str) or not value or len(value) > 512 or "\x00" in value:
        raise SovereignAutonomyError("REPLICA_PATH_INVALID")
    if "\\" in value:
        raise SovereignAutonomyError("REPLICA_PATH_INVALID")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise SovereignAutonomyError("REPLICA_PATH_INVALID")
    if not path.parts or path.parts[0] not in _ALLOWED_REPLICA_ROOTS:
        raise SovereignAutonomyError("REPLICA_PATH_OUTSIDE_ALLOWLIST")
    return path.as_posix()


def _public_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()


def _verify_signed(body: dict[str, Any], signature_hex: str,
                   public_hex: str, domain: bytes) -> bool:
    try:
        if len(bytes.fromhex(public_hex)) != 32 or len(bytes.fromhex(signature_hex)) != 64:
            return False
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex)).verify(
            bytes.fromhex(signature_hex), domain + _canonical(body)
        )
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


class SovereignAutonomy:
    """Explicitly invoked local coordinator for the four requested nuclei.

    It never starts a background worker. Callers supply node keys and the
    trusted peer-key map; missing trust material fails closed.
    """

    def __init__(self, brain: "SovereignDigitalBrain", state_dir: str | Path,
                 *, node_id: str | None = None,
                 private_key: Ed25519PrivateKey | None = None,
                 trusted_peer_keys: dict[str, str] | None = None) -> None:
        self.brain = brain
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        if (node_id is None) != (private_key is None):
            raise SovereignAutonomyError("LOCAL_SIGNING_IDENTITY_INCOMPLETE")
        self.node_id = _peer_id(node_id) if node_id is not None else None
        self.private_key = private_key
        self.trusted_peer_keys = {}
        if private_key is not None and not isinstance(private_key, Ed25519PrivateKey):
            raise SovereignAutonomyError("LOCAL_SIGNING_KEY_INVALID")
        self.set_trusted_peer_keys(trusted_peer_keys or {})
        with closing(self._connect()) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS replicated_memory_events (
                origin_peer TEXT NOT NULL,
                event_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                subject_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at REAL NOT NULL,
                payload_digest TEXT NOT NULL,
                snapshot_digest TEXT NOT NULL,
                PRIMARY KEY(origin_peer,event_id)
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS autonomy_audit (
                operation_id TEXT PRIMARY KEY,
                nucleus TEXT NOT NULL,
                state TEXT NOT NULL,
                detail_json TEXT NOT NULL,
                created_at REAL NOT NULL
            )""")

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.brain.path, timeout=20, isolation_level="IMMEDIATE")
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
        return db

    def set_trusted_peer_keys(self, trusted_peer_keys: dict[str, str]) -> dict[str, Any]:
        """Install this node's locally administered peer-key pins; no remote lookup."""
        if not isinstance(trusted_peer_keys, dict) or len(trusted_peer_keys) > 500:
            raise SovereignAutonomyError("TRUSTED_PEER_KEY_SET_INVALID")
        validated: dict[str, str] = {}
        for peer, public_hex in trusted_peer_keys.items():
            peer = _peer_id(peer)
            if peer == self.node_id or not isinstance(public_hex, str) or len(public_hex) != 64:
                raise SovereignAutonomyError("TRUSTED_PEER_KEY_INVALID")
            try:
                if len(bytes.fromhex(public_hex)) != 32:
                    raise ValueError
            except ValueError as exc:
                raise SovereignAutonomyError("TRUSTED_PEER_KEY_INVALID") from exc
            validated[peer] = public_hex.lower()
        self.trusted_peer_keys = validated
        return {"trusted_peer_count": len(validated), "trust_source": "NODE_LOCAL_CONFIGURATION"}

    def configure_identity(self, node_id: str, private_key: Ed25519PrivateKey,
                           trusted_peer_keys: dict[str, str]) -> dict[str, Any]:
        """Attach an existing node key and local trust pins without generating keys."""
        peer = _peer_id(node_id)
        if not isinstance(private_key, Ed25519PrivateKey):
            raise SovereignAutonomyError("LOCAL_SIGNING_KEY_INVALID")
        if not isinstance(trusted_peer_keys, dict) or peer in trusted_peer_keys:
            raise SovereignAutonomyError("SELF_TRUST_ENTRY_REFUSED")
        previous_id = self.node_id
        self.node_id = peer
        try:
            trust = self.set_trusted_peer_keys(trusted_peer_keys)
        except Exception:
            self.node_id = previous_id
            raise
        self.private_key = private_key
        return {"node_id": peer, **trust, "identity_created": False}

    def _signing_identity(self) -> tuple[str, Ed25519PrivateKey]:
        if self.private_key is None or self.node_id is None:
            raise SovereignAutonomyError("LOCAL_SIGNING_IDENTITY_NOT_CONFIGURED")
        return self.node_id, self.private_key

    def build_replica_bundle(self, source_root: str | Path,
                             relative_paths: list[str]) -> dict[str, Any]:
        """Create a signed, hash-verified software bundle; never install it."""
        peer_id, key = self._signing_identity()
        if (not isinstance(relative_paths, list) or not 1 <= len(relative_paths) <= MAX_REPLICA_FILES
                or any(not isinstance(item, str) for item in relative_paths)):
            raise SovereignAutonomyError("REPLICA_FILE_LIST_INVALID")
        source = Path(source_root).expanduser()
        if source.is_symlink():
            raise SovereignAutonomyError("REPLICA_SOURCE_ROOT_SYMLINK_REFUSED")
        root = source.resolve(strict=True)
        files: dict[str, dict[str, str]] = {}
        total = 0
        for raw in sorted(set(relative_paths)):
            relative = _safe_relative(raw)
            target = root.joinpath(*PurePosixPath(relative).parts)
            current = root
            for part in PurePosixPath(relative).parts:
                current = current / part
                if current.is_symlink():
                    raise SovereignAutonomyError("REPLICA_SYMLINK_REFUSED")
            resolved = target.resolve(strict=True)
            if root not in resolved.parents or not resolved.is_file():
                raise SovereignAutonomyError("REPLICA_SOURCE_PATH_INVALID")
            content = resolved.read_bytes()
            total += len(content)
            if len(content) > MAX_REPLICA_FILE_BYTES or total > MAX_REPLICA_TOTAL_BYTES:
                raise SovereignAutonomyError("REPLICA_SIZE_LIMIT_EXCEEDED")
            files[relative] = {
                "sha256": _sha(content),
                "content_b64": base64.b64encode(content).decode("ascii"),
            }
        manifest = {
            "schema": "IAOGPT_SOVEREIGN_REPLICA_V1",
            "source_peer": peer_id,
            "created_at": time.time(),
            "files": {path: {"sha256": item["sha256"],
                             "bytes": len(base64.b64decode(item["content_b64"]))}
                      for path, item in files.items()},
        }
        signature = key.sign(REPLICA_DOMAIN + _canonical(manifest)).hex()
        digest = _sha(_canonical(manifest))
        self._audit("autonomous_replication", "SIGNED_BUNDLE_CREATED",
                    {"manifest_digest": digest, "file_count": len(files)})
        return {"manifest": manifest, "signature": signature,
                "public_key": _public_hex(key), "manifest_digest": digest,
                "files": files}

    def stage_replica_bundle(self, bundle: dict[str, Any],
                             quarantine_root: str | Path) -> dict[str, Any]:
        """Verify a trusted peer bundle and write files only to quarantine."""
        if not isinstance(bundle, dict) or not isinstance(bundle.get("manifest"), dict):
            raise SovereignAutonomyError("REPLICA_BUNDLE_INVALID")
        manifest = bundle["manifest"]
        peer = _peer_id(manifest.get("source_peer"))
        trusted = self.trusted_peer_keys.get(peer)
        if not isinstance(trusted, str) or len(trusted) != 64:
            raise SovereignAutonomyError("REPLICA_SOURCE_NOT_TRUSTED")
        if bundle.get("public_key") != trusted or manifest.get("schema") != "IAOGPT_SOVEREIGN_REPLICA_V1":
            raise SovereignAutonomyError("REPLICA_IDENTITY_MISMATCH")
        if not _verify_signed(manifest, bundle.get("signature", ""), trusted, REPLICA_DOMAIN):
            raise SovereignAutonomyError("REPLICA_SIGNATURE_INVALID")
        digest = _sha(_canonical(manifest))
        if bundle.get("manifest_digest") != digest:
            raise SovereignAutonomyError("REPLICA_MANIFEST_DIGEST_INVALID")
        entries, payloads = manifest.get("files"), bundle.get("files")
        if not isinstance(entries, dict) or not isinstance(payloads, dict) or not 1 <= len(entries) <= MAX_REPLICA_FILES:
            raise SovereignAutonomyError("REPLICA_FILE_LIST_INVALID")
        if set(entries) != set(payloads):
            raise SovereignAutonomyError("REPLICA_FILE_SET_MISMATCH")
        prepared: list[tuple[str, bytes]] = []
        total = 0
        for raw, metadata in entries.items():
            relative = _safe_relative(raw)
            item = payloads.get(raw)
            if not isinstance(metadata, dict) or not isinstance(item, dict):
                raise SovereignAutonomyError("REPLICA_FILE_METADATA_INVALID")
            try:
                content = base64.b64decode(item.get("content_b64", ""), validate=True)
            except (ValueError, TypeError):
                raise SovereignAutonomyError("REPLICA_CONTENT_ENCODING_INVALID")
            total += len(content)
            if (len(content) != metadata.get("bytes")
                    or _sha(content) != metadata.get("sha256")
                    or item.get("sha256") != metadata.get("sha256")):
                raise SovereignAutonomyError("REPLICA_FILE_HASH_MISMATCH")
            if len(content) > MAX_REPLICA_FILE_BYTES or total > MAX_REPLICA_TOTAL_BYTES:
                raise SovereignAutonomyError("REPLICA_SIZE_LIMIT_EXCEEDED")
            prepared.append((relative, content))
        quarantine = Path(quarantine_root).expanduser()
        quarantine.mkdir(parents=True, exist_ok=True, mode=0o700)
        if quarantine.is_symlink():
            raise SovereignAutonomyError("QUARANTINE_ROOT_SYMLINK_REFUSED")
        quarantine = quarantine.resolve(strict=True)
        destination = quarantine / peer / digest
        for directory in (quarantine / peer, destination):
            if directory.exists() and directory.is_symlink():
                raise SovereignAutonomyError("QUARANTINE_DIRECTORY_SYMLINK_REFUSED")
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        if quarantine not in destination.resolve(strict=True).parents:
            raise SovereignAutonomyError("QUARANTINE_PATH_ESCAPE")
        for relative, content in prepared:
            target = destination.joinpath(*PurePosixPath(relative).parts)
            current = destination
            for part in PurePosixPath(relative).parts[:-1]:
                current = current / part
                if current.exists() and current.is_symlink():
                    raise SovereignAutonomyError("QUARANTINE_DIRECTORY_SYMLINK_REFUSED")
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if target.exists() or target.is_symlink():
                if target.is_symlink() or target.read_bytes() != content:
                    raise SovereignAutonomyError("QUARANTINE_CONTENT_CONFLICT")
                continue
            temporary = target.with_name(target.name + ".tmp")
            if temporary.exists() or temporary.is_symlink():
                raise SovereignAutonomyError("QUARANTINE_TEMP_COLLISION")
            temporary.write_bytes(content)
            os.chmod(temporary, 0o600)
            os.replace(temporary, target)
        result = {"status": "STAGED_NOT_INSTALLED", "source_peer": peer,
                  "manifest_digest": digest, "files_staged": len(prepared),
                  "execution": "DENIED"}
        self._audit("autonomous_replication", result["status"], result)
        return result

    def export_memory_snapshot(self, *, limit: int = MAX_MEMORY_EVENTS) -> dict[str, Any]:
        """Export this node's append-only brain events in a signed snapshot."""
        peer, key = self._signing_identity()
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_MEMORY_EVENTS:
            raise SovereignAutonomyError("MEMORY_EXPORT_LIMIT_INVALID")
        with closing(self._connect()) as db:
            rows = db.execute(
                """SELECT event_id,event_type,subject_id,payload_json,created_at
                   FROM brain_events ORDER BY created_at,event_id LIMIT ?""", (limit,)
            ).fetchall()
        events = [{"event_id": row["event_id"], "event_type": row["event_type"],
                   "subject_id": row["subject_id"], "payload_json": row["payload_json"],
                   "created_at": row["created_at"]} for row in rows]
        body = {"schema": "IAOGPT_DISTRIBUTED_MEMORY_V1", "origin_peer": peer,
                "created_at": time.time(), "events": events}
        encoded = _canonical(body)
        if len(encoded) > MAX_MEMORY_BYTES:
            raise SovereignAutonomyError("MEMORY_SNAPSHOT_SIZE_LIMIT")
        digest = _sha(encoded)
        signature = key.sign(MEMORY_DOMAIN + encoded).hex()
        self._audit("distributed_memory", "SIGNED_SNAPSHOT_EXPORTED",
                    {"snapshot_digest": digest, "events": len(events)})
        return {"body": body, "digest": digest, "signature": signature,
                "public_key": _public_hex(key)}

    def import_memory_snapshot(self, snapshot: dict[str, Any]) -> dict[str, Any]:
        """Verify a pinned peer signature and merge its events append-only."""
        if not isinstance(snapshot, dict) or not isinstance(snapshot.get("body"), dict):
            raise SovereignAutonomyError("MEMORY_SNAPSHOT_INVALID")
        body = snapshot["body"]
        peer = _peer_id(body.get("origin_peer"))
        trusted = self.trusted_peer_keys.get(peer)
        if not isinstance(trusted, str) or len(trusted) != 64:
            raise SovereignAutonomyError("MEMORY_SOURCE_NOT_TRUSTED")
        encoded = _canonical(body)
        digest = _sha(encoded)
        if (len(encoded) > MAX_MEMORY_BYTES or snapshot.get("digest") != digest
                or snapshot.get("public_key") != trusted
                or body.get("schema") != "IAOGPT_DISTRIBUTED_MEMORY_V1"
                or not _verify_signed(body, snapshot.get("signature", ""), trusted, MEMORY_DOMAIN)):
            raise SovereignAutonomyError("MEMORY_SNAPSHOT_AUTHENTICATION_FAILED")
        events = body.get("events")
        if not isinstance(events, list) or len(events) > MAX_MEMORY_EVENTS:
            raise SovereignAutonomyError("MEMORY_EVENT_LIST_INVALID")
        inserted = duplicates = 0
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            for event in events:
                if not isinstance(event, dict) or set(event) != {
                    "event_id", "event_type", "subject_id", "payload_json", "created_at"
                }:
                    db.rollback()
                    raise SovereignAutonomyError("MEMORY_EVENT_INVALID")
                event_id, event_type = event["event_id"], event["event_type"]
                subject, payload_json, created_at = (
                    event["subject_id"], event["payload_json"], event["created_at"]
                )
                if (not isinstance(event_id, str) or not 1 <= len(event_id) <= 128
                        or not isinstance(event_type, str) or not 1 <= len(event_type) <= 80
                        or not isinstance(subject, str) or not 1 <= len(subject) <= 256
                        or not isinstance(payload_json, str) or len(payload_json.encode()) > 16_384
                        or isinstance(created_at, bool) or not isinstance(created_at, (int, float))
                        or created_at <= 0):
                    db.rollback()
                    raise SovereignAutonomyError("MEMORY_EVENT_INVALID")
                try:
                    parsed = json.loads(payload_json)
                except (TypeError, ValueError):
                    db.rollback()
                    raise SovereignAutonomyError("MEMORY_EVENT_PAYLOAD_INVALID")
                if not isinstance(parsed, dict):
                    db.rollback()
                    raise SovereignAutonomyError("MEMORY_EVENT_PAYLOAD_INVALID")
                event_digest = _sha(_canonical(event))
                previous = db.execute(
                    "SELECT payload_digest FROM replicated_memory_events WHERE origin_peer=? AND event_id=?",
                    (peer, event_id),
                ).fetchone()
                if previous:
                    if previous["payload_digest"] != event_digest:
                        db.rollback()
                        raise SovereignAutonomyError("MEMORY_EVENT_EQUIVOCATION")
                    duplicates += 1
                    continue
                db.execute(
                    """INSERT INTO replicated_memory_events
                       (origin_peer,event_id,event_type,subject_id,payload_json,created_at,
                        payload_digest,snapshot_digest) VALUES(?,?,?,?,?,?,?,?)""",
                    (peer, event_id, event_type, subject, payload_json,
                     float(created_at), event_digest, digest),
                )
                inserted += 1
            db.commit()
        result = {"status": "MERGED_APPEND_ONLY", "origin_peer": peer,
                  "snapshot_digest": digest, "inserted": inserted,
                  "duplicates": duplicates}
        self._audit("distributed_memory", result["status"], result)
        return result

    def propose_self_improvement(self, claim_id: str, objective: str,
                                 change_summary: str,
                                 validation_suites: list[str]) -> dict[str, Any]:
        """Create an evidence-linked improvement proposal; no source is executed."""
        if (not isinstance(validation_suites, list) or not 1 <= len(validation_suites) <= 8
                or any(not isinstance(item, str) or item not in {
                    "tests", "tests/test_sovereign_digital_brain.py",
                    "tests/test_sovereign_autonomy.py", "tests/test_repair_stager.py"
                } for item in validation_suites)):
            raise SovereignAutonomyError("IMPROVEMENT_TEST_SUITE_NOT_ALLOWLISTED")
        action = _canonical({
            "kind": "SELF_IMPROVEMENT_PROPOSAL",
            "change_summary": change_summary,
            "validation_suites": validation_suites,
            "stage": "QUARANTINE_ONLY",
            "execution": "DENIED",
        }).decode()
        proposal = self.brain.propose(
            claim_id, objective, action=action,
            required_capabilities=["evidence.read"],
        )
        self._audit("self_improvement", "PROPOSAL_QUARANTINED", {
            "proposal_id": proposal["proposal_id"],
            "validation_suites": validation_suites,
        })
        return {**proposal, "validation_suites": validation_suites,
                "source_changes": "NOT_APPLIED", "execution": "DENIED"}

    def stage_improvement(self, stager: Any, change_payload: dict[str, Any]) -> dict[str, Any]:
        """Stage a gated code change in a quarantine workspace; never deploy it."""
        stage = getattr(stager, "stage", None)
        if not callable(stage):
            raise SovereignAutonomyError("REPAIR_STAGER_REQUIRED")
        result = stage(change_payload)
        if not isinstance(result, dict) or result.get("status") != "STAGED_NOT_DEPLOYED":
            raise SovereignAutonomyError("IMPROVEMENT_STAGE_CONTRACT_INVALID")
        self._audit("self_improvement", "STAGED_NOT_DEPLOYED", {
            "repair_id": result.get("repair_id"),
            "files": len(result.get("files", [])),
        })
        return {**result, "execution": "DENIED", "deployment": "DISABLED"}

    def validate_improvement(self, *, source_root: str | Path,
                             repair_workspace: str | Path, repair_id: str,
                             state_dir: str | Path, image: str,
                             suite: str = "tests", timeout: int = 900) -> dict[str, Any]:
        """Run the existing no-network isolated repair suite and preserve its signed receipt."""
        from tools.isolated_repair_executor import run_isolated_suite
        result = run_isolated_suite(
            source_root=source_root, repair_workspace=repair_workspace,
            repair_id=repair_id, state_dir=state_dir, image=image,
            suite=suite, timeout=timeout,
        )
        self._audit("self_improvement", "ISOLATED_TESTS_PASSED", {
            "manifest_digest": result.get("manifest_digest"),
            "result_digest": result.get("result_digest"),
            "signed_receipt": result.get("signed_receipt"),
        })
        return {**result, "deployment": "DISABLED",
                "federated_promotion": "REQUIRES_INDEPENDENT_PEER_ATTESTATIONS"}

    def discover_and_expand(self, *, state_dir: str | Path,
                            federation_node: Any | None = None) -> dict[str, Any]:
        """Run one explicit discovery cycle and, if supplied, bilateral admission.

        No thread is started. Existing discovery only inventories candidates;
        federation_autonomous performs signature, consent, identity challenge
        and lease checks before enrollment.
        """
        from omega.external_network import build_network
        network = build_network(state_dir)
        discovery = network.run_cycle()
        admission: dict[str, Any] = {
            "status": "DISCOVERY_ONLY", "checked": 0, "enrolled": 0,
        }
        if federation_node is not None:
            from omega.federation_autonomous import run_discovered_cycle
            admission = run_discovered_cycle(
                federation_node, network.state_dir, network.registry_path
            )
        result = {"discovery": discovery, "admission": admission,
                  "background_worker_started": False,
                  "discovery_is_not_trust": True}
        self._audit("self_expansion", "EXPLICIT_DISCOVERY_CYCLE_COMPLETED", result)
        return result

    def status(self) -> dict[str, Any]:
        with closing(self._connect()) as db:
            replicated = int(db.execute(
                "SELECT COUNT(*) FROM replicated_memory_events"
            ).fetchone()[0])
            audits = db.execute(
                "SELECT nucleus,state,COUNT(*) AS n FROM autonomy_audit GROUP BY nucleus,state"
            ).fetchall()
        return {
            "autonomous_replication": "SIGNED_BUNDLE_AND_QUARANTINE_STAGING",
            "distributed_memory": "SIGNED_APPEND_ONLY_SNAPSHOT_SYNC",
            "self_improvement": "EVIDENCE_LINKED_QUARANTINED_PROPOSALS",
            "self_expansion": "EXPLICIT_DISCOVERY_AND_BILATERAL_ADMISSION",
            "replicated_memory_events": replicated,
            "operations": [
                {"nucleus": row["nucleus"], "state": row["state"], "count": int(row["n"])}
                for row in audits
            ],
            "live_p2p_transport": "NOT_ATTESTED",
            "independent_persistent_replica_count": "NOT_ATTESTED",
            "code_activation": "DISABLED",
            "central_coordinator_required": False,
        }

    def _audit(self, nucleus: str, state: str, detail: dict[str, Any]) -> None:
        operation_id = hashlib.sha256(_canonical({
            "nucleus": nucleus, "state": state, "detail": detail,
            "created_at": time.time(),
        })).hexdigest()
        with closing(self._connect()) as db:
            db.execute(
                """INSERT OR IGNORE INTO autonomy_audit
                   (operation_id,nucleus,state,detail_json,created_at)
                   VALUES(?,?,?,?,?)""",
                (operation_id, nucleus, state, _canonical(detail).decode(), time.time()),
            )
            db.commit()
