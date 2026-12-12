"""Quorum-gated, peer-verifiable release promotion.

A node may promote a staged repair into its immutable local release store only
after distinct, locally trusted peers sign independent isolated-test attestations.
This module never executes generated code, changes the running source tree, or
depends on a central coordinator. Each peer evaluates and stores releases locally.
"""
from __future__ import annotations

import ast
import base64
import hashlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path, PurePosixPath
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from omega.federation_identity import load_or_create_key

DOMAIN = b"IAOGPT_PEER_RELEASE_ATTESTATION_V1\x00"
MANIFEST_SCHEMA = "IAOGPT_PEER_RELEASE_MANIFEST_V1"
ATTESTATION_SCHEMA = "IAOGPT_PEER_RELEASE_ATTESTATION_V1"
TRUST_SCHEMA = "IAOGPT_TRUSTED_PEERS_V1"
MAX_ATTESTATION_AGE = 900
MAX_FILES = 6
MAX_FILE_BYTES = 16_000
MAX_TOTAL_BYTES = 24_000
ALLOWED_PREFIXES = ("omega/tools/", "omega/adapters/", "omega/p2p/")
PROTECTED_PARTS = frozenset({
    "operator_identity.py", "device_authority.py", "federation_identity.py",
    "federation_ledger.py", "identity_rollback_anchor.py", "self_evolution.py",
    "self_evolution_runtime.py", "task_worker.py", "server.py", "service.py",
    "store.py", "config.py", "llm_router.py", "egress.py",
})


class PromotionRejected(ValueError):
    """A release failed a local trust, integrity, or quorum gate."""


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _node_id(public_raw: bytes) -> str:
    return _sha(public_raw)[:16]


def _safe_path(value: Any) -> str:
    if not isinstance(value, str) or not value or len(value) > 180 or "\\" in value:
        raise PromotionRejected("INVALID_RELEASE_PATH")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise PromotionRejected("RELEASE_PATH_TRAVERSAL")
    normalized = path.as_posix()
    if not normalized.endswith(".py") or not normalized.startswith(ALLOWED_PREFIXES):
        raise PromotionRejected("RELEASE_PATH_OUTSIDE_ALLOWLIST")
    if path.name in PROTECTED_PARTS:
        raise PromotionRejected("PROTECTED_RELEASE_COMPONENT")
    if any(part.startswith(".") for part in path.parts):
        raise PromotionRejected("HIDDEN_RELEASE_PATH")
    return normalized


class PeerPromotionCoordinator:
    """Independent peer quorum and immutable local release store."""

    def __init__(
        self,
        state_dir: str | Path,
        repair_workspace: str | Path,
        *,
        trust_file: str | Path | None = None,
        local_identity_file: str | Path | None = None,
        quorum: int = 2,
    ) -> None:
        if isinstance(quorum, bool) or not isinstance(quorum, int) or not 2 <= quorum <= 20:
            raise PromotionRejected("PEER_QUORUM_OUT_OF_RANGE")
        self.state_dir = Path(state_dir).expanduser().resolve()
        self.workspace = Path(repair_workspace).expanduser().resolve()
        self.trust_file = Path(trust_file) if trust_file else (
            self.state_dir / "federation" / "trusted-peer-keys.json"
        )
        self.identity_file = Path(local_identity_file) if local_identity_file else (
            self.state_dir / "federation-node-ed25519.key"
        )
        self.key = load_or_create_key(self.identity_file)
        public_raw = self.key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.local_node_id = _node_id(public_raw)
        self.quorum = quorum
        self.inbox = self.state_dir / "federation" / "promotions" / "inbox"
        self.outbox = self.state_dir / "federation" / "promotions" / "outbox"
        self.releases = self.state_dir / "releases"
        for directory in (self.inbox, self.outbox, self.releases):
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.db_path = self.state_dir / "federation" / "peer-promotions.sqlite3"
        self._initialize()

    def _initialize(self) -> None:
        with closing(sqlite3.connect(self.db_path)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS consumed_attestations (
                digest TEXT NOT NULL, peer_id TEXT NOT NULL, signature_hash TEXT NOT NULL UNIQUE,
                consumed_at REAL NOT NULL, PRIMARY KEY(digest, peer_id))""")
            db.execute("""CREATE TABLE IF NOT EXISTS promoted_releases (
                digest TEXT PRIMARY KEY, release_path TEXT NOT NULL, promoted_at REAL NOT NULL,
                peer_ids_json TEXT NOT NULL)""")
            db.commit()
        os.chmod(self.db_path, 0o600)

    def pending_repair_ids(self) -> list[str]:
        root = self.workspace / ".repair-backups"
        if root.is_symlink() or not root.is_dir():
            return []
        result = []
        for item in sorted(root.iterdir()):
            if not re.fullmatch(r"[0-9a-f]{32}", item.name) or item.is_symlink():
                continue
            manifest = item / "manifest.json"
            if manifest.is_file() and not manifest.is_symlink():
                result.append(item.name)
        return result[:8]

    def build_manifest(self, repair_id: str) -> dict[str, Any]:
        if not re.fullmatch(r"[0-9a-f]{32}", repair_id or ""):
            raise PromotionRejected("INVALID_REPAIR_ID")
        backup_dir = self.workspace / ".repair-backups" / repair_id
        manifest_path = backup_dir / "manifest.json"
        if manifest_path.is_symlink() or not manifest_path.is_file():
            raise PromotionRejected("REPAIR_MANIFEST_NOT_FOUND")
        try:
            staged = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise PromotionRejected("REPAIR_MANIFEST_INVALID") from exc
        if staged.get("repair_id") != repair_id or not isinstance(staged.get("files"), list):
            raise PromotionRejected("REPAIR_MANIFEST_INVALID")
        if not 1 <= len(staged["files"]) <= MAX_FILES:
            raise PromotionRejected("REPAIR_FILE_COUNT_INVALID")
        files = []
        total = 0
        for item in staged["files"]:
            if not isinstance(item, dict):
                raise PromotionRejected("REPAIR_MANIFEST_INVALID")
            relative = _safe_path(item.get("path"))
            target = self.workspace / relative
            current = self.workspace
            for part in PurePosixPath(relative).parts:
                current = current / part
                if current.is_symlink():
                    raise PromotionRejected("REPAIR_SYMLINK_REFUSED")
            if not target.is_file() or target.is_symlink():
                raise PromotionRejected("STAGED_FILE_MISSING")
            if not target.resolve().is_relative_to(self.workspace):
                raise PromotionRejected("REPAIR_PATH_ESCAPES_WORKSPACE")
            content = target.read_bytes()
            total += len(content)
            if len(content) > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES:
                raise PromotionRejected("REPAIR_SIZE_LIMIT_EXCEEDED")
            if _sha(content) != item.get("after_sha256"):
                raise PromotionRejected("STAGED_FILE_DIGEST_MISMATCH")
            try:
                ast.parse(content.decode("utf-8"), filename=relative)
            except (UnicodeDecodeError, SyntaxError) as exc:
                raise PromotionRejected("STAGED_FILE_SYNTAX_INVALID") from exc
            files.append({"path": relative, "sha256": _sha(content), "bytes": len(content)})
        body = {
            "schema": MANIFEST_SCHEMA,
            "repair_id": repair_id,
            "files": sorted(files, key=lambda x: x["path"]),
        }
        digest = _sha(_canonical(body))
        return {**body, "manifest_digest": digest}

    def _trusted_keys(self) -> dict[str, bytes]:
        path = self.trust_file
        if path.is_symlink() or not path.is_file():
            raise PromotionRejected("LOCAL_PEER_TRUST_STORE_MISSING")
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise PromotionRejected("LOCAL_PEER_TRUST_STORE_INVALID") from exc
        if (not isinstance(document, dict) or document.get("schema") != TRUST_SCHEMA
                or not isinstance(document.get("peers"), list)):
            raise PromotionRejected("LOCAL_PEER_TRUST_STORE_INVALID")
        trusted: dict[str, bytes] = {}
        for item in document["peers"]:
            if not isinstance(item, dict) or item.get("enabled") is not True:
                continue
            peer_id, encoded = item.get("node_id"), item.get("public_key")
            if not isinstance(peer_id, str) or not re.fullmatch(r"[0-9a-f]{16}", peer_id):
                continue
            if not isinstance(encoded, str) or not re.fullmatch(r"[0-9a-f]{64}", encoded):
                continue
            public_raw = bytes.fromhex(encoded)
            if _node_id(public_raw) != peer_id:
                continue
            trusted[peer_id] = public_raw
        if len(trusted) < self.quorum:
            raise PromotionRejected("TRUSTED_PEER_SET_BELOW_QUORUM")
        return trusted

    @staticmethod
    def create_test_receipt(evidence: dict[str, Any], key: Ed25519PrivateKey) -> dict[str, Any]:
        required = {
            "schema": "IAOGPT_ISOLATED_TEST_RESULT_V1",
            "container_network": "none",
            "root_filesystem": "read_only",
            "capabilities": "dropped_all",
            "exit_code": 0,
        }
        if not isinstance(evidence, dict) or any(evidence.get(k) != v for k, v in required.items()):
            raise PromotionRejected("ISOLATED_TEST_RECEIPT_SANDBOX_INVALID")
        if (not re.fullmatch(r"[0-9a-f]{64}", str(evidence.get("manifest_digest", "")))
                or not isinstance(evidence.get("suite"), str) or not evidence["suite"]
                or not isinstance(evidence.get("image"), str) or not evidence["image"]
                or not isinstance(evidence.get("completed_at"), (int, float))
                or not isinstance(evidence.get("timeout_seconds"), int)
                or not 1 <= evidence["timeout_seconds"] <= 1800
                or not isinstance(evidence.get("output"), str)
                or len(evidence["output"].encode("utf-8")) > 64_000):
            raise PromotionRejected("ISOLATED_TEST_RECEIPT_EVIDENCE_INVALID")
        public_raw = key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        body = {
            **evidence,
            "result_digest": _sha(_canonical(evidence)),
            "node_id": _node_id(public_raw),
            "public_key": public_raw.hex(),
        }
        signature = key.sign(b"IAOGPT_ISOLATED_TEST_RECEIPT_V1\x00" + _canonical(body))
        return {**body, "receipt_signature": base64.b64encode(signature).decode("ascii")}

    @staticmethod
    def verify_test_receipt(
        receipt: Any, *, expected_manifest_digest: str,
        trusted_public_key: bytes, expected_node_id: str,
    ) -> dict[str, Any]:
        if not isinstance(receipt, dict) or len(_canonical(receipt)) > 96_000:
            raise PromotionRejected("ISOLATED_TEST_RECEIPT_INVALID")
        body = {k: v for k, v in receipt.items() if k != "receipt_signature"}
        if (body.get("schema") != "IAOGPT_ISOLATED_TEST_RESULT_V1"
                or body.get("manifest_digest") != expected_manifest_digest
                or body.get("node_id") != expected_node_id
                or body.get("public_key") != trusted_public_key.hex()
                or body.get("container_network") != "none"
                or body.get("root_filesystem") != "read_only"
                or body.get("capabilities") != "dropped_all"
                or body.get("exit_code") != 0
                or not isinstance(body.get("suite"), str) or not body["suite"]
                or not isinstance(body.get("completed_at"), (int, float))
                or abs(time.time() - float(body["completed_at"])) > MAX_ATTESTATION_AGE
                or not re.fullmatch(r"[0-9a-f]{64}", str(body.get("result_digest", "")))):
            raise PromotionRejected("ISOLATED_TEST_RECEIPT_BINDING_INVALID")
        evidence = {k: v for k, v in body.items()
                    if k not in {"result_digest", "node_id", "public_key"}}
        if _sha(_canonical(evidence)) != body["result_digest"]:
            raise PromotionRejected("ISOLATED_TEST_RESULT_DIGEST_MISMATCH")
        try:
            signature = base64.b64decode(receipt["receipt_signature"], validate=True)
            Ed25519PublicKey.from_public_bytes(trusted_public_key).verify(
                signature, b"IAOGPT_ISOLATED_TEST_RECEIPT_V1\x00" + _canonical(body)
            )
        except Exception as exc:
            raise PromotionRejected("ISOLATED_TEST_RECEIPT_SIGNATURE_INVALID") from exc
        return body

    @staticmethod
    def create_attestation(
        manifest_digest: str,
        key: Ed25519PrivateKey,
        *,
        test_suite: str,
        test_result_digest: str,
        test_receipt: dict[str, Any],
        now: float | None = None,
    ) -> dict[str, Any]:
        """Create a peer approval only after that peer's isolated suite has passed."""
        if not re.fullmatch(r"[0-9a-f]{64}", manifest_digest or ""):
            raise PromotionRejected("INVALID_MANIFEST_DIGEST")
        if not isinstance(test_suite, str) or not test_suite or len(test_suite) > 160:
            raise PromotionRejected("INVALID_TEST_SUITE")
        if not re.fullmatch(r"[0-9a-f]{64}", test_result_digest or ""):
            raise PromotionRejected("ISOLATED_TEST_EVIDENCE_REQUIRED")
        public_raw = key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        body = {
            "schema": ATTESTATION_SCHEMA,
            "node_id": _node_id(public_raw),
            "public_key": public_raw.hex(),
            "manifest_digest": manifest_digest,
            "decision": "APPROVE",
            "qualification": "ISOLATED_TESTS_PASSED",
            "test_suite": test_suite,
            "test_result_digest": test_result_digest,
            "test_receipt": test_receipt,
            "issued_at": float(time.time() if now is None else now),
            "nonce": os.urandom(32).hex(),
        }
        signature = key.sign(DOMAIN + _canonical(body))
        return {**body, "signature": base64.b64encode(signature).decode("ascii")}

    def _verify_attestations(self, manifest_digest: str) -> list[dict[str, Any]]:
        trusted = self._trusted_keys()
        valid: dict[str, dict[str, Any]] = {}
        now = time.time()
        for path in sorted(self.inbox.glob(manifest_digest + "-*.json")):
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 96_000:
                continue
            try:
                item = json.loads(path.read_text(encoding="utf-8"))
                peer_id, public_hex = item["node_id"], item["public_key"]
                if (item.get("schema") != ATTESTATION_SCHEMA
                        or item.get("manifest_digest") != manifest_digest
                        or item.get("decision") != "APPROVE"
                        or item.get("qualification") != "ISOLATED_TESTS_PASSED"
                        or not isinstance(item.get("test_suite"), str)
                        or not re.fullmatch(r"[0-9a-f]{64}", item.get("test_result_digest", ""))
                        or not re.fullmatch(r"[0-9a-f]{64}", item.get("nonce", ""))
                        or not isinstance(item.get("issued_at"), (int, float))
                        or abs(now - float(item["issued_at"])) > MAX_ATTESTATION_AGE
                        or not isinstance(peer_id, str) or peer_id not in trusted
                        or public_hex != trusted[peer_id].hex()
                        or peer_id == self.local_node_id):
                    continue
                receipt = self.verify_test_receipt(
                    item.get("test_receipt"), expected_manifest_digest=manifest_digest,
                    trusted_public_key=trusted[peer_id], expected_node_id=peer_id,
                )
                if (receipt["result_digest"] != item["test_result_digest"]
                        or receipt["suite"] != item["test_suite"]):
                    continue
                signature = base64.b64decode(item["signature"], validate=True)
                body = {k: v for k, v in item.items() if k != "signature"}
                Ed25519PublicKey.from_public_bytes(trusted[peer_id]).verify(
                    signature, DOMAIN + _canonical(body)
                )
                valid[peer_id] = item
            except (OSError, ValueError, KeyError, TypeError, InvalidSignature):
                continue
        if len(valid) < self.quorum:
            raise PromotionRejected("PEER_QUORUM_NOT_MET")
        return [valid[key] for key in sorted(valid)[:self.quorum]]

    def promote(self, repair_id: str) -> dict[str, Any]:
        manifest = self.build_manifest(repair_id)
        digest = manifest["manifest_digest"]
        attestations = self._verify_attestations(digest)
        peer_ids = sorted(item["node_id"] for item in attestations)
        with closing(sqlite3.connect(self.db_path, timeout=30)) as db:
            previous = db.execute(
                "SELECT release_path FROM promoted_releases WHERE digest=?", (digest,)
            ).fetchone()
            if previous:
                return {"status": "ALREADY_PROMOTED", "manifest_digest": digest,
                        "release_path": previous[0], "attesting_peers": peer_ids}
            for item in attestations:
                signature_hash = _sha(base64.b64decode(item["signature"]))
                try:
                    db.execute(
                        "INSERT INTO consumed_attestations VALUES(?,?,?,?)",
                        (digest, item["node_id"], signature_hash, time.time()),
                    )
                except sqlite3.IntegrityError as exc:
                    raise PromotionRejected("ATTESTATION_REPLAY_OR_ALREADY_CONSUMED") from exc
            db.commit()

        destination = self.releases / digest
        if destination.exists():
            raise PromotionRejected("RELEASE_PATH_ALREADY_EXISTS_UNINDEXED")
        temp = Path(tempfile.mkdtemp(prefix=".release-", dir=self.releases))
        try:
            for item in manifest["files"]:
                relative = _safe_path(item["path"])
                source = self.workspace / relative
                content = source.read_bytes()
                if _sha(content) != item["sha256"]:
                    raise PromotionRejected("STAGED_FILE_CHANGED_DURING_PROMOTION")
                target = temp / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("xb") as stream:
                    stream.write(content)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.chmod(target, 0o500)
            signed_body = {
                "schema": "IAOGPT_PEER_PROMOTED_RELEASE_V1",
                "manifest": manifest,
                "attesting_peers": peer_ids,
                # Carry the original signed approvals and isolated-test receipts so
                # every receiving peer can independently re-verify the quorum.
                "attestations": attestations,
                "promoted_by": self.local_node_id,
                "promoted_at": time.time(),
            }
            signed_body["signature"] = base64.b64encode(
                self.key.sign(DOMAIN + _canonical(signed_body))
            ).decode("ascii")
            metadata = temp / "promotion.json"
            metadata.write_text(json.dumps(signed_body, sort_keys=True), encoding="utf-8")
            os.chmod(metadata, 0o400)
            os.replace(temp, destination)
        except Exception:
            shutil.rmtree(temp, ignore_errors=True)
            raise

        with closing(sqlite3.connect(self.db_path, timeout=30)) as db:
            db.execute(
                "INSERT INTO promoted_releases VALUES(?,?,?,?)",
                (digest, str(destination), time.time(), json.dumps(peer_ids)),
            )
            db.commit()
        envelope = destination / "promotion.json"
        outbox_file = self.outbox / (digest + ".json")
        temporary = outbox_file.with_suffix(".tmp")
        temporary.write_bytes(envelope.read_bytes())
        os.chmod(temporary, 0o400)
        os.replace(temporary, outbox_file)
        return {
            "status": "PROMOTED_TO_IMMUTABLE_LOCAL_RELEASE",
            "manifest_digest": digest,
            "release_path": str(destination),
            "attesting_peers": peer_ids,
            "activation": "NOT_ACTIVATED_RUNNING_PROCESS_UNCHANGED",
            "distribution": "SIGNED_OUTBOX_PENDING_P2P_REPLICATION",
        }

    def recovery_status(self) -> dict[str, Any]:
        """Verify local promoted releases after restart; never execute release code."""
        checked = 0
        invalid = 0
        with closing(sqlite3.connect(self.db_path)) as db:
            rows = db.execute(
                "SELECT digest, release_path FROM promoted_releases ORDER BY promoted_at DESC"
            ).fetchall()
        for digest, raw_path in rows:
            checked += 1
            path = Path(raw_path)
            try:
                if path.is_symlink() or not path.is_dir() or path.resolve().parent != self.releases:
                    raise ValueError("RELEASE_PATH_INVALID")
                envelope = json.loads((path / "promotion.json").read_text(encoding="utf-8"))
                signature = base64.b64decode(envelope.pop("signature"), validate=True)
                body = dict(envelope)
                pub = self.key.public_key()
                pub.verify(signature, DOMAIN + _canonical(body))
                manifest = body["manifest"]
                if manifest.get("manifest_digest") != digest:
                    raise ValueError("RELEASE_DIGEST_MISMATCH")
                for item in manifest["files"]:
                    target = path / _safe_path(item["path"])
                    if target.is_symlink() or not target.is_file() or _sha(target.read_bytes()) != item["sha256"]:
                        raise ValueError("RELEASE_FILE_DIGEST_MISMATCH")
            except Exception:
                invalid += 1
        return {
            "status": "RECOVERY_READY" if checked and invalid == 0 else "NO_VALID_RELEASE" if not checked else "RECOVERY_DEGRADED",
            "checked_releases": checked,
            "invalid_releases": invalid,
            "activation": "NOT_ACTIVATED_RUNNING_PROCESS_UNCHANGED",
        }
