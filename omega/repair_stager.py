"""Quarantined, reversible source-repair staging for IAOGPT.

This component accepts model-proposed Python file replacements as DATA. It does
not execute generated code, invoke a shell, install packages, deploy, or alter
the active runtime. Changes are staged in a persistent workspace for CI and
peer review. Every file is constrained by path, size, syntax, base digest and
the deterministic sovereign change gate.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import uuid
from pathlib import Path, PurePosixPath
from typing import Any

from omega.sovereign_change_gate import SovereignChangeRejected, validate_change_proposal

MAX_FILES = 6
MAX_FILE_BYTES = 16_000
MAX_TOTAL_BYTES = 24_000
REPAIRABLE_PREFIXES = ("omega/tools/", "omega/adapters/", "omega/p2p/")
PROTECTED_PARTS = frozenset({
    "operator_identity.py", "device_authority.py", "federation_identity.py",
    "federation_ledger.py", "identity_rollback_anchor.py", "self_evolution.py",
    "self_evolution_runtime.py", "task_worker.py", "server.py", "service.py",
    "store.py", "config.py", "llm_router.py", "egress.py",
})


class RepairRejected(ValueError):
    """A proposed repair violates the staging policy."""


def _safe_relative_path(raw: Any) -> str:
    if not isinstance(raw, str) or not raw or len(raw) > 180:
        raise RepairRejected("INVALID_REPAIR_PATH")
    if "\\" in raw or raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
        raise RepairRejected("NON_PORTABLE_REPAIR_PATH")
    path = PurePosixPath(raw)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise RepairRejected("PATH_TRAVERSAL_REFUSED")
    normalized = path.as_posix()
    if not normalized.endswith(".py") or not normalized.startswith(REPAIRABLE_PREFIXES):
        raise RepairRejected("PATH_OUTSIDE_REPAIR_SCOPE")
    if any(part.startswith(".") for part in path.parts):
        raise RepairRejected("HIDDEN_PATH_REFUSED")
    if path.name in PROTECTED_PARTS:
        raise RepairRejected("PROTECTED_COMPONENT_REFUSED")
    return normalized


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _target(root: Path, relative: str) -> Path:
    current = root
    for part in PurePosixPath(relative).parts:
        current = current / part
        if current.is_symlink():
            raise RepairRejected("SYMLINK_PATH_REFUSED")
    resolved = current.resolve()
    if not resolved.is_relative_to(root):
        raise RepairRejected("PATH_ESCAPES_WORKSPACE")
    return current


class CodeRepairStager:
    """Apply bounded source edits to a quarantine workspace with rollback."""

    def __init__(self, workspace: str | Path):
        self.workspace = Path(workspace).expanduser().resolve()
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.backups = self.workspace / ".repair-backups"
        self.backups.mkdir(mode=0o700, exist_ok=True)
        if self.backups.is_symlink():
            raise RepairRejected("BACKUP_DIRECTORY_SYMLINK")

    def stage(self, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            gate = validate_change_proposal(payload)
        except SovereignChangeRejected as exc:
            raise RepairRejected(str(exc)) from exc
        files = payload.get("files")
        if not isinstance(files, dict) or not files or len(files) > MAX_FILES:
            raise RepairRejected("REPAIR_FILES_REQUIRED_OR_LIMIT_EXCEEDED")
        repair_id = uuid.uuid4().hex
        prepared: list[tuple[str, Path, bytes, bytes | None]] = []
        total = 0
        for raw_path, spec in files.items():
            relative = _safe_relative_path(raw_path)
            if not isinstance(spec, dict):
                raise RepairRejected("REPAIR_FILE_SPEC_INVALID")
            content = spec.get("content")
            expected = spec.get("expected_sha256", "")
            if not isinstance(content, str) or not isinstance(expected, str):
                raise RepairRejected("REPAIR_CONTENT_INVALID")
            encoded = content.encode("utf-8")
            total += len(encoded)
            if len(encoded) > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES:
                raise RepairRejected("REPAIR_SIZE_LIMIT_EXCEEDED")
            if "\x00" in content:
                raise RepairRejected("BINARY_CONTENT_REFUSED")
            try:
                ast.parse(content, filename=relative)
            except SyntaxError as exc:
                raise RepairRejected("REPAIR_PYTHON_SYNTAX_INVALID") from exc
            target = _target(self.workspace, relative)
            previous = target.read_bytes() if target.exists() else None
            if previous is None:
                if expected != "":
                    raise RepairRejected("NEW_FILE_BASE_DIGEST_MISMATCH")
            elif not re.fullmatch(r"[0-9a-f]{64}", expected) or _digest(previous) != expected:
                raise RepairRejected("BASE_DIGEST_MISMATCH")
            prepared.append((relative, target, encoded, previous))

        backup_dir = self.backups / repair_id
        backup_dir.mkdir(mode=0o700)
        manifest = []
        written: list[tuple[Path, bytes | None]] = []
        try:
            for relative, target, content, previous in prepared:
                if previous is not None:
                    backup_path = backup_dir / relative
                    backup_path.parent.mkdir(parents=True, exist_ok=True)
                    backup_path.write_bytes(previous)
                    os.chmod(backup_path, 0o600)
                target.parent.mkdir(parents=True, exist_ok=True)
                temp = target.with_name(target.name + "." + repair_id + ".tmp")
                if temp.exists() or temp.is_symlink():
                    raise RepairRejected("TEMP_PATH_COLLISION")
                temp.write_bytes(content)
                os.chmod(temp, 0o600)
                os.replace(temp, target)
                written.append((target, previous))
                manifest.append({
                    "path": relative,
                    "before_sha256": _digest(previous) if previous is not None else None,
                    "after_sha256": _digest(content),
                    "bytes": len(content),
                })
            manifest_data = {
                "repair_id": repair_id,
                "status": "STAGED_NOT_DEPLOYED",
                "change_gate": gate,
                "files": manifest,
            }
            manifest_path = backup_dir / "manifest.json"
            manifest_path.write_text(json.dumps(manifest_data, sort_keys=True), encoding="utf-8")
            os.chmod(manifest_path, 0o600)
        except Exception:
            for target, previous in reversed(written):
                if previous is None:
                    target.unlink(missing_ok=True)
                else:
                    rollback = target.with_name(target.name + "." + repair_id + ".rollback")
                    rollback.write_bytes(previous)
                    os.chmod(rollback, 0o600)
                    os.replace(rollback, target)
            raise
        return manifest_data

    def rollback(self, repair_id: str) -> dict[str, Any]:
        """Restore the exact pre-repair bytes if no later writer changed the patch."""
        if not isinstance(repair_id, str) or not re.fullmatch(r"[0-9a-f]{32}", repair_id):
            raise RepairRejected("INVALID_REPAIR_ID")
        backup_dir = self.backups / repair_id
        manifest_path = backup_dir / "manifest.json"
        if manifest_path.is_symlink() or not manifest_path.is_file():
            raise RepairRejected("REPAIR_MANIFEST_NOT_FOUND")
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise RepairRejected("REPAIR_MANIFEST_INVALID") from exc
        if manifest.get("repair_id") != repair_id or not isinstance(manifest.get("files"), list):
            raise RepairRejected("REPAIR_MANIFEST_INVALID")
        prepared = []
        for item in manifest["files"]:
            if not isinstance(item, dict):
                raise RepairRejected("REPAIR_MANIFEST_INVALID")
            relative = _safe_relative_path(item.get("path"))
            target = _target(self.workspace, relative)
            if not target.is_file() or target.is_symlink():
                raise RepairRejected("ROLLBACK_TARGET_MISSING")
            current = target.read_bytes()
            if _digest(current) != item.get("after_sha256"):
                raise RepairRejected("ROLLBACK_TARGET_CHANGED")
            before_digest = item.get("before_sha256")
            if before_digest is None:
                previous = None
            else:
                backup = backup_dir / relative
                if backup.is_symlink() or not backup.is_file():
                    raise RepairRejected("ROLLBACK_BACKUP_MISSING")
                previous = backup.read_bytes()
                if _digest(previous) != before_digest:
                    raise RepairRejected("ROLLBACK_BACKUP_DIGEST_MISMATCH")
            prepared.append((target, previous))
        restored = []
        for target, previous in reversed(prepared):
            if previous is None:
                target.unlink()
            else:
                temp = target.with_name(target.name + "." + repair_id + ".rollback")
                if temp.exists() or temp.is_symlink():
                    raise RepairRejected("ROLLBACK_TEMP_COLLISION")
                temp.write_bytes(previous)
                os.chmod(temp, 0o600)
                os.replace(temp, target)
            restored.append(str(target.relative_to(self.workspace)))
        return {"repair_id": repair_id, "status": "ROLLED_BACK", "restored": restored}

    def validate(self, repair_id: str) -> dict[str, Any]:
        """Verify staged file digests and syntax without importing or executing code."""
        if not isinstance(repair_id, str) or not re.fullmatch(r"[0-9a-f]{32}", repair_id):
            raise RepairRejected("INVALID_REPAIR_ID")
        backup_dir = self.backups / repair_id
        manifest_path = backup_dir / "manifest.json"
        if manifest_path.is_symlink() or not manifest_path.is_file():
            raise RepairRejected("REPAIR_MANIFEST_NOT_FOUND")
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise RepairRejected("REPAIR_MANIFEST_INVALID") from exc
        if manifest.get("repair_id") != repair_id or not isinstance(manifest.get("files"), list):
            raise RepairRejected("REPAIR_MANIFEST_INVALID")
        validated = []
        for item in manifest["files"]:
            if not isinstance(item, dict):
                raise RepairRejected("REPAIR_MANIFEST_INVALID")
            relative = _safe_relative_path(item.get("path"))
            target = _target(self.workspace, relative)
            if target.is_symlink() or not target.is_file():
                raise RepairRejected("STAGED_FILE_MISSING")
            content = target.read_bytes()
            if _digest(content) != item.get("after_sha256"):
                raise RepairRejected("STAGED_FILE_DIGEST_MISMATCH")
            try:
                ast.parse(content.decode("utf-8"), filename=relative)
            except (UnicodeDecodeError, SyntaxError) as exc:
                raise RepairRejected("STAGED_FILE_SYNTAX_INVALID") from exc
            validated.append(relative)
        return {"repair_id": repair_id, "status": "STATIC_VALIDATION_PASSED",
                "validated_files": validated,
                "proposal_digest": manifest.get("change_gate", {}).get("proposal_digest")}
