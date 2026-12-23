"""Deterministic policy gate for autonomous IAOGPT source-change proposals.

Model output is untrusted data. Candidate paths are limited, protected
sovereignty/identity components are excluded, and process execution primitives
are rejected before any quarantine write.
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
from pathlib import PurePosixPath
from typing import Any, Mapping

POLICY_VERSION = "IAOGPT_SOVEREIGN_CHANGE_GATE_V1"
MAX_FILES = 6
MAX_FILE_BYTES = 16_000
MAX_TOTAL_BYTES = 24_000
ALLOWED_PREFIXES = ("omega/tools/", "omega/adapters/", "omega/p2p/")
PROTECTED_NAMES = frozenset({
    "operator_identity.py", "device_authority.py", "federation_identity.py",
    "federation_ledger.py", "identity_rollback_anchor.py", "self_evolution.py",
    "self_evolution_runtime.py", "task_worker.py", "server.py", "service.py",
    "store.py", "config.py", "llm_router.py", "egress.py",
})
FORBIDDEN_IMPORTS = frozenset({"subprocess", "pty", "commands"})
FORBIDDEN_CALLS = frozenset({"eval", "exec", "compile", "__import__"})


class SovereignChangeRejected(ValueError):
    """A candidate change failed the deterministic sovereignty gate."""


def _path(raw: Any) -> str:
    if not isinstance(raw, str) or not raw or len(raw) > 180:
        raise SovereignChangeRejected("INVALID_CHANGE_PATH")
    if "\\" in raw or raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
        raise SovereignChangeRejected("NON_PORTABLE_CHANGE_PATH")
    path = PurePosixPath(raw)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise SovereignChangeRejected("PATH_TRAVERSAL_REFUSED")
    normalized = path.as_posix()
    if not normalized.endswith(".py") or not normalized.startswith(ALLOWED_PREFIXES):
        raise SovereignChangeRejected("PATH_OUTSIDE_AUTONOMOUS_CHANGE_SCOPE")
    if any(part.startswith(".") for part in path.parts) or path.name in PROTECTED_NAMES:
        raise SovereignChangeRejected("PROTECTED_OR_HIDDEN_COMPONENT")
    return normalized


def _inspect_python(path: str, source: str) -> None:
    try:
        tree = ast.parse(source, filename=path)
    except SyntaxError as exc:
        raise SovereignChangeRejected("PYTHON_SYNTAX_INVALID") from exc
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = {alias.name.split(".", 1)[0] for alias in node.names}
            if names & FORBIDDEN_IMPORTS:
                raise SovereignChangeRejected("PROCESS_EXECUTION_IMPORT_REFUSED")
        elif isinstance(node, ast.ImportFrom):
            if (node.module or "").split(".", 1)[0] in FORBIDDEN_IMPORTS:
                raise SovereignChangeRejected("PROCESS_EXECUTION_IMPORT_REFUSED")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_CALLS:
                raise SovereignChangeRejected("DYNAMIC_CODE_EXECUTION_REFUSED")
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"system", "popen"}:
                raise SovereignChangeRejected("SHELL_EXECUTION_REFUSED")


def validate_change_proposal(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Validate proposal shape, path scope, syntax and non-execution invariants."""
    if not isinstance(payload, Mapping):
        raise SovereignChangeRejected("PROPOSAL_MUST_BE_OBJECT")
    files = payload.get("files")
    if not isinstance(files, dict) or not files or len(files) > MAX_FILES:
        raise SovereignChangeRejected("CHANGE_FILES_REQUIRED_OR_LIMIT_EXCEEDED")
    total = 0
    entries = []
    for raw_path, spec in sorted(files.items(), key=lambda item: str(item[0])):
        path = _path(raw_path)
        if not isinstance(spec, dict):
            raise SovereignChangeRejected("CHANGE_FILE_SPEC_INVALID")
        content = spec.get("content")
        expected = spec.get("expected_sha256", "")
        if not isinstance(content, str) or not isinstance(expected, str):
            raise SovereignChangeRejected("CHANGE_CONTENT_INVALID")
        data = content.encode("utf-8")
        total += len(data)
        if len(data) > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES:
            raise SovereignChangeRejected("CHANGE_SIZE_LIMIT_EXCEEDED")
        if "\x00" in content:
            raise SovereignChangeRejected("BINARY_CONTENT_REFUSED")
        if expected and not re.fullmatch(r"[0-9a-f]{64}", expected):
            raise SovereignChangeRejected("BASE_DIGEST_FORMAT_INVALID")
        _inspect_python(path, content)
        entries.append({
            "path": path,
            "expected_sha256": expected,
            "proposed_sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
        })
    canonical = json.dumps(
        {"policy": POLICY_VERSION, "files": entries},
        sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")
    return {
        "policy": POLICY_VERSION,
        "status": "SOVEREIGN_CHANGE_GATE_PASSED",
        "files": entries,
        "proposal_digest": hashlib.sha256(canonical).hexdigest(),
        "execution": "DATA_ONLY_QUARANTINE",
        "live_activation": "DENIED",
        "independent_peer_quorum": "REQUIRED_BEFORE_PROMOTION",
    }
