"""Read-only ECC <-> IAO federation adapter.

ECC is a configuration/agent harness, not a network daemon by itself. This
module lets an explicitly operated ECC sidecar and an IAO node speak the
existing Ed25519 federation protocol. It exposes Markdown catalogs only;
hooks, shell commands, MCP tools, credentials and model execution are never
exported as remotely executable capabilities.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from omega.federation import Node
from omega.tools.registry import ToolRegistry, ToolSpec

_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_MAX_DOCUMENT_BYTES = 16_000
_MAX_ITEMS = 256


def _validate_empty(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or value:
        raise ValueError("EMPTY_OBJECT_REQUIRED")
    return {}


def _validate_skill_read(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != {"skill_id"}:
        raise ValueError("INVALID_SKILL_READ_INPUT")
    skill_id = value.get("skill_id")
    if not isinstance(skill_id, str) or not _ID.fullmatch(skill_id):
        raise ValueError("INVALID_SKILL_ID")
    return {"skill_id": skill_id}


def _verify_catalog(value: Any) -> str:
    return "PASS" if isinstance(value, dict) and isinstance(value.get("items"), list) else "FAIL"


def _verify_document(value: Any) -> str:
    if not isinstance(value, dict):
        return "FAIL"
    content = value.get("content")
    digest = value.get("sha256")
    return "PASS" if isinstance(content, str) and isinstance(digest, str) and hashlib.sha256(content.encode()).hexdigest() == digest else "FAIL"


class RepositoryCatalog:
    """Expose only allowlisted Markdown files under agents/ and skills/."""

    def __init__(self, repository_root: str | Path, *, namespace: str) -> None:
        if namespace not in {"ecc", "iao"}:
            raise ValueError("UNSUPPORTED_FEDERATION_NAMESPACE")
        self.root = Path(repository_root).resolve(strict=True)
        if self.root.is_symlink() or not self.root.is_dir():
            raise ValueError("REPOSITORY_ROOT_INVALID")
        self.namespace = namespace

    def _safe_file(self, path: Path) -> bytes:
        if path.is_symlink() or path.parent.is_symlink() or not path.is_file():
            raise ValueError("CATALOG_RESOURCE_UNAVAILABLE")
        resolved = path.resolve(strict=True)
        if not resolved.is_relative_to(self.root):
            raise ValueError("CATALOG_PATH_REJECTED")
        data = resolved.read_bytes()
        if not 1 <= len(data) <= _MAX_DOCUMENT_BYTES:
            raise ValueError("CATALOG_DOCUMENT_SIZE_INVALID")
        data.decode("utf-8")
        return data

    def _agent_files(self) -> list[tuple[str, Path]]:
        directory = self.root / "agents"
        if directory.is_symlink() or not directory.is_dir():
            return []
        rows = []
        for path in sorted(directory.glob("*.md")):
            name = path.stem
            if self.namespace == "iao" and name.startswith("iao-"):
                name = name[4:]
            if _ID.fullmatch(name) and not path.is_symlink():
                rows.append((name, path))
        return rows[:_MAX_ITEMS]

    def _skill_files(self) -> list[tuple[str, Path]]:
        directory = self.root / "skills"
        if directory.is_symlink() or not directory.is_dir():
            return []
        rows = []
        for path in sorted(directory.glob("*/SKILL.md")):
            name = path.parent.name
            if _ID.fullmatch(name) and not path.is_symlink() and not path.parent.is_symlink():
                rows.append((name, path))
        return rows[:_MAX_ITEMS]

    def catalog(self, kind: str) -> dict[str, Any]:
        rows = self._agent_files() if kind == "agents" else self._skill_files()
        items = []
        for identifier, path in rows:
            try:
                raw = self._safe_file(path)
            except (OSError, ValueError, UnicodeDecodeError):
                continue
            items.append({
                "id": identifier,
                "sha256": hashlib.sha256(raw).hexdigest(),
                "bytes": len(raw),
            })
        return {"namespace": self.namespace, "kind": kind, "items": items}

    def read_skill(self, skill_id: str) -> dict[str, Any]:
        if not isinstance(skill_id, str) or not _ID.fullmatch(skill_id):
            raise ValueError("INVALID_SKILL_ID")
        path = self.root / "skills" / skill_id / "SKILL.md"
        raw = self._safe_file(path)
        content = raw.decode("utf-8")
        return {
            "namespace": self.namespace,
            "skill_id": skill_id,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "content": content,
            "untrusted": True,
        }


def register_repository_catalog(
    registry: ToolRegistry,
    repository_root: str | Path,
    *,
    namespace: str,
) -> tuple[str, ...]:
    """Register three bounded READ_ONLY federation capabilities."""
    catalog = RepositoryCatalog(repository_root, namespace=namespace)
    specs = (
        ToolSpec(
            f"{namespace}.agents.catalog", "1.0.0", f"{namespace}.agents.catalog",
            "READ_ONLY", 2.0, _validate_empty,
            lambda _inp: catalog.catalog("agents"), _verify_catalog,
        ),
        ToolSpec(
            f"{namespace}.skills.catalog", "1.0.0", f"{namespace}.skills.catalog",
            "READ_ONLY", 2.0, _validate_empty,
            lambda _inp: catalog.catalog("skills"), _verify_catalog,
        ),
        ToolSpec(
            f"{namespace}.skills.read", "1.0.0", f"{namespace}.skills.read",
            "READ_ONLY", 2.0, _validate_skill_read,
            lambda inp: catalog.read_skill(inp["skill_id"]), _verify_document,
        ),
    )
    for spec in specs:
        registry.register(spec)
    return tuple(spec.name for spec in specs)


def build_repository_node(
    store: Any,
    registry: ToolRegistry,
    repository_root: str | Path,
    *,
    namespace: str,
    key: Any = None,
    peer_store_path: Path | None = None,
    audit_fn: Any = None,
) -> Node:
    """Create a node exposing only this repository's read-only agent/skill catalog.

    Operators still must publish consent, verify the peer challenge, enroll the
    peer on both sides, grant capabilities in each direction, and pin endpoints.
    """
    capabilities = register_repository_catalog(
        registry, repository_root, namespace=namespace,
    )
    kwargs: dict[str, Any] = {
        "served": frozenset(capabilities),
        "peer_store_path": peer_store_path,
    }
    if key is not None:
        kwargs["key"] = key
    if audit_fn is not None:
        kwargs["audit_fn"] = audit_fn
    return Node(store, registry, **kwargs)
