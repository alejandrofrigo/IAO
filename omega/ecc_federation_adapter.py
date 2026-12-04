"""Read-only ECC <-> IAO federation adapter.

ECC is a configuration/agent harness, not a network daemon by itself. This
module lets an explicitly operated ECC sidecar and an IAO node speak the
existing Ed25519 federation protocol. It exposes only allowlisted Markdown
catalogs and sanitized MCP-provider metadata; hooks, shell commands, MCP
invocation, credentials and model execution are never remotely exposed.

An explicit "*" export allowlist means "all discoverable resources" and must
be set by the sidecar operator after granting consent.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit

from omega.federation import Node
from omega.tools.registry import ToolRegistry, ToolSpec

_ID = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_MAX_DOCUMENT_BYTES = 16_000
_MAX_CONFIG_BYTES = 512_000
_MAX_ITEMS = 2048
_PROVIDER_CONFIGS = (".mcp.json", "mcp-configs/mcp-servers.json")


def _validate_catalog_page(value: Any) -> dict[str, int]:
    if not isinstance(value, dict) or set(value) - {"offset", "limit"}:
        raise ValueError("INVALID_CATALOG_PAGE")
    offset = value.get("offset", 0)
    limit = value.get("limit", 100)
    if (isinstance(offset, bool) or not isinstance(offset, int) or offset < 0
            or isinstance(limit, bool) or not isinstance(limit, int)
            or not 1 <= limit <= 200):
        raise ValueError("INVALID_CATALOG_PAGE")
    return {"offset": offset, "limit": limit}


def _validate_id(value: Any, field: str) -> dict[str, str]:
    if not isinstance(value, dict) or set(value) != {field}:
        raise ValueError("INVALID_CATALOG_READ_INPUT")
    identifier = value.get(field)
    if not isinstance(identifier, str) or not _ID.fullmatch(identifier):
        raise ValueError("INVALID_CATALOG_ID")
    return {field: identifier}


def _verify_catalog(value: Any) -> str:
    return "PASS" if isinstance(value, dict) and isinstance(value.get("items"), list) else "FAIL"


def _verify_document(value: Any) -> str:
    if not isinstance(value, dict):
        return "FAIL"
    content = value.get("content")
    digest = value.get("sha256")
    return "PASS" if isinstance(content, str) and isinstance(digest, str) and hashlib.sha256(content.encode()).hexdigest() == digest else "FAIL"


def _verify_provider(value: Any) -> str:
    if not isinstance(value, dict) or value.get("untrusted") is not True:
        return "FAIL"
    provider = value.get("provider")
    return "PASS" if isinstance(provider, dict) and isinstance(provider.get("id"), str) else "FAIL"


def _clean_exports(values: Iterable[str]) -> frozenset[str]:
    if isinstance(values, (str, bytes)):
        raise ValueError("INVALID_EXPORT_ALLOWLIST")
    result = tuple(values)
    if len(result) > _MAX_ITEMS or any(
        not isinstance(x, str) or (x != "*" and not _ID.fullmatch(x))
        for x in result
    ):
        raise ValueError("INVALID_EXPORT_ALLOWLIST")
    if "*" in result and len(result) != 1:
        raise ValueError("WILDCARD_MUST_BE_EXCLUSIVE")
    if len(set(result)) != len(result):
        raise ValueError("DUPLICATE_EXPORT_ID")
    return frozenset(result)


class RepositoryCatalog:
    """Expose explicitly exported ECC/IAO docs and sanitized provider metadata."""

    def __init__(
        self, repository_root: str | Path, *, namespace: str,
        export_agents: Iterable[str] = (), export_skills: Iterable[str] = (),
        export_providers: Iterable[str] = (),
    ) -> None:
        if namespace not in {"ecc", "iao"}:
            raise ValueError("UNSUPPORTED_FEDERATION_NAMESPACE")
        candidate = Path(repository_root)
        if candidate.is_symlink():
            raise ValueError("REPOSITORY_ROOT_SYMLINK_REFUSED")
        self.root = candidate.resolve(strict=True)
        if not self.root.is_dir():
            raise ValueError("REPOSITORY_ROOT_INVALID")
        self.namespace = namespace
        self.export_agents = _clean_exports(export_agents)
        self.export_skills = _clean_exports(export_skills)
        self.export_providers = _clean_exports(export_providers)

    def _safe_bytes(self, path: Path, max_bytes: int) -> bytes:
        try:
            relative = path.relative_to(self.root)
        except ValueError:
            raise ValueError("CATALOG_PATH_REJECTED") from None
        current = self.root
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                raise ValueError("CATALOG_SYMLINK_REFUSED")
        if not path.is_file():
            raise ValueError("CATALOG_RESOURCE_UNAVAILABLE")
        resolved = path.resolve(strict=True)
        if not resolved.is_relative_to(self.root):
            raise ValueError("CATALOG_PATH_REJECTED")
        data = resolved.read_bytes()
        if not 1 <= len(data) <= max_bytes:
            raise ValueError("CATALOG_DOCUMENT_SIZE_INVALID")
        data.decode("utf-8")
        return data

    def _safe_file(self, path: Path) -> bytes:
        return self._safe_bytes(path, _MAX_DOCUMENT_BYTES)

    def _agent_path(self, agent_id: str) -> Path:
        if (not isinstance(agent_id, str) or not _ID.fullmatch(agent_id)
                or ("*" not in self.export_agents and agent_id not in self.export_agents)):
            raise ValueError("AGENT_NOT_EXPORTED")
        filename = f"iao-{agent_id.replace('_', '-')}.md" if self.namespace == "iao" else f"{agent_id}.md"
        return self.root / "agents" / filename

    def _skill_roots(self) -> tuple[Path, ...]:
        # ECC ships both the shared skills/ catalog and Codex-specific .agents/skills/.
        candidates = (self.root / ".agents" / "skills", self.root / "skills")
        return tuple(path for path in candidates if path.is_dir() and not path.is_symlink())

    def _skill_path(self, skill_id: str) -> Path:
        if (not isinstance(skill_id, str) or not _ID.fullmatch(skill_id)
                or ("*" not in self.export_skills and skill_id not in self.export_skills)):
            raise ValueError("SKILL_NOT_EXPORTED")
        for root in self._skill_roots():
            path = root / skill_id / "SKILL.md"
            try:
                self._safe_file(path)
                return path
            except (OSError, ValueError, UnicodeDecodeError):
                continue
        raise ValueError("SKILL_RESOURCE_UNAVAILABLE")

    def _provider_records(self) -> dict[str, dict[str, Any]]:
        records: dict[str, dict[str, Any]] = {}
        for relative in _PROVIDER_CONFIGS:
            path = self.root / relative
            try:
                raw = self._safe_bytes(path, _MAX_CONFIG_BYTES)
                document = json.loads(raw.decode("utf-8"))
            except (OSError, ValueError, UnicodeDecodeError, json.JSONDecodeError):
                continue
            servers = document.get("mcpServers") if isinstance(document, dict) else None
            if not isinstance(servers, dict):
                continue
            for provider_id, config in sorted(servers.items()):
                if not isinstance(provider_id, str) or not _ID.fullmatch(provider_id) or not isinstance(config, dict):
                    continue
                raw_type = config.get("type")
                if not isinstance(raw_type, str):
                    raw_type = None
                url = config.get("url")
                try:
                    parsed = urlsplit(url) if isinstance(url, str) else None
                    endpoint_host = parsed.hostname.lower() if parsed and parsed.hostname else None
                except ValueError:
                    parsed, endpoint_host = None, None
                transport = raw_type if raw_type in {"http", "sse"} else (
                    "http" if parsed and parsed.scheme in {"http", "https"} else "stdio"
                )
                metadata: dict[str, Any] = {
                    "id": provider_id,
                    "transport": transport,
                    "requires_credentials": bool(config.get("env") or config.get("headers")),
                    "source": relative,
                    "untrusted": True,
                }
                if parsed and parsed.scheme in {"http", "https"} and endpoint_host:
                    metadata["endpoint_host"] = endpoint_host
                command = config.get("command")
                if isinstance(command, str) and command.strip():
                    metadata["launcher"] = Path(command.strip()).name[:80]
                # Deliberately omit URL paths, arguments, descriptions, env, and headers.
                records.setdefault(provider_id, metadata)
        return records

    def _discover_ids(self, kind: str) -> tuple[str, ...]:
        exports = {
            "agents": self.export_agents,
            "skills": self.export_skills,
            "providers": self.export_providers,
        }[kind]
        if "*" not in exports:
            return tuple(sorted(exports))
        if kind == "providers":
            found = set(self._provider_records())
        elif kind == "agents":
            root = self.root / "agents"
            paths = root.glob("*.md") if root.is_dir() and not root.is_symlink() else ()
            found = {p.stem for p in paths if _ID.fullmatch(p.stem)}
        else:
            found = set()
            for root in self._skill_roots():
                for directory in root.iterdir():
                    if not _ID.fullmatch(directory.name) or directory.is_symlink():
                        continue
                    try:
                        self._safe_file(directory / "SKILL.md")
                    except (OSError, ValueError, UnicodeDecodeError):
                        continue
                    found.add(directory.name)
        if len(found) > _MAX_ITEMS:
            raise ValueError("CATALOG_ITEM_LIMIT_EXCEEDED")
        return tuple(sorted(found))

    def _catalog(self, kind: str, *, offset: int = 0, limit: int = 100) -> dict[str, Any]:
        identifiers = self._discover_ids(kind)
        page = identifiers[offset:offset + limit]
        items = []
        if kind == "providers":
            records = self._provider_records()
            items = [records[item] for item in page if item in records]
        else:
            for identifier in page:
                path = self._agent_path(identifier) if kind == "agents" else self._skill_path(identifier)
                try:
                    raw = self._safe_file(path)
                except (OSError, ValueError, UnicodeDecodeError):
                    continue
                items.append({
                    "id": identifier,
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "bytes": len(raw),
                })
        next_offset = offset + len(page)
        return {
            "namespace": self.namespace, "kind": kind, "items": items,
            "offset": offset, "limit": limit, "total": len(identifiers),
            "next_offset": next_offset if next_offset < len(identifiers) else None,
        }

    def agents(self, *, offset: int = 0, limit: int = 100) -> dict[str, Any]:
        return self._catalog("agents", offset=offset, limit=limit)

    def skills(self, *, offset: int = 0, limit: int = 100) -> dict[str, Any]:
        return self._catalog("skills", offset=offset, limit=limit)

    def providers(self, *, offset: int = 0, limit: int = 100) -> dict[str, Any]:
        return self._catalog("providers", offset=offset, limit=limit)

    def read_agent(self, agent_id: str) -> dict[str, Any]:
        raw = self._safe_file(self._agent_path(agent_id))
        content = raw.decode("utf-8")
        return {
            "namespace": self.namespace, "agent_id": agent_id,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "content": content, "untrusted": True,
        }

    def read_skill(self, skill_id: str) -> dict[str, Any]:
        raw = self._safe_file(self._skill_path(skill_id))
        content = raw.decode("utf-8")
        return {
            "namespace": self.namespace, "skill_id": skill_id,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "content": content, "untrusted": True,
        }

    def read_provider(self, provider_id: str) -> dict[str, Any]:
        if (not isinstance(provider_id, str) or not _ID.fullmatch(provider_id)
                or ("*" not in self.export_providers and provider_id not in self.export_providers)):
            raise ValueError("PROVIDER_NOT_EXPORTED")
        provider = self._provider_records().get(provider_id)
        if provider is None:
            raise ValueError("PROVIDER_NOT_FOUND")
        return {"namespace": self.namespace, "provider": provider, "untrusted": True}


def register_repository_catalog(
    registry: ToolRegistry,
    repository_root: str | Path,
    *,
    namespace: str,
    export_agents: Iterable[str] = (),
    export_skills: Iterable[str] = (),
    export_providers: Iterable[str] = (),
) -> tuple[str, ...]:
    """Register six bounded READ_ONLY catalog and metadata capabilities."""
    catalog = RepositoryCatalog(
        repository_root, namespace=namespace,
        export_agents=export_agents, export_skills=export_skills,
        export_providers=export_providers,
    )
    specs = (
        ToolSpec("agents.catalog", "1.0.0", "agents.catalog", "READ_ONLY", 2.0,
                 _validate_catalog_page, lambda inp: catalog.agents(**inp), _verify_catalog),
        ToolSpec("skills.catalog", "1.0.0", "skills.catalog", "READ_ONLY", 2.0,
                 _validate_catalog_page, lambda inp: catalog.skills(**inp), _verify_catalog),
        ToolSpec("providers.catalog", "1.0.0", "providers.catalog", "READ_ONLY", 2.0,
                 _validate_catalog_page, lambda inp: catalog.providers(**inp), _verify_catalog),
        ToolSpec("agents.read", "1.0.0", "agents.read", "READ_ONLY", 2.0,
                 lambda value: _validate_id(value, "agent_id"),
                 lambda inp: catalog.read_agent(inp["agent_id"]), _verify_document),
        ToolSpec("skills.read", "1.0.0", "skills.read", "READ_ONLY", 2.0,
                 lambda value: _validate_id(value, "skill_id"),
                 lambda inp: catalog.read_skill(inp["skill_id"]), _verify_document),
        ToolSpec("providers.read", "1.0.0", "providers.read", "READ_ONLY", 2.0,
                 lambda value: _validate_id(value, "provider_id"),
                 lambda inp: catalog.read_provider(inp["provider_id"]), _verify_provider),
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
    export_agents: Iterable[str] = (),
    export_skills: Iterable[str] = (),
    export_providers: Iterable[str] = (),
    key: Any = None,
    peer_store_path: Path | None = None,
    audit_fn: Any = None,
) -> Node:
    """Create a node exposing only explicitly exported read-only catalog data.

    Operators still must publish consent, verify the peer challenge, enroll the
    peer on both sides, grant capabilities in each direction, and pin endpoints.
    """
    capabilities = register_repository_catalog(
        registry, repository_root, namespace=namespace,
        export_agents=export_agents, export_skills=export_skills,
        export_providers=export_providers,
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
