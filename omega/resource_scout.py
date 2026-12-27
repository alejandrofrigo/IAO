"""Capability-driven public resource discovery for sovereign IAO.

This scout searches independent public software registries for resources relevant
to declared IAO capability gaps. Search results are untrusted leads: this module
never installs, imports, executes, deploys, enrolls, or grants permissions.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlencode

MAX_RESULTS_PER_QUERY = 10
MAX_RESOURCES = 5000
DEFAULT_NEEDS = (
    {"capability": "p2p_transport", "query": "libp2p peer to peer networking"},
    {"capability": "distributed_storage", "query": "IPFS content addressed distributed storage"},
    {"capability": "volunteer_compute", "query": "BOINC volunteer distributed computing"},
    {"capability": "browser_transport", "query": "WebRTC browser peer to peer data channels"},
    {"capability": "open_model_runtime", "query": "open source local LLM inference runtime"},
)
_LOCK = threading.RLock()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

def _read_state_json(path: Path) -> dict[str, Any]:
    """Read bounded runtime evidence without following symlinks."""
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 2_000_000:
            return {}
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def derive_resource_needs(state_dir: str | Path) -> tuple[dict[str, str], ...]:
    """Turn current external-network/federation evidence into bounded search needs.

    Missing evidence is treated as an unmet capability, never as proof of failure.
    The fixed baseline remains included so discovery continues across restarts.
    """
    root = Path(state_dir)
    needs = list(DEFAULT_NEEDS)
    registry = _read_state_json(root / "registry.json")
    report = _read_state_json(root.parent / "federation" / "libp2p" / "federation-report.json")
    candidates = registry.get("candidates", {})
    p2p_peers = registry.get("p2p_peers", {})
    members = registry.get("members", {})
    candidates = candidates if isinstance(candidates, dict) else {}
    p2p_peers = p2p_peers if isinstance(p2p_peers, dict) else {}
    members = members if isinstance(members, dict) else {}
    peers = report.get("peers", [])
    peers = peers if isinstance(peers, list) else []
    verified = [
        peer for peer in peers
        if isinstance(peer, dict)
        and peer.get("status") == "PROTOCOL_VERIFIED"
        and peer.get("consent") is True
    ]
    connections = report.get("persisted_peer_connections", 0)
    try:
        connections = max(0, int(connections))
    except (TypeError, ValueError):
        connections = 0
    dht = report.get("dht_persistence", {})
    dht = dht if isinstance(dht, dict) else {}
    tor = report.get("tor_onion_service", {})
    tor = tor if isinstance(tor, dict) else {}

    if not candidates and not p2p_peers:
        needs.append({
            "capability": "public_peer_discovery",
            "query": "public libp2p Kademlia DHT peer discovery independent bootstrap alternatives",
        })
    if not verified:
        needs.append({
            "capability": "independent_federation_peers",
            "query": "open peer to peer federation implementations signed peer identity explicit consent",
        })
    if connections == 0:
        needs.append({
            "capability": "persistent_peer_connectivity",
            "query": "libp2p persistent peer connections reconnect peerstore recovery",
        })
    if dht.get("enabled") is not True or dht.get("restart_recovery_e2e_verified") is not True:
        needs.append({
            "capability": "durable_dht_recovery",
            "query": "libp2p Kademlia DHT durable routing table peerstore restart recovery",
        })
    if tor.get("end_to_end_route_verified") is not True:
        needs.append({
            "capability": "onion_peer_transport",
            "query": "Tor onion service peer to peer libp2p transport interoperability",
        })

    # Keep deterministic order, unique capability/query pairs, and a strict budget.
    unique: dict[tuple[str, str], dict[str, str]] = {}
    for item in needs:
        capability, query = item.get("capability"), item.get("query")
        if (isinstance(capability, str) and isinstance(query, str)
                and capability and query and len(query) <= 240):
            unique[(capability, query)] = {"capability": capability[:80], "query": query}
    return tuple(list(unique.values())[:12])


def _fetch_json(url: str) -> Any:
    # Reuse IAO's pinned-DNS, public-address, TLS and no-redirect transport.
    from omega.federation_transport import fetch_public_json
    return fetch_public_json(url, timeout=12, max_bytes=1_000_000)


def _license(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()[:80]
    if isinstance(value, dict):
        candidate = value.get("spdx_id") or value.get("key") or value.get("name")
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()[:80]
    return None


class Registry(Protocol):
    name: str
    def search(self, query: str) -> list[dict[str, Any]]: ...


class GitHubRegistry:
    name = "github"
    def search(self, query: str) -> list[dict[str, Any]]:
        url = "https://api.github.com/search/repositories?" + urlencode({
            "q": query, "sort": "updated", "per_page": MAX_RESULTS_PER_QUERY,
        })
        payload = _fetch_json(url)
        rows = payload.get("items", []) if isinstance(payload, dict) else []
        return [self._normalize(row) for row in rows[:MAX_RESULTS_PER_QUERY]
                if isinstance(row, dict)]

    @staticmethod
    def _normalize(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "project": row.get("full_name"), "url": row.get("html_url"),
            "description": row.get("description"), "license": _license(row.get("license")),
            "updated_at": row.get("updated_at"), "stars": row.get("stargazers_count"),
            "topics": row.get("topics", []),
        }


class CodebergRegistry:
    name = "codeberg"
    def search(self, query: str) -> list[dict[str, Any]]:
        url = "https://codeberg.org/api/v1/repos/search?" + urlencode({
            "q": query, "limit": MAX_RESULTS_PER_QUERY,
        })
        payload = _fetch_json(url)
        rows = payload.get("data", []) if isinstance(payload, dict) else []
        return [self._normalize(row) for row in rows[:MAX_RESULTS_PER_QUERY]
                if isinstance(row, dict)]

    @staticmethod
    def _normalize(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "project": row.get("full_name"), "url": row.get("html_url"),
            "description": row.get("description"), "license": _license(row.get("license")),
            "updated_at": row.get("updated_at"), "stars": row.get("stars_count"),
            "topics": row.get("topics", []),
        }


class GitLabRegistry:
    name = "gitlab"
    def search(self, query: str) -> list[dict[str, Any]]:
        url = "https://gitlab.com/api/v4/projects?" + urlencode({
            "search": query, "simple": "true", "order_by": "last_activity_at",
            "per_page": MAX_RESULTS_PER_QUERY,
        })
        payload = _fetch_json(url)
        rows = payload if isinstance(payload, list) else []
        return [self._normalize(row) for row in rows[:MAX_RESULTS_PER_QUERY]
                if isinstance(row, dict)]

    @staticmethod
    def _normalize(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "project": row.get("path_with_namespace"), "url": row.get("web_url"),
            "description": row.get("description"), "license": _license(row.get("license")),
            "updated_at": row.get("last_activity_at"), "stars": row.get("star_count"),
            "topics": row.get("topics", []),
        }



class NpmRegistry:
    """Public npm package search; metadata is a lead, never executable authority."""
    name = "npm"
    def search(self, query: str) -> list[dict[str, Any]]:
        url = "https://registry.npmjs.org/-/v1/search?" + urlencode({
            "text": query, "size": MAX_RESULTS_PER_QUERY,
        })
        payload = _fetch_json(url)
        rows = payload.get("objects", []) if isinstance(payload, dict) else []
        found = []
        for item in rows[:MAX_RESULTS_PER_QUERY]:
            package = item.get("package", {}) if isinstance(item, dict) else {}
            if not isinstance(package, dict):
                continue
            links = package.get("links", {})
            found.append({
                "project": package.get("name"),
                "url": links.get("npm") if isinstance(links, dict) else None,
                "description": package.get("description"),
                "license": _license(package.get("license")),
                "updated_at": package.get("date"), "stars": None,
                "topics": package.get("keywords", []),
            })
        return found


class CratesIoRegistry:
    """Public Rust crate index search."""
    name = "crates_io"
    def search(self, query: str) -> list[dict[str, Any]]:
        url = "https://crates.io/api/v1/crates?" + urlencode({
            "q": query, "per_page": MAX_RESULTS_PER_QUERY,
        })
        payload = _fetch_json(url)
        rows = payload.get("crates", []) if isinstance(payload, dict) else []
        return [{
            "project": row.get("id"),
            "url": "https://crates.io/crates/" + row["id"],
            "description": row.get("description"), "license": _license(row.get("license")),
            "updated_at": row.get("updated_at"), "stars": row.get("downloads"),
            "topics": row.get("keywords", []),
        } for row in rows[:MAX_RESULTS_PER_QUERY] if isinstance(row, dict)
            and isinstance(row.get("id"), str)]


class HuggingFaceRegistry:
    """Public model catalog search."""
    name = "huggingface"
    def search(self, query: str) -> list[dict[str, Any]]:
        url = "https://huggingface.co/api/models?" + urlencode({
            "search": query, "limit": MAX_RESULTS_PER_QUERY, "sort": "lastModified",
        })
        payload = _fetch_json(url)
        rows = payload if isinstance(payload, list) else []
        found = []
        for row in rows[:MAX_RESULTS_PER_QUERY]:
            if not isinstance(row, dict):
                continue
            project = row.get("modelId") or row.get("id")
            if not isinstance(project, str):
                continue
            tags = row.get("tags", [])
            license_tag = next((tag.split(":", 1)[1] for tag in tags
                                if isinstance(tag, str) and tag.startswith("license:")), None) if isinstance(tags, list) else None
            found.append({
                "project": project, "url": "https://huggingface.co/" + project,
                "description": None, "license": _license(license_tag),
                "updated_at": row.get("lastModified"),
                "stars": row.get("likes") if isinstance(row.get("likes"), int) else None,
                "topics": tags,
            })
        return found


class ResourceScout:
    """Persist bounded, provenance-bearing discovery records without activating them."""
    def __init__(self, state_dir: str | Path, registries: list[Registry] | None = None):
        self.state_dir = Path(state_dir)
        self.registry_path = self.state_dir / "resources.json"
        self.events_path = self.state_dir / "resource-events.jsonl"
        self.registries = registries or [
            GitHubRegistry(), CodebergRegistry(), GitLabRegistry(),
            NpmRegistry(), CratesIoRegistry(), HuggingFaceRegistry(),
        ]

    def _load(self) -> dict[str, Any]:
        if self.registry_path.is_symlink():
            raise RuntimeError("RESOURCE_REGISTRY_SYMLINK_REFUSED")
        if not self.registry_path.exists():
            return {"schema": "iao.public-resources.v1", "resources": {}}
        value = json.loads(self.registry_path.read_text(encoding="utf-8"))
        if (not isinstance(value, dict)
                or value.get("schema") != "iao.public-resources.v1"
                or not isinstance(value.get("resources"), dict)
                or len(value["resources"]) > MAX_RESOURCES):
            raise RuntimeError("RESOURCE_REGISTRY_INVALID")
        return value

    def _save(self, value: dict[str, Any]) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        temporary = self.registry_path.with_suffix(".json.tmp")
        fd = os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
        try:
            os.write(fd, (json.dumps(value, sort_keys=True, ensure_ascii=False) + "\n").encode())
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temporary, self.registry_path)

    def _event(self, event: str, **fields: Any) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        record = {"timestamp": _now(), "event": event, **fields}
        fd = os.open(self.events_path, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        try:
            os.write(fd, (json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n").encode())
            os.fsync(fd)
        finally:
            os.close(fd)

    def run_cycle(self, needs: tuple[dict[str, str], ...] | None = None) -> dict[str, Any]:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        needs = derive_resource_needs(self.state_dir) if needs is None else needs
        needs = tuple(needs[:12])
        with _LOCK:
            registry = self._load()
            resources = registry["resources"]
            totals = {"status": "COMPLETED", "registries": 0, "queries": 0,
                      "results": 0, "added": 0, "refreshed": 0, "errors": 0}
            for source in self.registries:
                totals["registries"] += 1
                for need in needs:
                    totals["queries"] += 1
                    try:
                        found = source.search(need["query"])
                        if not isinstance(found, list):
                            raise TypeError("REGISTRY_RESULT_MUST_BE_LIST")
                        for raw in found[:MAX_RESULTS_PER_QUERY]:
                            if not isinstance(raw, dict):
                                continue
                            url, project = raw.get("url"), raw.get("project")
                            if (not isinstance(url, str) or not url.startswith("https://")
                                    or not isinstance(project, str) or not project.strip()):
                                continue
                            resource_id = hashlib.sha256(
                                (source.name + "\0" + url).encode()
                            ).hexdigest()
                            evidence = {
                                "registry": source.name, "project": project[:240],
                                "url": url[:2048], "description": (
                                    raw.get("description")[:2000]
                                    if isinstance(raw.get("description"), str) else None
                                ),
                                "license": _license(raw.get("license")),
                                "updated_at": raw.get("updated_at"),
                                "stars": raw.get("stars") if isinstance(raw.get("stars"), int) else None,
                                "topics": [x[:80] for x in raw.get("topics", [])[:32]
                                           if isinstance(x, str)] if isinstance(raw.get("topics"), list) else [],
                            }
                            digest = hashlib.sha256(
                                json.dumps(evidence, sort_keys=True, separators=(",", ":")).encode()
                            ).hexdigest()
                            previous = resources.get(resource_id)
                            record = {
                                "resource_id": resource_id,
                                "capability_need": need["capability"],
                                "search_query": need["query"][:240],
                                **evidence,
                                "metadata_sha256": digest,
                                "first_seen": previous.get("first_seen", _now()) if previous else _now(),
                                "last_seen": _now(),
                                "observations": min(1_000_000, int(previous.get("observations", 0)) + 1) if previous else 1,
                                "status": "DISCOVERED_REVIEW_REQUIRED",
                                "license_review": "REQUIRED" if evidence["license"] else "UNKNOWN",
                                "provenance_verified": False,
                                "installed": False,
                                "executed": False,
                                "deployed": False,
                                "permissions_granted": [],
                            }
                            # A new observation never upgrades trust or activation state.
                            resources[resource_id] = record
                            totals["results"] += 1
                            totals["refreshed" if previous else "added"] += 1
                    except Exception as exc:
                        totals["errors"] += 1
                        self._event("REGISTRY_QUERY_FAILED", registry=source.name,
                                    capability=need["capability"], error_type=type(exc).__name__)
            if len(resources) > MAX_RESOURCES:
                ordered = sorted(resources.values(), key=lambda item: item.get("last_seen", ""),
                                 reverse=True)[:MAX_RESOURCES]
                resources = {item["resource_id"]: item for item in ordered}
                registry["resources"] = resources
            registry["updated_at"] = _now()
            self._save(registry)
            totals["inventory_size"] = len(resources)
            totals["needs"] = [{"capability": item["capability"], "query": item["query"]} for item in needs]
            totals["dynamic_need_count"] = sum(item["capability"] not in {base["capability"] for base in DEFAULT_NEEDS} for item in needs)
            totals["activation_boundary"] = "DISCOVERY_ONLY_REVIEW_REQUIRED_NO_INSTALL_EXECUTION_OR_DEPLOYMENT"
            self._event("RESOURCE_SCOUT_CYCLE_COMPLETED", **totals)
            return totals
