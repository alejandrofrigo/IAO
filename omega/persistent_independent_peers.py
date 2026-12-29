"""Locally owned cache of protocol-verified, bilaterally consented peers.

A successful handshake proves the peer identity and protocol consent. It does
NOT prove an independent human operator, physical device, administrative
domain, or failure domain. Records from this cache must never be counted as
independent BFT validators or durable independent operators without a separate
failure-domain attestation.
"""
from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any

from omega.libp2p_discovery import is_default_bootstrap_peer
from omega.secure_file_permissions import secure_private_file

SCHEMA = 1
MAX_ADDRESSES = 16
# A defensive per-node file bound, not a federation-wide membership ceiling.
MAX_FILE_BYTES = 64 * 1024 * 1024


def _valid_peer_id(value: Any) -> bool:
    return isinstance(value, str) and 20 <= len(value) <= 120


def _valid_address(value: Any, peer_id: str) -> bool:
    return (
        isinstance(value, str)
        and value.startswith("/")
        and len(value) <= 512
        and all(32 < ord(char) < 127 for char in value)
        and f"/p2p/{peer_id}" in value
    )


class PersistentIndependentPeerRegistry:
    """Atomic, bounded local cache of peers that passed bilateral admission."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def _read(self) -> dict[str, Any]:
        if self.path.is_symlink():
            raise RuntimeError("INDEPENDENT_PEER_REGISTRY_SYMLINK_REFUSED")
        if not self.path.exists():
            return {"schema": SCHEMA, "peers": {}}
        if not self.path.is_file() or self.path.stat().st_size > MAX_FILE_BYTES:
            raise RuntimeError("INDEPENDENT_PEER_REGISTRY_PATH_REFUSED")
        try:
            value = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise RuntimeError("INDEPENDENT_PEER_REGISTRY_INVALID") from exc
        if (
            not isinstance(value, dict)
            or value.get("schema") != SCHEMA
            or not isinstance(value.get("peers"), dict)
        ):
            raise RuntimeError("INDEPENDENT_PEER_REGISTRY_INVALID")
        return value

    def _write(self, document: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if self.path.is_symlink():
            raise RuntimeError("INDEPENDENT_PEER_REGISTRY_SYMLINK_REFUSED")
        fd, temporary = tempfile.mkstemp(
            prefix=".independent-peers-", suffix=".tmp", dir=str(self.path.parent)
        )
        try:
            secure_private_file(Path(temporary), fd)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(document, stream, sort_keys=True, separators=(",", ":"))
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            secure_private_file(self.path)
        except Exception:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise

    def remember_verified(
        self,
        *,
        peer_id: str,
        multiaddrs: list[str],
        application_node_id: str,
        application_public_key: str,
        capabilities: list[str],
        lease_expires_at: float,
        now: float | None = None,
    ) -> None:
        current = time.time() if now is None else now
        if (
            not _valid_peer_id(peer_id)
            or is_default_bootstrap_peer(peer_id)
            or not isinstance(multiaddrs, list)
            or not 1 <= len(multiaddrs) <= MAX_ADDRESSES
            or any(not _valid_address(item, peer_id) for item in multiaddrs)
            or not isinstance(application_node_id, str)
            or not application_node_id
            or not isinstance(application_public_key, str)
            or len(application_public_key) != 64
            or any(char not in "0123456789abcdefABCDEF" for char in application_public_key)
            or not isinstance(capabilities, list)
            or any(not isinstance(item, str) or not item or len(item) > 96 for item in capabilities)
            or not isinstance(lease_expires_at, (int, float))
            or isinstance(lease_expires_at, bool)
            or lease_expires_at <= current
        ):
            raise ValueError("INDEPENDENT_PEER_RECORD_INVALID")
        document = self._read()
        peers = document["peers"]
        peers[peer_id] = {
            "peer_id": peer_id,
            "multiaddrs": sorted(set(multiaddrs))[:MAX_ADDRESSES],
            "application_node_id": application_node_id,
            "application_public_key": application_public_key.lower(),
            "capabilities": sorted(set(capabilities)),
            "consent": True,
            "status": "PROTOCOL_VERIFIED",
            "independence_status": "UNVERIFIED_FAILURE_DOMAIN",
            "independent_operator_verified": False,
            "failure_domain_id": None,
            "last_verified_at": current,
            "lease_expires_at": float(lease_expires_at),
        }
        ordered = sorted(
            peers.values(),
            key=lambda item: float(item.get("last_verified_at", 0)),
            reverse=True,
        )
        self._write({"schema": SCHEMA, "peers": {item["peer_id"]: item for item in ordered}})

    def load_verified(self, *, now: float | None = None) -> list[dict[str, Any]]:
        current = time.time() if now is None else now
        document = self._read()
        result = []
        for peer_id, item in document["peers"].items():
            if not isinstance(item, dict) or item.get("peer_id") != peer_id:
                continue
            addresses = item.get("multiaddrs")
            public_key = item.get("application_public_key")
            capabilities = item.get("capabilities")
            expiry = item.get("lease_expires_at")
            if (
                not _valid_peer_id(peer_id)
                or is_default_bootstrap_peer(peer_id)
                or item.get("status") != "PROTOCOL_VERIFIED"
                or item.get("consent") is not True
                or not isinstance(addresses, list)
                or not 1 <= len(addresses) <= MAX_ADDRESSES
                or any(not _valid_address(address, peer_id) for address in addresses)
                or not isinstance(item.get("application_node_id"), str)
                or not item["application_node_id"]
                or not isinstance(public_key, str)
                or len(public_key) != 64
                or any(char not in "0123456789abcdefABCDEF" for char in public_key)
                or not isinstance(capabilities, list)
                or not isinstance(expiry, (int, float))
                or isinstance(expiry, bool)
                or expiry <= current
            ):
                continue
            result.append({
                "peer_id": peer_id,
                "multiaddrs": sorted(set(addresses)),
                "application_node_id": item["application_node_id"],
                "application_public_key": public_key.lower(),
                "capabilities": sorted(set(capabilities)),
                "lease_expires_at": float(expiry),
                "independence_status": "UNVERIFIED_FAILURE_DOMAIN",
                "independent_operator_verified": False,
                "failure_domain_id": None,
            })
        return sorted(result, key=lambda item: item["peer_id"])

    def forget(self, peer_id: str) -> bool:
        document = self._read()
        removed = document["peers"].pop(peer_id, None) is not None
        if removed:
            self._write(document)
        return removed

    def status(self, *, now: float | None = None) -> dict[str, int]:
        current = time.time() if now is None else now
        document = self._read()
        active = sum(
            1 for item in document["peers"].values()
            if isinstance(item, dict)
            and item.get("status") == "PROTOCOL_VERIFIED"
            and item.get("consent") is True
            and isinstance(item.get("lease_expires_at"), (int, float))
            and item["lease_expires_at"] > current
        )
        return {
            "records": len(document["peers"]),
            "active_verified": active,
            "protocol_verified_peers": active,
            "independent_operator_verified": 0,
            "independent_failure_domains_verified": 0,
            "unverified_failure_domains": active,
            "expired_or_invalid": len(document["peers"]) - active,
        }
