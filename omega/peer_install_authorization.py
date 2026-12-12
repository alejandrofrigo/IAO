"""Cryptographic, node-scoped authorization for opt-in peer release deployment.

A public DHT/Tor/libp2p connection is discovery, never installation consent.
This module only validates a grant explicitly issued by the receiving node.
It does not execute commands, transfer artifacts, or activate releases.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import secrets
import time
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

SCHEMA = "IAOGPT_PEER_INSTALL_GRANT_V1"
DOMAIN = b"IAOGPT_PEER_INSTALL_GRANT_V1\x00"
MAX_GRANT_BYTES = 16_384
MIN_LEASE_SECONDS = 300
MAX_LEASE_SECONDS = 30 * 24 * 60 * 60
MAX_ARTIFACT_BYTES = 1024 * 1024 * 1024
ALLOWED_CAPABILITIES = frozenset({
    "release.install",
    "release.activate",
    "release.restart",
    "release.receipt.read",
})


class InstallAuthorizationRejected(ValueError):
    """A peer deployment request lacks a valid, current local grant."""


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def _public_bytes(key: Ed25519PrivateKey | Ed25519PublicKey) -> bytes:
    public = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
    return public.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw,
    )


def node_id(public_key: bytes) -> str:
    if not isinstance(public_key, bytes) or len(public_key) != 32:
        raise InstallAuthorizationRejected("INSTALL_PUBLIC_KEY_INVALID")
    return hashlib.sha256(public_key).hexdigest()[:16]


def issue_install_grant(
    issuer_key: Ed25519PrivateKey,
    grantee_public_key: bytes,
    *,
    capabilities: list[str],
    lease_seconds: int = 24 * 60 * 60,
    max_artifact_bytes: int = 256 * 1024 * 1024,
    now: float | None = None,
) -> dict[str, Any]:
    """Create a grant for a specifically pinned peer.

    Call only from a node-local, operator-approved enrollment path. Never
    expose this function as an unauthenticated network operation.
    """
    if not isinstance(issuer_key, Ed25519PrivateKey):
        raise InstallAuthorizationRejected("INSTALL_ISSUER_KEY_INVALID")
    issuer_public = _public_bytes(issuer_key)
    grantee_id = node_id(grantee_public_key)
    if (not isinstance(capabilities, list) or not capabilities
            or len(capabilities) > len(ALLOWED_CAPABILITIES)
            or any(not isinstance(item, str) or item not in ALLOWED_CAPABILITIES for item in capabilities)
            or len(set(capabilities)) != len(capabilities)):
        raise InstallAuthorizationRejected("INSTALL_CAPABILITIES_INVALID")
    if (isinstance(lease_seconds, bool) or not isinstance(lease_seconds, int)
            or not MIN_LEASE_SECONDS <= lease_seconds <= MAX_LEASE_SECONDS):
        raise InstallAuthorizationRejected("INSTALL_LEASE_INVALID")
    if (isinstance(max_artifact_bytes, bool)
            or not isinstance(max_artifact_bytes, int)
            or not 1 <= max_artifact_bytes <= MAX_ARTIFACT_BYTES):
        raise InstallAuthorizationRejected("INSTALL_ARTIFACT_LIMIT_INVALID")
    issued = time.time() if now is None else float(now)
    body = {
        "schema": SCHEMA,
        "issuer_node_id": node_id(issuer_public),
        "issuer_public_key": issuer_public.hex(),
        "grantee_node_id": grantee_id,
        "grantee_public_key": grantee_public_key.hex(),
        "capabilities": sorted(capabilities),
        "issued_at": issued,
        "expires_at": issued + lease_seconds,
        "max_artifact_bytes": max_artifact_bytes,
        "nonce": secrets.token_hex(32),
    }
    signature = issuer_key.sign(DOMAIN + _canonical(body)).hex()
    grant = {**body, "signature": signature}
    if len(_canonical(grant)) > MAX_GRANT_BYTES:
        raise InstallAuthorizationRejected("INSTALL_GRANT_TOO_LARGE")
    return grant


def verify_install_grant(
    grant: Any,
    *,
    trusted_issuer_public_key: bytes,
    expected_grantee_public_key: bytes,
    required_capability: str,
    revoked_nonces: set[str] | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Validate a local node's grant for one authenticated requesting peer."""
    if not isinstance(grant, dict) or len(_canonical(grant)) > MAX_GRANT_BYTES:
        raise InstallAuthorizationRejected("INSTALL_GRANT_INVALID")
    if required_capability not in ALLOWED_CAPABILITIES:
        raise InstallAuthorizationRejected("INSTALL_CAPABILITY_UNKNOWN")
    if (not isinstance(trusted_issuer_public_key, bytes)
            or len(trusted_issuer_public_key) != 32
            or not isinstance(expected_grantee_public_key, bytes)
            or len(expected_grantee_public_key) != 32):
        raise InstallAuthorizationRejected("INSTALL_TRUST_KEY_INVALID")
    body = {key: value for key, value in grant.items() if key != "signature"}
    signature = grant.get("signature")
    issued = body.get("issued_at")
    expires = body.get("expires_at")
    current = time.time() if now is None else float(now)
    nonce = body.get("nonce")
    capabilities = body.get("capabilities")
    if (body.get("schema") != SCHEMA
            or body.get("issuer_public_key") != trusted_issuer_public_key.hex()
            or body.get("issuer_node_id") != node_id(trusted_issuer_public_key)
            or body.get("grantee_public_key") != expected_grantee_public_key.hex()
            or body.get("grantee_node_id") != node_id(expected_grantee_public_key)
            or not isinstance(signature, str)
            or not re.fullmatch(r"[0-9a-f]{128}", signature)
            or isinstance(issued, bool) or not isinstance(issued, (int, float))
            or isinstance(expires, bool) or not isinstance(expires, (int, float))
            or not math.isfinite(float(issued))
            or not math.isfinite(float(expires))
            or not math.isfinite(current)
            or not issued <= current <= expires
            or expires - issued < MIN_LEASE_SECONDS
            or expires - issued > MAX_LEASE_SECONDS
            or current - issued > MAX_LEASE_SECONDS
            or not isinstance(nonce, str)
            or not re.fullmatch(r"[0-9a-f]{64}", nonce)
            or nonce in (revoked_nonces or set())
            or not isinstance(capabilities, list)
            or not capabilities
            or len(capabilities) > len(ALLOWED_CAPABILITIES)
            or any(not isinstance(item, str) for item in capabilities)
            or capabilities != sorted(set(capabilities))
            or any(item not in ALLOWED_CAPABILITIES for item in capabilities)
            or required_capability not in capabilities
            or isinstance(body.get("max_artifact_bytes"), bool)
            or not isinstance(body.get("max_artifact_bytes"), int)
            or not 1 <= body["max_artifact_bytes"] <= MAX_ARTIFACT_BYTES):
        raise InstallAuthorizationRejected("INSTALL_GRANT_SCOPE_OR_LEASE_INVALID")
    try:
        Ed25519PublicKey.from_public_bytes(trusted_issuer_public_key).verify(
            bytes.fromhex(signature), DOMAIN + _canonical(body),
        )
    except Exception as exc:
        raise InstallAuthorizationRejected("INSTALL_GRANT_SIGNATURE_INVALID") from exc
    return {
        "status": "AUTHORIZED",
        "issuer_node_id": body["issuer_node_id"],
        "grantee_node_id": body["grantee_node_id"],
        "capability": required_capability,
        "expires_at": expires,
        "max_artifact_bytes": body["max_artifact_bytes"],
        "grant_nonce": nonce,
    }



class PeerInstallGrantStore:
    """Node-local grant registry. Grant creation and revocation never use the network."""

    def __init__(self, directory: str, issuer_key: Ed25519PrivateKey):
        from pathlib import Path
        raw_directory = Path(directory).expanduser()
        if raw_directory.is_symlink():
            raise InstallAuthorizationRejected("INSTALL_GRANT_STORE_SYMLINK")
        raw_directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.directory = raw_directory.resolve(strict=True)
        self.issuer_key = issuer_key
        self.revoked_path = self.directory / "revoked-nonces.json"

    def _revoked(self) -> set[str]:
        if self.revoked_path.is_symlink():
            raise InstallAuthorizationRejected("INSTALL_REVOCATION_STORE_SYMLINK")
        if not self.revoked_path.exists():
            return set()
        value = json.loads(self.revoked_path.read_text(encoding="utf-8"))
        if not isinstance(value, list) or any(
            not isinstance(item, str) or not re.fullmatch(r"[0-9a-f]{64}", item)
            for item in value
        ):
            raise InstallAuthorizationRejected("INSTALL_REVOCATION_STORE_INVALID")
        return set(value)

    def issue(self, grantee_public_key: bytes, *, capabilities: list[str],
              lease_seconds: int = 24 * 60 * 60,
              max_artifact_bytes: int = 256 * 1024 * 1024) -> dict[str, Any]:
        grant = issue_install_grant(
            self.issuer_key, grantee_public_key, capabilities=capabilities,
            lease_seconds=lease_seconds, max_artifact_bytes=max_artifact_bytes,
        )
        path = self.directory / (grant["grantee_node_id"] + ".json")
        if path.is_symlink():
            raise InstallAuthorizationRejected("INSTALL_GRANT_PATH_SYMLINK")
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(grant, sort_keys=True, separators=(",", ":")), encoding="utf-8")
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
        return grant

    def revoke(self, grantee_node_id: str) -> None:
        if not re.fullmatch(r"[0-9a-f]{16}", grantee_node_id or ""):
            raise InstallAuthorizationRejected("INSTALL_GRANTEE_ID_INVALID")
        path = self.directory / (grantee_node_id + ".json")
        if path.is_symlink():
            raise InstallAuthorizationRejected("INSTALL_GRANT_PATH_SYMLINK")
        if not path.is_file():
            raise InstallAuthorizationRejected("INSTALL_GRANT_NOT_FOUND")
        grant = json.loads(path.read_text(encoding="utf-8"))
        nonce = grant.get("nonce")
        if not isinstance(nonce, str) or not re.fullmatch(r"[0-9a-f]{64}", nonce):
            raise InstallAuthorizationRejected("INSTALL_GRANT_RECORD_INVALID")
        revoked = self._revoked()
        revoked.add(nonce)
        temporary = self.revoked_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(sorted(revoked)), encoding="utf-8")
        os.chmod(temporary, 0o600)
        os.replace(temporary, self.revoked_path)
        path.unlink()

    def verify_for_remote(self, grant: Any, remote: dict[str, Any], *,
                          required_capability: str = "release.install") -> dict[str, Any]:
        if not isinstance(remote, dict):
            raise InstallAuthorizationRejected("INSTALL_REMOTE_IDENTITY_INVALID")
        try:
            remote_public = bytes.fromhex(remote["public_key"])
            remote_node_id = remote["node_id"]
        except (KeyError, TypeError, ValueError) as exc:
            raise InstallAuthorizationRejected("INSTALL_REMOTE_IDENTITY_INVALID") from exc
        if node_id(remote_public) != remote_node_id:
            raise InstallAuthorizationRejected("INSTALL_REMOTE_IDENTITY_MISMATCH")
        path = self.directory / (remote_node_id + ".json")
        if path.is_symlink() or not path.is_file():
            raise InstallAuthorizationRejected("INSTALL_GRANT_NOT_ISSUED_LOCALLY")
        stored = json.loads(path.read_text(encoding="utf-8"))
        if stored != grant:
            raise InstallAuthorizationRejected("INSTALL_GRANT_NOT_CURRENT_LOCAL_RECORD")
        return verify_install_grant(
            stored,
            trusted_issuer_public_key=_public_bytes(self.issuer_key),
            expected_grantee_public_key=remote_public,
            required_capability=required_capability,
            revoked_nonces=self._revoked(),
        )
