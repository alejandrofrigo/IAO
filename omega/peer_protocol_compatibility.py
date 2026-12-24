"""Signed, declarative protocol compatibility for independently operated peers.

Bundles describe protocol contracts and capability aliases; they never contain
executable code. A peer may auto-stage a verified bundle only when its local
operator policy explicitly enables automatic protocol updates.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

BUNDLE_SCHEMA = "IAOGPT_PEER_PROTOCOL_BUNDLE_V1"
BUNDLE_DOMAIN = b"IAOGPT_PEER_PROTOCOL_BUNDLE_V1\\x00"
_PROTOCOL = re.compile(r"^/[a-z0-9._/-]{3,120}$")
_VERSION = re.compile(r"^(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)$")
_CAPABILITY = re.compile(r"^[a-z][a-z0-9_.-]{1,95}$")
MAX_ADAPTERS = 128
MAX_BUNDLE_BYTES = 64 * 1024


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _public_key_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes_raw().hex()


def create_protocol_bundle(
    key: Ed25519PrivateKey,
    *,
    protocol_id: str,
    version: str,
    capabilities: list[str],
    capability_adapters: dict[str, str],
    minimum_runtime: str = "1.0.0",
) -> dict[str, Any]:
    """Create a signed declarative protocol contract and capability adapter map."""
    if not isinstance(protocol_id, str) or not _PROTOCOL.fullmatch(protocol_id):
        raise ValueError("PEER_PROTOCOL_ID_INVALID")
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise ValueError("PEER_PROTOCOL_VERSION_INVALID")
    if not isinstance(minimum_runtime, str) or not _VERSION.fullmatch(minimum_runtime):
        raise ValueError("PEER_PROTOCOL_MINIMUM_RUNTIME_INVALID")
    if (not isinstance(capabilities, list) or len(capabilities) > MAX_ADAPTERS
            or any(not isinstance(item, str) or not _CAPABILITY.fullmatch(item)
                   for item in capabilities)):
        raise ValueError("PEER_PROTOCOL_CAPABILITIES_INVALID")
    if (not isinstance(capability_adapters, dict)
            or len(capability_adapters) > MAX_ADAPTERS):
        raise ValueError("PEER_PROTOCOL_ADAPTERS_INVALID")
    normalized = {}
    for remote_name, local_name in capability_adapters.items():
        if (not isinstance(remote_name, str) or not _CAPABILITY.fullmatch(remote_name)
                or not isinstance(local_name, str) or not _CAPABILITY.fullmatch(local_name)
                or remote_name not in capabilities):
            raise ValueError("PEER_PROTOCOL_ADAPTERS_INVALID")
        normalized[remote_name] = local_name
    body = {
        "schema": BUNDLE_SCHEMA,
        "version": 1,
        "protocol_id": protocol_id,
        "protocol_version": version,
        "minimum_runtime": minimum_runtime,
        "capabilities": sorted(set(capabilities)),
        "capability_adapters": dict(sorted(normalized.items())),
        "signer_public_key": _public_key_hex(key),
    }
    body["bundle_digest"] = hashlib.sha256(_canonical(body)).hexdigest()
    signed = {**body, "signature": key.sign(BUNDLE_DOMAIN + _canonical(body)).hex()}
    if len(_canonical(signed)) > MAX_BUNDLE_BYTES:
        raise ValueError("PEER_PROTOCOL_BUNDLE_TOO_LARGE")
    return signed


def verify_protocol_bundle(
    bundle: Any, *, trusted_signer_keys: list[str],
) -> dict[str, Any]:
    """Verify signer trust, schema, bounds, digest and Ed25519 signature."""
    if not isinstance(bundle, dict) or len(_canonical(bundle)) > MAX_BUNDLE_BYTES:
        raise ValueError("PEER_PROTOCOL_BUNDLE_INVALID")
    required = {
        "schema", "version", "protocol_id", "protocol_version",
        "minimum_runtime", "capabilities", "capability_adapters",
        "signer_public_key", "bundle_digest", "signature",
    }
    if set(bundle) != required:
        raise ValueError("PEER_PROTOCOL_BUNDLE_INVALID")
    public_hex = bundle.get("signer_public_key")
    if not isinstance(public_hex, str) or public_hex not in trusted_signer_keys:
        raise ValueError("PEER_PROTOCOL_SIGNER_UNTRUSTED")
    try:
        public = bytes.fromhex(public_hex)
        signature = bytes.fromhex(bundle["signature"])
        if len(public) != 32:
            raise ValueError("PEER_PROTOCOL_SIGNER_INVALID")
        body = {key: value for key, value in bundle.items() if key != "signature"}
        unsigned = {key: value for key, value in body.items() if key != "bundle_digest"}
        digest = hashlib.sha256(_canonical(unsigned)).hexdigest()
        if digest != bundle["bundle_digest"]:
            raise ValueError("PEER_PROTOCOL_DIGEST_MISMATCH")
        Ed25519PublicKey.from_public_bytes(public).verify(
            signature, BUNDLE_DOMAIN + _canonical(body),
        )
    except (ValueError, KeyError, TypeError, InvalidSignature) as exc:
        if isinstance(exc, ValueError) and str(exc).startswith("PEER_PROTOCOL_"):
            raise
        raise ValueError("PEER_PROTOCOL_SIGNATURE_INVALID") from exc
    if (bundle["schema"] != BUNDLE_SCHEMA or bundle["version"] != 1
            or not _PROTOCOL.fullmatch(bundle["protocol_id"])
            or not _VERSION.fullmatch(bundle["protocol_version"])
            or not _VERSION.fullmatch(bundle["minimum_runtime"])
            or not isinstance(bundle["capabilities"], list)
            or len(bundle["capabilities"]) > MAX_ADAPTERS
            or any(not isinstance(item, str) or not _CAPABILITY.fullmatch(item)
                   for item in bundle["capabilities"])
            or bundle["capabilities"] != sorted(set(bundle["capabilities"]))
            or not isinstance(bundle["capability_adapters"], dict)
            or len(bundle["capability_adapters"]) > MAX_ADAPTERS):
        raise ValueError("PEER_PROTOCOL_BUNDLE_SCHEMA_INVALID")
    for remote_name, local_name in bundle["capability_adapters"].items():
        if (remote_name not in bundle["capabilities"]
                or not isinstance(local_name, str)
                or not _CAPABILITY.fullmatch(local_name)):
            raise ValueError("PEER_PROTOCOL_ADAPTERS_INVALID")
    return body


def negotiate_peer_compatibility(
    bundle: Any,
    *,
    trusted_signer_keys: list[str],
    local_protocol_id: str,
    local_protocol_version: str,
    local_runtime_version: str,
    local_capabilities: list[str],
    auto_accept_updates: bool = False,
) -> dict[str, Any]:
    """Produce a safe compatibility plan; never installs or executes remote code."""
    verified = verify_protocol_bundle(
        bundle, trusted_signer_keys=trusted_signer_keys,
    )
    if not _VERSION.fullmatch(local_protocol_version or ""):
        raise ValueError("PEER_LOCAL_PROTOCOL_VERSION_INVALID")
    if not _VERSION.fullmatch(local_runtime_version or ""):
        raise ValueError("PEER_LOCAL_RUNTIME_VERSION_INVALID")
    if (not isinstance(local_capabilities, list)
            or any(not isinstance(item, str) or not _CAPABILITY.fullmatch(item)
                   for item in local_capabilities)):
        raise ValueError("PEER_LOCAL_CAPABILITIES_INVALID")
    local_major = int(local_protocol_version.split(".")[0])
    remote_major = int(verified["protocol_version"].split(".")[0])
    same_protocol = (
        verified["protocol_id"] == local_protocol_id and local_major == remote_major
    )
    local_supported = set(local_capabilities)
    bindings = {}
    for remote_capability in verified["capabilities"]:
        local_capability = verified["capability_adapters"].get(
            remote_capability, remote_capability,
        )
        if local_capability in local_supported:
            bindings[remote_capability] = local_capability
    if same_protocol:
        compatibility = "DIRECT_COMPATIBLE"
    elif bindings:
        compatibility = "ADAPTER_COMPATIBLE"
    else:
        compatibility = "NO_SAFE_COMPATIBILITY"
    runtime_ok = (
        tuple(map(int, local_runtime_version.split(".")))
        >= tuple(map(int, verified["minimum_runtime"].split(".")))
    )
    if not runtime_ok:
        compatibility = "RUNTIME_TOO_OLD"
        bindings = {}
    auto_staged = bool(auto_accept_updates is True and bindings
                       and compatibility in {"DIRECT_COMPATIBLE", "ADAPTER_COMPATIBLE"})
    return {
        "status": "AUTO_STAGED" if auto_staged else (
            "COMPATIBLE_PENDING_POLICY" if bindings else compatibility
        ),
        "compatibility": compatibility,
        "bundle_digest": verified["bundle_digest"],
        "protocol_id": verified["protocol_id"],
        "protocol_version": verified["protocol_version"],
        "capability_bindings": dict(sorted(bindings.items())),
        "accepted_remote_capabilities": sorted(bindings),
        "auto_staged": auto_staged,
        "execution_model": "DECLARATIVE_ALLOWLIST_ONLY",
        "remote_code_executed": False,
        "requires_local_adapter_implementation": True,
    }
