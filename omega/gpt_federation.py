"""Signed, consent-bound capability advertisements for GPT/IAO federation.

This contract identifies *interfaces*, not ownership or affiliation. An
OpenAI-compatible endpoint is never promoted to a native ChatGPT/OpenAI node.
A valid advertisement is only a prerequisite for enrollment; it grants no
permissions and never authorizes remote code execution.
"""
from __future__ import annotations

import base64
import hashlib
import json
import time
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SCHEMA = "iao-gpt-capabilities"
VERSION = 1
MAX_LEASE_SECONDS = 24 * 60 * 60
ALLOWED_PROVIDER_CLASSES = {
    "openai_api_provider",
    "openai_compatible_gateway",
    "iao_federated_node",
}
ALLOWED_CAPABILITIES = {
    "chat.completions",
    "models.list",
    "knowledge.search",
}


def _canonical(document: dict) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def node_id_for(public_key: bytes) -> str:
    if len(public_key) != 32:
        raise ValueError("ED25519_PUBLIC_KEY_INVALID")
    return hashlib.sha256(public_key).hexdigest()[:16]


def create_capability_manifest(
    private_key: Ed25519PrivateKey,
    *,
    provider_class: str,
    endpoint: str,
    capabilities: list[str],
    consent: bool,
    now: int | None = None,
    lease_seconds: int = 3600,
) -> dict:
    """Create a signed manifest. The caller must control the endpoint and key."""
    if provider_class not in ALLOWED_PROVIDER_CLASSES:
        raise ValueError("GPT_PROVIDER_CLASS_INVALID")
    parsed = urlsplit(endpoint) if isinstance(endpoint, str) else None
    if (parsed is None or parsed.scheme != "https" or not parsed.hostname
            or parsed.username or parsed.password or parsed.fragment):
        raise ValueError("GPT_ENDPOINT_MUST_BE_HTTPS")
    if consent is not True:
        raise ValueError("GPT_NODE_CONSENT_REQUIRED")
    if not isinstance(lease_seconds, int) or isinstance(lease_seconds, bool) or not 1 <= lease_seconds <= MAX_LEASE_SECONDS:
        raise ValueError("GPT_LEASE_OUT_OF_RANGE")
    if not isinstance(capabilities, list) or not capabilities or len(capabilities) > len(ALLOWED_CAPABILITIES):
        raise ValueError("GPT_CAPABILITIES_INVALID")
    if any(not isinstance(item, str) or item not in ALLOWED_CAPABILITIES for item in capabilities):
        raise ValueError("GPT_CAPABILITY_NOT_ALLOWED")
    if len(set(capabilities)) != len(capabilities):
        raise ValueError("GPT_CAPABILITIES_DUPLICATED")

    public_key = private_key.public_key().public_bytes_raw()
    issued_at = int(time.time()) if now is None else int(now)
    body = {
        "schema": SCHEMA,
        "version": VERSION,
        "node_id": node_id_for(public_key),
        "public_key": public_key.hex(),
        "node_family": "iao_gpt",
        "provider_class": provider_class,
        "endpoint": endpoint.rstrip("/"),
        "capabilities": sorted(capabilities),
        "consent": True,
        "issued_at": issued_at,
        "expires_at": issued_at + lease_seconds,
        "remote_code_execution": False,
        "private_data_access": False,
        "openai_affiliation_claimed": False,
    }
    signature = private_key.sign(_canonical(body))
    return {**body, "signature": base64.b64encode(signature).decode("ascii")}


def verify_capability_manifest(
    manifest: object,
    *,
    now: int | None = None,
    max_clock_skew: int = 60,
) -> dict:
    """Verify signature, identity, consent, lease and least-privilege claims."""
    def fail(code: str) -> dict:
        return {"ok": False, "error": code}

    if not isinstance(manifest, dict):
        return fail("GPT_MANIFEST_INVALID")
    required = {
        "schema", "version", "node_id", "public_key", "node_family",
        "provider_class", "endpoint", "capabilities", "consent",
        "issued_at", "expires_at", "remote_code_execution",
        "private_data_access", "openai_affiliation_claimed", "signature",
    }
    if set(manifest) != required:
        return fail("GPT_MANIFEST_FIELDS_INVALID")
    if manifest.get("schema") != SCHEMA or manifest.get("version") != VERSION:
        return fail("GPT_MANIFEST_VERSION_UNSUPPORTED")
    if manifest.get("node_family") != "iao_gpt":
        return fail("GPT_NODE_FAMILY_INVALID")
    if manifest.get("provider_class") not in ALLOWED_PROVIDER_CLASSES:
        return fail("GPT_PROVIDER_CLASS_INVALID")
    if manifest.get("consent") is not True:
        return fail("GPT_NODE_CONSENT_REQUIRED")
    if manifest.get("remote_code_execution") is not False or manifest.get("private_data_access") is not False:
        return fail("GPT_PRIVILEGE_ESCALATION_REFUSED")
    if manifest.get("openai_affiliation_claimed") is not False:
        return fail("GPT_AFFILIATION_CLAIM_REFUSED")

    endpoint = manifest.get("endpoint")
    parsed = urlsplit(endpoint) if isinstance(endpoint, str) else None
    if (parsed is None or parsed.scheme != "https" or not parsed.hostname
            or parsed.username or parsed.password or parsed.fragment):
        return fail("GPT_ENDPOINT_INVALID")

    caps = manifest.get("capabilities")
    if (not isinstance(caps, list) or not caps or len(caps) > len(ALLOWED_CAPABILITIES)
            or any(not isinstance(item, str) or item not in ALLOWED_CAPABILITIES for item in caps)
            or caps != sorted(set(caps))):
        return fail("GPT_CAPABILITIES_INVALID")

    try:
        public_key = bytes.fromhex(manifest["public_key"])
        signature = base64.b64decode(manifest["signature"], validate=True)
        if len(public_key) != 32 or node_id_for(public_key) != manifest["node_id"]:
            return fail("GPT_NODE_ID_KEY_MISMATCH")
        issued_at, expires_at = manifest["issued_at"], manifest["expires_at"]
        if (not isinstance(issued_at, int) or isinstance(issued_at, bool)
                or not isinstance(expires_at, int) or isinstance(expires_at, bool)
                or expires_at <= issued_at or expires_at - issued_at > MAX_LEASE_SECONDS):
            return fail("GPT_LEASE_INVALID")
        current = int(time.time()) if now is None else int(now)
        if issued_at > current + max_clock_skew:
            return fail("GPT_MANIFEST_FROM_FUTURE")
        if expires_at <= current:
            return fail("GPT_MANIFEST_EXPIRED")
        body = {key: value for key, value in manifest.items() if key != "signature"}
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, _canonical(body))
    except (ValueError, TypeError, KeyError, InvalidSignature):
        return fail("GPT_SIGNATURE_INVALID")

    return {
        "ok": True,
        "node_id": manifest["node_id"],
        "node_family": "iao_gpt",
        "provider_class": manifest["provider_class"],
        "capabilities": list(manifest["capabilities"]),
        "status": "SIGNED_CONSENTED_CANDIDATE",
        "enrolled": False,
        "granted_capabilities": [],
        "remote_code_execution": False,
        "private_data_access": False,
    }
