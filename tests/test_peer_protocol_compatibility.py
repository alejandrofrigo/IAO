from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.peer_protocol_compatibility import (
    create_protocol_bundle,
    negotiate_peer_compatibility,
)


def bundle(key, **overrides):
    args = {
        "protocol_id": "/iao/sovereign/2.0.0",
        "version": "2.1.0",
        "capabilities": ["federation.message", "federation.storage"],
        "capability_adapters": {
            "federation.message": "federation.message",
            "federation.storage": "edge.shard.store",
        },
    }
    args.update(overrides)
    return create_protocol_bundle(key, **args)


def negotiate(document, key, **overrides):
    args = {
        "trusted_signer_keys": [key.public_key().public_bytes_raw().hex()],
        "local_protocol_id": "/iao/sovereign/1.0.0",
        "local_protocol_version": "1.4.0",
        "local_runtime_version": "1.2.0",
        "local_capabilities": ["federation.message", "edge.shard.store"],
        "auto_accept_updates": True,
    }
    args.update(overrides)
    return negotiate_peer_compatibility(document, **args)


def test_unknown_protocol_is_automatically_staged_with_safe_capability_adapters():
    key = Ed25519PrivateKey.generate()
    result = negotiate(bundle(key), key)
    assert result["status"] == "AUTO_STAGED"
    assert result["compatibility"] == "ADAPTER_COMPATIBLE"
    assert result["capability_bindings"] == {
        "federation.message": "federation.message",
        "federation.storage": "edge.shard.store",
    }
    assert result["remote_code_executed"] is False
    assert result["execution_model"] == "DECLARATIVE_ALLOWLIST_ONLY"


def test_auto_staging_requires_local_operator_policy():
    key = Ed25519PrivateKey.generate()
    result = negotiate(bundle(key), key, auto_accept_updates=False)
    assert result["status"] == "COMPATIBLE_PENDING_POLICY"
    assert result["auto_staged"] is False


def test_untrusted_signer_cannot_supply_protocol_bundle():
    key = Ed25519PrivateKey.generate()
    other = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="PEER_PROTOCOL_SIGNER_UNTRUSTED"):
        negotiate(bundle(key), other)


def test_tampered_bundle_is_rejected():
    key = Ed25519PrivateKey.generate()
    document = bundle(key)
    document["capability_adapters"]["federation.storage"] = "shell.exec"
    with pytest.raises(ValueError, match="PEER_PROTOCOL_DIGEST_MISMATCH"):
        negotiate(document, key)


def test_bundle_cannot_adapt_capability_not_in_its_manifest():
    key = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="PEER_PROTOCOL_ADAPTERS_INVALID"):
        bundle(key, capability_adapters={"shell.exec": "federation.message"})


def test_protocol_major_mismatch_without_adapter_is_not_compatible():
    key = Ed25519PrivateKey.generate()
    document = bundle(
        key,
        protocol_id="/iao/other/1.0.0",
        capabilities=["unknown.capability"],
        capability_adapters={},
    )
    result = negotiate(document, key)
    assert result["status"] == "NO_SAFE_COMPATIBILITY"
    assert result["accepted_remote_capabilities"] == []


def test_runtime_floor_prevents_unsafe_auto_staging():
    key = Ed25519PrivateKey.generate()
    document = bundle(key, minimum_runtime="9.0.0")
    result = negotiate(document, key)
    assert result["status"] == "RUNTIME_TOO_OLD"
    assert result["auto_staged"] is False
    assert result["capability_bindings"] == {}
