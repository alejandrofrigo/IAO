import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools.genesis.iaogpt_genesis import (
    GENESIS_DOMAIN,
    canonical_json,
    create_manifest,
    network_id,
    verify_manifest,
    verify_nostr_event,
)


def test_manifest_matches_rust_genesis_signature_contract():
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    manifest = create_manifest(key, ["https://discovery.example.net/iaogpt/genesis.json"], 3600)
    signature = bytes.fromhex(manifest.pop("signature"))
    key.public_key().verify(signature, GENESIS_DOMAIN + canonical_json(manifest))
    assert manifest["network_id"] == network_id()
    assert manifest["protocol"] == "/iaogpt/kad/1.0.0"
    assert manifest["expires_at"] - manifest["created_at"] == 3600


def test_manifest_rejects_duplicate_sources():
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    with pytest.raises(ValueError, match="UNIQUE_URIS"):
        create_manifest(key, ["https://discovery.example.net/a", "https://discovery.example.net/a"], 3600)


@pytest.mark.parametrize("ttl", [0, 59, 2_592_001])
def test_manifest_rejects_out_of_range_ttl(ttl):
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    with pytest.raises(ValueError, match="TTL_OUT_OF_RANGE"):
        create_manifest(key, ["https://discovery.example.net/a"], ttl)


def test_manifest_verifier_requires_out_of_band_root_and_detects_tampering():
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    manifest = create_manifest(key, ["https://discovery.example.net/iaogpt/genesis.json"], 3600)
    root_hex = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()
    verify_manifest(manifest, root_hex)
    with pytest.raises(ValueError, match="TRUSTED_ROOT_MISMATCH"):
        verify_manifest(manifest, "00" * 32)
    tampered = dict(manifest)
    tampered["network_id"] = "0" * 64
    with pytest.raises(ValueError):
        verify_manifest(tampered, root_hex)


@pytest.mark.parametrize("source", ["http://discovery.example.net/genesis.json", "file:///etc/passwd", "https://localhost/genesis.json"])
def test_manifest_rejects_unsafe_discovery_sources(source):
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    manifest = create_manifest(key, [source], 3600)
    root_hex = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()
    with pytest.raises(ValueError):
        verify_manifest(manifest, root_hex)


def test_manifest_rejects_non_string_discovery_source():
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    manifest = create_manifest(key, ["https://discovery.example.net/a"], 3600)
    manifest["discovery_sources"] = [{"url": "https://evil.example"}]
    root_hex = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()
    with pytest.raises(ValueError, match="SOURCES_INVALID"):
        verify_manifest(manifest, root_hex)


def test_nostr_discovery_event_rejects_malformed_or_unsigned_payload():
    assert not verify_nostr_event({})
    assert not verify_nostr_event({
        "id": "0" * 64, "pubkey": "0" * 64, "sig": "0" * 128,
        "created_at": 1, "kind": 30078, "tags": [["t", "iaogpt-genesis"]],
        "content": "{}",
    })
