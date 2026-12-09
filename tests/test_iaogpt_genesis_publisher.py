import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from tools.genesis.iaogpt_genesis import (
    GENESIS_DOMAIN,
    canonical_json,
    create_manifest,
    network_id,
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
