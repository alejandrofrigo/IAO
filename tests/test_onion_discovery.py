import base64
import hashlib
import json
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.onion_discovery import (
    DOMAIN, OnionCandidateStore, canonical_json, valid_onion_v3, libp2p_ed25519_peer_id,
    verify_peer_manifest, validate_onion_url,
)


def onion_address(public: bytes) -> str:
    assert len(public) == 32
    version = bytes([3])
    checksum = hashlib.sha3_256(b".onion checksum" + public + version).digest()[:2]
    return base64.b32encode(public + checksum + version).decode("ascii").lower()


def signed_manifest(key: Ed25519PrivateKey, *, now: int | None = None) -> dict:
    current = int(time.time()) if now is None else now
    public = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    host = onion_address(public)
    body = {
        "schema": "iaogpt-onion-peer-manifest", "version": 1,
        "peer_id": libp2p_ed25519_peer_id(public), "public_key": public.hex(),
        "onion_url": f"https://{host}.onion/iaogpt/manifest",
        "network_id": "a" * 64, "protocols": ["/iaogpt/federation/1.0.0"],
        "federation_open": True, "issued_at": current - 1, "expires_at": current + 3600,
        "remote_code_execution": False, "private_data_access": False,
    }
    return {**body, "signature": key.sign(DOMAIN + canonical_json(body)).hex()}


def test_validates_onion_v3_checksum_and_version():
    address = onion_address(bytes(range(32)))
    assert valid_onion_v3(address)
    assert not valid_onion_v3(address[:-1] + ("a" if address[-1] != "a" else "b"))


def test_rejects_non_onion_or_non_tls_registry_urls():
    with pytest.raises(ValueError, match="V3"):
        validate_onion_url("https://example.com/registry")
    with pytest.raises(ValueError, match="V3"):
        validate_onion_url("http://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion/registry")


def test_verifies_explicit_open_federation_manifest():
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    manifest = signed_manifest(key)
    verified = verify_peer_manifest(manifest, expected_network_id="a" * 64)
    assert verified["status"] == "CONSENTED_CANDIDATE_HANDSHAKE_REQUIRED"
    assert verified["identity_status"] == "SIGNATURE_VERIFIED"


def test_rejects_manifest_without_open_federation_consent():
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    manifest = signed_manifest(key)
    manifest["federation_open"] = False
    with pytest.raises(ValueError, match="POLICY"):
        verify_peer_manifest(manifest, expected_network_id="a" * 64)


def test_rejects_tampered_signature_and_expired_manifest():
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    manifest = signed_manifest(key)
    manifest["protocols"] = ["/attacker/protocol"]
    with pytest.raises(ValueError, match="SIGNATURE"):
        verify_peer_manifest(manifest, expected_network_id="a" * 64)
    expired = signed_manifest(key, now=1)
    with pytest.raises(ValueError, match="LEASE"):
        verify_peer_manifest(expired, expected_network_id="a" * 64, now=999999)


def test_candidate_store_persists_as_not_admitted(tmp_path):
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    candidate = verify_peer_manifest(signed_manifest(key), expected_network_id="a" * 64)
    store = OnionCandidateStore(tmp_path / "state" / "candidates.json")
    registry = "https://" + candidate["onion_url"].split("//", 1)[1].split("/", 1)[0] + "/registry"
    store.record(candidate, source=registry, observed_at=1234)
    saved = json.loads((tmp_path / "state" / "candidates.json").read_text())
    item = saved["candidates"][candidate["peer_id"]]
    assert item["admission_status"] == "NOT_ADMITTED"
    assert item["last_seen_at"] == 1234


def test_registry_fetch_requires_configured_onion_registry_not_arbitrary_scan():
    from omega.onion_discovery import discover_open_onion_peers
    with pytest.raises(ValueError, match="REGISTRIES_REQUIRED"):
        discover_open_onion_peers([], OnionCandidateStore("/tmp/unused-iao-onion-state.json"), expected_network_id="a" * 64)



def test_rejects_manifest_for_another_federation_network():
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    with pytest.raises(ValueError, match="POLICY"):
        verify_peer_manifest(signed_manifest(key), expected_network_id="b" * 64)



def test_rejects_onion_identity_not_bound_to_manifest_signing_key():
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    manifest = signed_manifest(key)
    other_key = Ed25519PrivateKey.from_private_bytes(bytes([9]) * 32)
    other_public = other_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    manifest["onion_url"] = f"https://{onion_address(other_public)}.onion/iaogpt/manifest"
    body = {name: value for name, value in manifest.items() if name != "signature"}
    manifest["signature"] = key.sign(DOMAIN + canonical_json(body)).hex()
    with pytest.raises(ValueError, match="ONION_IDENTITY"):
        verify_peer_manifest(manifest, expected_network_id="a" * 64)
