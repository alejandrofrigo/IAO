import base64
import hashlib
import json
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from omega.onion_discovery import (
    DOMAIN, OnionCandidateStore, canonical_json, valid_onion_v3, libp2p_ed25519_peer_id,
    verify_peer_manifest, validate_onion_url, _build_http_request,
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


def test_peer_id_uses_canonical_libp2p_ed25519_inline_public_key():
    public = bytes(range(32))
    # Identity multihash: 0x00 + protobuf length 36 + Ed25519 PublicKey protobuf.
    expected_payload = bytes([0x00, 0x24, 0x08, 0x01, 0x12, 0x20]) + public
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    number = int.from_bytes(expected_payload, "big")
    encoded = ""
    while number:
        number, remainder = divmod(number, 58)
        encoded = alphabet[remainder] + encoded
    expected = "1" + encoded
    assert libp2p_ed25519_peer_id(public) == expected


def test_manifest_rejects_onion_host_not_derived_from_signing_key():
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    other = Ed25519PrivateKey.from_private_bytes(bytes(range(1, 33)))
    manifest = signed_manifest(key)
    other_public = other.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    manifest["onion_url"] = f"https://{onion_address(other_public)}.onion/iaogpt/manifest"
    body = {name: value for name, value in manifest.items() if name != "signature"}
    manifest["signature"] = key.sign(DOMAIN + canonical_json(body)).hex()
    with pytest.raises(ValueError, match="ONION_KEY_MISMATCH"):
        verify_peer_manifest(manifest, expected_network_id="a" * 64)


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
    with pytest.raises(ValueError, match="SIGNATURE_INVALID"):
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



def test_valid_onion_origin_defaults_to_root_registry_path():
    host = onion_address(bytes(range(32))) + ".onion"
    parsed = validate_onion_url(f"https://{host}")
    assert parsed.path == ""


def test_manifest_signature_binds_the_announced_onion_endpoint():
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    manifest = signed_manifest(key)
    other_key = Ed25519PrivateKey.from_private_bytes(bytes([9]) * 32)
    other_public = other_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    manifest["onion_url"] = f"https://{onion_address(other_public)}.onion/iaogpt/manifest"
    with pytest.raises(ValueError, match="ONION_KEY_MISMATCH"):
        verify_peer_manifest(manifest, expected_network_id="a" * 64)



def test_open_onion_peer_uses_signed_federation_publication_and_challenge(monkeypatch):
    import hashlib
    from urllib.parse import urlsplit
    from omega import onion_discovery

    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    candidate = verify_peer_manifest(
        signed_manifest(key), expected_network_id="a" * 64
    )
    host = urlsplit(candidate["onion_url"]).hostname
    publication = {
        "public_key": candidate["public_key"],
        "node_id": hashlib.sha256(bytes.fromhex(candidate["public_key"])).hexdigest()[:16],
        "endpoint": f"https://{host}/fed/v1/message",
        "consent": True,
    }

    class FakeNode:
        node_id = "a" * 16

        @staticmethod
        def clock():
            return 1700000000.0

        @staticmethod
        def verify_publication(value):
            return value is publication

        def auto_enroll_open_publication(self, value, request, response):
            assert value is publication
            assert request["from"] == self.node_id
            assert request["to"] == publication["node_id"]
            assert len(request["nonce"]) == 64
            assert response == {"proof": "signed"}
            return publication["node_id"]

    calls = []
    def fake_request(url, **kwargs):
        calls.append((url, kwargs))
        return publication if kwargs.get("method", "GET") == "GET" else {"proof": "signed"}

    monkeypatch.setattr(onion_discovery, "_tor_json_request", fake_request)
    admitted = onion_discovery.assimilate_open_onion_peer(FakeNode(), candidate)
    assert admitted == publication["node_id"]
    assert [item[0].rsplit("/", 1)[-1] for item in calls] == ["publication", "handshake"]


def test_open_onion_peer_rejects_endpoint_host_substitution(monkeypatch):
    from urllib.parse import urlsplit
    from omega import onion_discovery

    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    candidate = verify_peer_manifest(
        signed_manifest(key), expected_network_id="a" * 64
    )
    publication = {
        "public_key": candidate["public_key"],
        "node_id": "b" * 16,
        "endpoint": "https://bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.onion/fed/v1/message",
        "consent": True,
    }

    class FakeNode:
        node_id = "a" * 16
        @staticmethod
        def clock():
            return 1700000000.0
        @staticmethod
        def verify_publication(value):
            return True

    monkeypatch.setattr(onion_discovery, "_tor_json_request", lambda *a, **k: publication)
    with pytest.raises(ValueError, match="SIGNING_KEY_MISMATCH|FEDERATION_IDENTITY"):
        onion_discovery.assimilate_open_onion_peer(FakeNode(), candidate)



def test_candidate_inventory_preserves_active_admission_across_discovery_cycles(tmp_path):
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    candidate = verify_peer_manifest(signed_manifest(key), expected_network_id="a" * 64)
    store = OnionCandidateStore(tmp_path / "candidates.json")
    registry = "https://" + candidate["onion_url"].split("//", 1)[1].split("/", 1)[0] + "/registry"
    store.record(candidate, source=registry, observed_at=100)
    store.mark_admitted(candidate["peer_id"], "f" * 64, admitted_at=101)
    store.record(candidate, source=registry, observed_at=200)
    saved = store.load()["candidates"][candidate["peer_id"]]
    assert saved["admission_status"] == "ACTIVE_LIMITED"
    assert saved["federation_node_id"] == "f" * 64
    assert saved["admitted_at"] == 101



def test_rejects_unsafe_registry_path_and_boolean_manifest_version():
    host = onion_address(bytes(range(32))) + ".onion"
    with pytest.raises(ValueError, match="V3"):
        validate_onion_url(f"https://{host}/registry%0d%0aHost:evil")
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    manifest = signed_manifest(key)
    manifest["version"] = True
    with pytest.raises(ValueError, match="POLICY"):
        verify_peer_manifest(manifest, expected_network_id="a" * 64)



def test_failed_assimilation_candidate_is_persistently_quarantined(tmp_path):
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    candidate = verify_peer_manifest(signed_manifest(key), expected_network_id="a" * 64)
    store = OnionCandidateStore(tmp_path / "candidates.json")
    registry = "https://" + candidate["onion_url"].split("//", 1)[1].split("/", 1)[0] + "/registry"
    store.record(candidate, source=registry, observed_at=100)
    store.mark_quarantined(candidate["peer_id"], "ONION_PEER_PUBLICATION_NOT_CONSENTED", observed_at=101)
    # A later registry refresh must not erase quarantine or retry admission.
    store.record(candidate, source=registry, observed_at=200)
    saved = store.load()["candidates"][candidate["peer_id"]]
    assert saved["admission_status"] == "QUARANTINED"
    assert saved["last_error_code"] == "ONION_PEER_PUBLICATION_NOT_CONSENTED"
    assert saved["last_attempt_at"] == 101



def test_revocation_is_persistent_and_not_cleared_by_rediscovery(tmp_path):
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    candidate = verify_peer_manifest(signed_manifest(key), expected_network_id="a" * 64)
    store = OnionCandidateStore(tmp_path / "candidates.json")
    registry = "https://" + candidate["onion_url"].split("//", 1)[1].split("/", 1)[0] + "/registry"
    store.record(candidate, source=registry, observed_at=100)
    store.mark_admitted(candidate["peer_id"], "f" * 16, admitted_at=101)
    store.mark_revoked(candidate["peer_id"], revoked_at=102)
    store.record(candidate, source=registry, observed_at=200)
    saved = store.load()["candidates"][candidate["peer_id"]]
    assert saved["admission_status"] == "REVOKED"
    assert saved["revoked_at"] == 102


def test_manifest_rejects_unhashable_protocol_entries_as_policy_errors():
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    manifest = signed_manifest(key)
    manifest["protocols"] = [{"unexpected": "object"}]
    with pytest.raises(ValueError, match="ONION_MANIFEST_POLICY_INVALID"):
        verify_peer_manifest(manifest, expected_network_id="a" * 64)


def test_quarantined_or_revoked_candidate_cannot_be_re_admitted(tmp_path):
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
    candidate = verify_peer_manifest(signed_manifest(key), expected_network_id="a" * 64)
    store = OnionCandidateStore(tmp_path / "candidates.json")
    registry = "https://" + candidate["onion_url"].split("//", 1)[1].split("/", 1)[0] + "/registry"
    store.record(candidate, source=registry, observed_at=100)
    store.mark_quarantined(candidate["peer_id"], "POLICY_REJECTED", observed_at=101)
    with pytest.raises(ValueError, match="ONION_CANDIDATE_ADMISSION_BLOCKED"):
        store.mark_admitted(candidate["peer_id"], "f" * 16, admitted_at=102)
    store.mark_revoked(candidate["peer_id"], revoked_at=103)
    with pytest.raises(ValueError, match="ONION_CANDIDATE_ADMISSION_BLOCKED"):
        store.mark_admitted(candidate["peer_id"], "f" * 16, admitted_at=104)


def test_tor_http_request_rejects_crlf_path_injection():
    with pytest.raises(ValueError, match="ONION_HTTP_REQUEST_TARGET_INVALID"):
        _build_http_request("GET", "peer.onion", "/fed/v1/publication\r\nHost: attacker")


def test_tor_federation_request_uses_http_crlf_framing():
    request = _build_http_request("POST", "peer.onion", "/fed/v1/handshake", {"nonce": "abc"})
    header, body = request.split(b"\r\n\r\n", 1)
    assert header.startswith(b"POST /fed/v1/handshake HTTP/1.1\r\n")
    assert b"Content-Type: application/json" in header
    assert b"Content-Length: " + str(len(body)).encode("ascii") in header
    assert body == b'{"nonce":"abc"}'
