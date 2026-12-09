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
    verify_peer_announcement,
    _base58btc,
    _public_dialable_multiaddr,
    _fetch_local_peer_announcement,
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


def test_peer_announcement_binds_ed25519_peer_identity_and_multiaddr():
    seed = bytes([27]) * 32
    key = Ed25519PrivateKey.from_private_bytes(seed)
    public = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    protobuf = bytes([0x08, 0x01, 0x12, 0x20]) + public
    peer_id = _base58btc(bytes([0x00, len(protobuf)]) + protobuf)
    now = int(time.time())
    body = {
        "schema": "iaogpt-peer-announcement",
        "version": 1,
        "network_id": network_id(),
        "protocol_version": "1.0",
        "peer_id": peer_id,
        "public_key": public.hex(),
        "multiaddrs": [f"/ip4/8.8.8.8/tcp/4100/p2p/{peer_id}"],
        "created_at": now - 1,
        "expires_at": now + 600,
        "remote_code_execution": False,
        "private_data_access": False,
    }
    signature = key.sign(b"IAOGPT-PEER-ANNOUNCEMENT-V1\0" + canonical_json(body))
    announcement = {**body, "signature": signature.hex()}
    assert verify_peer_announcement(announcement, network_id())
    changed = dict(announcement)
    changed["multiaddrs"] = [f"/ip4/1.1.1.1/tcp/4100/p2p/{peer_id}"]
    assert not verify_peer_announcement(changed, network_id())
    assert not verify_peer_announcement(announcement, "0" * 64)


def test_peer_announcement_rejects_mismatched_peer_id():
    key = Ed25519PrivateKey.from_private_bytes(bytes([28]) * 32)
    public = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    now = int(time.time())
    body = {
        "schema": "iaogpt-peer-announcement", "version": 1,
        "network_id": network_id(), "protocol_version": "1.0",
        "peer_id": "12D3KooWInvalidPeerId", "public_key": public.hex(),
        "multiaddrs": ["/ip4/8.8.8.8/tcp/4100/p2p/12D3KooWInvalidPeerId"],
        "created_at": now - 1, "expires_at": now + 600,
        "remote_code_execution": False, "private_data_access": False,
    }
    signature = key.sign(b"IAOGPT-PEER-ANNOUNCEMENT-V1\\0" + canonical_json(body))
    announcement = {**body, "signature": signature.hex()}
    assert not verify_peer_announcement(announcement, network_id())


def test_discovery_supervisor_only_dials_public_ip_multiaddrs():
    peer = "12D3KooWPeer"
    assert _public_dialable_multiaddr(
        f"/ip4/8.8.8.8/tcp/4100/p2p/{peer}", peer
    )
    assert _public_dialable_multiaddr(
        f"/ip6/2606:4700:4700::1111/udp/4100/quic-v1/p2p/{peer}", peer
    )
    assert not _public_dialable_multiaddr(
        f"/ip4/127.0.0.1/tcp/4100/p2p/{peer}", peer
    )
    assert not _public_dialable_multiaddr(
        f"/ip4/10.0.0.2/tcp/4100/p2p/{peer}", peer
    )
    assert not _public_dialable_multiaddr(
        f"/dns4/peer.example/tcp/4100/p2p/{peer}", peer
    )
    assert not _public_dialable_multiaddr(
        f"/ip4/8.8.8.8/tcp/4100/p2p/12D3KooWOther", peer
    )


def test_local_control_url_requires_literal_loopback_ip():
    from tools.genesis.iaogpt_genesis import _post_local_admission

    with pytest.raises(ValueError, match="LOOPBACK"):
        _post_local_admission("http://example.com:8080", "x" * 40,
                              "/ip4/8.8.8.8/tcp/4100/p2p/peer")
    with pytest.raises(ValueError, match="LOOPBACK"):
        _post_local_admission("http://192.0.2.1:8080", "x" * 40,
                              "/ip4/8.8.8.8/tcp/4100/p2p/peer")


def test_local_identity_endpoint_must_be_loopback():
    with pytest.raises(ValueError, match="LOOPBACK"):
        _fetch_local_peer_announcement("http://node.example/fed/v1/identity")
    with pytest.raises(ValueError, match="LOOPBACK"):
        _fetch_local_peer_announcement("https://127.0.0.1/fed/v1/identity")



def test_nostr_event_rejects_stale_and_future_signed_events():
    coincurve = pytest.importorskip("coincurve")
    from tools.genesis.iaogpt_genesis import verify_nostr_event

    key = coincurve.PrivateKey(bytes(range(1, 33)))
    pubkey = key.public_key_xonly.format().hex()
    now = int(time.time())

    def signed_event(created_at):
        tags = [["t", "iaogpt-node"], ["d", network_id()]]
        content = "{}"
        event_id = __import__("hashlib").sha256(
            canonical_json([0, pubkey, created_at, 30078, tags, content])
        ).hexdigest()
        return {
            "id": event_id, "pubkey": pubkey, "created_at": created_at,
            "kind": 30078, "tags": tags, "content": content,
            "sig": key.sign_schnorr(bytes.fromhex(event_id), aux_randomness=bytes(32)).hex(),
        }

    assert verify_nostr_event(signed_event(now))
    assert not verify_nostr_event(signed_event(now - 7 * 24 * 60 * 60 - 1))
    assert not verify_nostr_event(signed_event(now + 301))


def test_nostr_event_rejects_boolean_timestamp_and_oversized_or_malformed_tags():
    from tools.genesis.iaogpt_genesis import verify_nostr_event

    base = {
        "id": "0" * 64, "pubkey": "0" * 64, "sig": "0" * 128,
        "created_at": True, "kind": 30078, "tags": [["t", "iaogpt-node"]],
        "content": "{}",
    }
    assert not verify_nostr_event(base)
    malformed = dict(base, created_at=int(time.time()), tags=[["t", 7]])
    assert not verify_nostr_event(malformed)
    oversized = dict(base, created_at=int(time.time()), content="x" * (64 * 1024 + 1))
    assert not verify_nostr_event(oversized)
